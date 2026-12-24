package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeRetryClock replaces the sleep of a client: every wait is recorded and
// advances the clock the retry budget is measured with, so no test sleeps.
type fakeRetryClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func installFakeRetry(client *Client, budget time.Duration) *fakeRetryClock {
	clock := &fakeRetryClock{now: time.Unix(1700000000, 0)}
	client.retry = retryPolicy{
		budget: budget,
		now: func() time.Time {
			clock.mu.Lock()
			defer clock.mu.Unlock()
			return clock.now
		},
		sleep: func(ctx context.Context, wait time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			clock.mu.Lock()
			defer clock.mu.Unlock()
			clock.waits = append(clock.waits, wait)
			clock.now = clock.now.Add(wait)
			return nil
		},
		// The largest jittered delay keeps the expected waits deterministic.
		jitter: func(limit time.Duration) time.Duration { return limit },
	}
	return clock
}

// noRetries keeps the one-attempt tests of every operation free of retries;
// retry behaviour is tested here with an explicit budget.
func noRetries() *time.Duration {
	zero := time.Duration(0)
	return &zero
}

func (c *fakeRetryClock) recorded() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

// failThenServe answers the first failures requests with failure and every
// later one with success.
func failThenServe(failures int32, failure, success http.HandlerFunc) (http.HandlerFunc, *atomic.Int32) {
	var requests atomic.Int32
	return func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= failures {
			failure(w, r)
			return
		}
		success(w, r)
	}, &requests
}

func statusAnswer(status int, retryAfter, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func resetConnection(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("response writer cannot hijack")
			return
		}
		connection, _, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		if tcp, ok := connection.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		_ = connection.Close()
	}
}

func secretAnswer(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(`{"value":"secret-canary","version":1}`))
}

const appRoleAnswerBody = `{"token":"session","access_token":"session","namespace":"team-a","created_at":1700000000,"expires_at":4102444800}`

func appRoleAnswer(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(appRoleAnswerBody))
}

func readClient(t *testing.T, handler http.Handler) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	client := newTestClient(t, server, server.URL, "gv.token", time.Second)
	client.namespace = "team-a"
	return client
}

// dialFailures makes the first count requests fail as a refused dial, before
// anything reaches the server, and sends the rest through the real transport.
func dialFailures(client *Client, count int32) *atomic.Int32 {
	var dials atomic.Int32
	base := client.httpClient.Transport
	client.httpClient.Transport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if dials.Add(1) <= count {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return base.RoundTrip(request)
	})
	return &dials
}

func TestReadsRetryTransientStatusesAndHonourRetryAfter(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		status     int
		retryAfter string
		wantWaits  []time.Duration
	}{
		"bad gateway":                   {http.StatusBadGateway, "", []time.Duration{500 * time.Millisecond, time.Second}},
		"gateway timeout":               {http.StatusGatewayTimeout, "", []time.Duration{500 * time.Millisecond, time.Second}},
		"service unavailable":           {http.StatusServiceUnavailable, "", []time.Duration{500 * time.Millisecond, time.Second}},
		"standby with retry after":      {http.StatusServiceUnavailable, "5", []time.Duration{5 * time.Second, 5 * time.Second}},
		"rate limited with retry after": {http.StatusTooManyRequests, "3", []time.Duration{3 * time.Second, 3 * time.Second}},
		"rate limited, http date":       {http.StatusTooManyRequests, time.Unix(1700000004, 0).UTC().Format(http.TimeFormat), []time.Duration{4 * time.Second, time.Second}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(2, statusAnswer(test.status, test.retryAfter, `{"error":"response-canary"}`), secretAnswer)
			client := readClient(t, handler)
			clock := installFakeRetry(client, time.Minute)
			secret, err := client.ReadSecret(context.Background(), "app/key", 0)
			if err != nil || secret.Value != "secret-canary" || requests.Load() != 3 {
				t.Fatalf("secret = %#v, error = %v, requests = %d", secret, err, requests.Load())
			}
			waits := clock.recorded()
			if len(waits) != len(test.wantWaits) {
				t.Fatalf("waits = %v, want %v", waits, test.wantWaits)
			}
			for i := range waits {
				if waits[i] != test.wantWaits[i] {
					t.Fatalf("waits = %v, want %v", waits, test.wantWaits)
				}
			}
		})
	}
}

func TestReadsRetryConnectionFailures(t *testing.T) {
	t.Parallel()
	t.Run("refused dial", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int32
		client := readClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			secretAnswer(w, r)
		}))
		installFakeRetry(client, time.Minute)
		dials := dialFailures(client, 3)
		secret, err := client.ReadSecret(context.Background(), "app/key", 0)
		if err != nil || secret.Version != 1 || dials.Load() != 4 || requests.Load() != 1 {
			t.Fatalf("error = %v, dials = %d, requests = %d", err, dials.Load(), requests.Load())
		}
	})
	t.Run("connection reset after the request was sent", func(t *testing.T) {
		t.Parallel()
		handler, requests := failThenServe(1, resetConnection(t), secretAnswer)
		client := readClient(t, handler)
		installFakeRetry(client, time.Minute)
		if _, err := client.ReadSecret(context.Background(), "app/key", 0); err != nil || requests.Load() != 2 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})
}

func TestEveryReadOperationRetries(t *testing.T) {
	t.Parallel()
	operations := map[string]func(*Client) error{
		"whoami":         func(c *Client) error { return c.Authenticate(context.Background()) },
		"secret":         func(c *Client) error { _, err := c.ReadSecret(context.Background(), "app/key", 0); return err },
		"value":          func(c *Client) error { _, err := c.ReadValue(context.Background(), "app/key"); return err },
		"parameter":      func(c *Client) error { _, err := c.ReadParameter(context.Background(), "app/key", 0); return err },
		"parameter list": func(c *Client) error { _, err := c.ListParameters(context.Background(), ""); return err },
		"pki bundle":     func(c *Client) error { _, err := c.PublicCABundle(context.Background(), ""); return err },
		"pki issuer": func(c *Client) error {
			_, err := c.PublicIssuerCertificate(context.Background(), "", "ca-1")
			return err
		},
	}
	answers := map[string]string{
		"/auth/whoami":                     `{"namespace":"team-a"}`,
		"/ns/team-a/secrets/item":          `{"value":"v","version":1}`,
		"/ns/team-a/values/item":           `{"name":"app/key","kind":"secret","value":"v","version":1}`,
		"/ns/team-a/parameters/item":       `{"name":"app/key","value":"v","version":1}`,
		"/pki/public/team-a/ca-bundle.pem": testCertPEM,
		"/pki/public/team-a/ca-1/ca.der":   "der",
		"/ns/team-a/parameters/summaries":  `{"parameters":[{"name":"app/key","value":"v","version":1}],"total":1}`,
	}
	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(1, statusAnswer(http.StatusServiceUnavailable, "1", `{"error":"vault is sealed","code":"service_unavailable"}`),
				func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(answers[r.URL.Path])) })
			client := readClient(t, handler)
			installFakeRetry(client, time.Minute)
			if err := operation(client); err != nil || requests.Load() != 2 {
				t.Fatalf("error = %v, requests = %d", err, requests.Load())
			}
		})
	}
}

func TestReadRetriesStopAtTheBudget(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	client := readClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		statusAnswer(http.StatusServiceUnavailable, "", `{"error":"response-canary"}`)(w, r)
	}))
	clock := installFakeRetry(client, 60*time.Second)
	_, err := client.ReadSecret(context.Background(), "app/key", 0)
	if !errors.Is(err, ErrUnexpectedStatus) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("error = %v, want the last answer", err)
	}
	var total time.Duration
	for _, wait := range clock.recorded() {
		total += wait
		if wait > retryMaxDelay {
			t.Fatalf("wait %v exceeds the largest delay", wait)
		}
	}
	// 0.5+1+2+4+8+8+8+8+8+8 = 55.5 s; one more 8 s wait would pass 60 s.
	if total != 55500*time.Millisecond || requests.Load() != 11 {
		t.Fatalf("total wait = %v, requests = %d", total, requests.Load())
	}
	assertRedacted(t, err, "response-canary", "gv.token")
}

func TestRetryAfterBeyondTheBudgetFailsAtOnce(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	client := readClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		statusAnswer(http.StatusTooManyRequests, "120", "")(w, r)
	}))
	clock := installFakeRetry(client, 60*time.Second)
	if _, err := client.ReadSecret(context.Background(), "app/key", 0); err == nil || requests.Load() != 1 || len(clock.recorded()) != 0 {
		t.Fatalf("error = %v, requests = %d, waits = %v", err, requests.Load(), clock.recorded())
	}
}

func TestZeroBudgetDisablesRetries(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	client := readClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		statusAnswer(http.StatusServiceUnavailable, "1", "")(w, r)
	}))
	clock := installFakeRetry(client, 0)
	if _, err := client.ReadSecret(context.Background(), "app/key", 0); err == nil || requests.Load() != 1 || len(clock.recorded()) != 0 {
		t.Fatalf("error = %v, requests = %d", err, requests.Load())
	}
}

func TestNewAppliesTheRetryBudget(t *testing.T) {
	t.Parallel()
	zero, custom, negative, huge := time.Duration(0), 5*time.Second, -time.Second, MaxRetryTimeout+time.Second
	tests := map[string]struct {
		value *time.Duration
		want  time.Duration
		fails bool
	}{
		"default":  {nil, DefaultRetryTimeout, false},
		"disabled": {&zero, 0, false},
		"custom":   {&custom, 5 * time.Second, false},
		"negative": {&negative, 0, true},
		"too long": {&huge, 0, true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client, err := New(Config{Address: "https://govault.example", Token: "gv.token", RetryTimeout: test.value})
			if test.fails {
				if !errors.Is(err, ErrInvalidConfiguration) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil || client.retry.budget != test.want {
				t.Fatalf("budget = %v, error = %v", client.retry.budget, err)
			}
		})
	}
}

func TestRetryWaitStopsOnCancellation(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	client := readClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		statusAnswer(http.StatusServiceUnavailable, "30", "")(w, r)
	}))
	client.retry = newRetryPolicy(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	started := time.Now()
	_, err := client.ReadSecret(ctx, "app/key", 0)
	if !errors.Is(err, context.Canceled) || time.Since(started) > 5*time.Second || requests.Load() != 1 {
		t.Fatalf("error = %v, elapsed = %v, requests = %d", err, time.Since(started), requests.Load())
	}
}

func TestCertificateFailuresAreNotRetried(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer server.Close()
	// No CA file: the test server's certificate is untrusted.
	client, err := New(Config{Address: server.URL, Token: "gv.token"})
	if err != nil {
		t.Fatal(err)
	}
	clock := installFakeRetry(client, time.Minute)
	if err := client.Authenticate(context.Background()); !errors.Is(err, ErrRequestFailed) || len(clock.recorded()) != 0 {
		t.Fatalf("error = %v, waits = %v", err, clock.recorded())
	}
}

// Logins issue a token and may spend a use of the SecretID: a request whose
// outcome is unknown must not be sent again.
func TestLoginRetriesOnlyWhatTheServerProvablyRefused(t *testing.T) {
	t.Parallel()
	refusals := map[string]http.HandlerFunc{
		"sealed":                       statusAnswer(http.StatusServiceUnavailable, "", `{"error":"vault is sealed","code":"service_unavailable"}`),
		"standby":                      statusAnswer(http.StatusServiceUnavailable, "1", `{"message":"this instance is a standby: another instance is active"}`+"\n"),
		"persistence":                  statusAnswer(http.StatusServiceUnavailable, "1", `{"error":"persistence temporarily unavailable","code":"service_unavailable"}`),
		"rate limited":                 statusAnswer(http.StatusTooManyRequests, "2", `{"error":"too many requests","code":"rate_limited"}`),
		"rate limited, no retry after": statusAnswer(http.StatusTooManyRequests, "", ``),
	}
	for name, refusal := range refusals {
		t.Run("retried: "+name, func(t *testing.T) {
			t.Parallel()
			var bodies []string
			var mu sync.Mutex
			record := func(next http.HandlerFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					bodies = append(bodies, string(body))
					mu.Unlock()
					next(w, r)
				}
			}
			handler, requests := failThenServe(1, record(refusal), record(appRoleAnswer))
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			client := newTestProtocolClient(t, server, time.Second)
			installFakeRetry(client, time.Minute)
			session, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			if err != nil || session.Token != "session" || requests.Load() != 2 {
				t.Fatalf("error = %v, requests = %d", err, requests.Load())
			}
			if len(bodies) != 2 || bodies[0] != bodies[1] || !strings.Contains(bodies[1], "secret-canary") {
				t.Fatal("the retried login did not resend the same body")
			}
		})
	}

	uncertain := map[string]http.HandlerFunc{
		"handler unavailable": statusAnswer(http.StatusServiceUnavailable, "1", `{"error":"service temporarily unavailable","code":"service_unavailable"}`),
		"login outage 503":    statusAnswer(http.StatusServiceUnavailable, "1", `{"error":"authentication temporarily unavailable","code":"service_unavailable"}`),
		"unreadable 503":      statusAnswer(http.StatusServiceUnavailable, "1", `not json`),
		"bad gateway":         statusAnswer(http.StatusBadGateway, "", ``),
		"gateway timeout":     statusAnswer(http.StatusGatewayTimeout, "", ``),
		"internal error":      statusAnswer(http.StatusInternalServerError, "", ``),
		"connection reset":    resetConnection(t),
	}
	for name, failure := range uncertain {
		t.Run("not retried: "+name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(1, failure, appRoleAnswer)
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			client := newTestProtocolClient(t, server, time.Second)
			clock := installFakeRetry(client, time.Minute)
			_, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			if err == nil || requests.Load() != 1 || len(clock.recorded()) != 0 {
				t.Fatalf("error = %v, requests = %d", err, requests.Load())
			}
			assertAppRoleRedacted(t, err)
		})
	}

	t.Run("retried: refused dial", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			appRoleAnswer(w, r)
		}))
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		installFakeRetry(client, time.Minute)
		dials := dialFailures(client, 2)
		if _, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary"); err != nil || dials.Load() != 3 || requests.Load() != 1 {
			t.Fatalf("error = %v, dials = %d, requests = %d", err, dials.Load(), requests.Load())
		}
	})

	t.Run("not retried: timeout after the request was sent", func(t *testing.T) {
		t.Parallel()
		var requests atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			// The body must be consumed for the server to notice the client leave.
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		}))
		defer server.Close()
		client := newTestProtocolClient(t, server, 50*time.Millisecond)
		clock := installFakeRetry(client, time.Minute)
		if _, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary"); err == nil || requests.Load() != 1 || len(clock.recorded()) != 0 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})
}

func TestWorkloadLoginRetriesOnlyRefusals(t *testing.T) {
	t.Parallel()
	success := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"session","access_token":"session","namespace":"team-a","expires_at":4102444800}`))
	}
	tests := map[string]struct {
		failure      http.HandlerFunc
		wantRequests int32
	}{
		"standby":            {statusAnswer(http.StatusServiceUnavailable, "1", `{"message":"this instance is a standby: another instance is active"}`), 2},
		"rate limited":       {statusAnswer(http.StatusTooManyRequests, "1", `{"code":"rate_limited"}`), 2},
		"handler outage 503": {statusAnswer(http.StatusServiceUnavailable, "", `{"code":"service_unavailable"}`), 1},
		"bad gateway":        {statusAnswer(http.StatusBadGateway, "", ``), 1},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(1, test.failure, success)
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			client := newTestProtocolClient(t, server, time.Second)
			installFakeRetry(client, time.Minute)
			_, err := client.LoginWorkload(context.Background(), "role-a", "assertion-canary")
			if requests.Load() != test.wantRequests || (test.wantRequests == 2) != (err == nil) {
				t.Fatalf("error = %v, requests = %d, want %d", err, requests.Load(), test.wantRequests)
			}
			if err != nil && strings.Contains(err.Error(), "assertion-canary") {
				t.Fatalf("error leaked the assertion: %v", err)
			}
		})
	}
}

// A sealed vault needs an administrator, except for the moment a provider
// switch seals and unseals it: sealed answers are retried for 5 s at most.
func TestSealedAnswersRetryOnlyBriefly(t *testing.T) {
	t.Parallel()
	sealed := statusAnswer(http.StatusServiceUnavailable, "", `{"error":"vault is sealed","code":"service_unavailable"}`)
	operations := map[string]func(*Client) error{
		"read": func(c *Client) error { _, err := c.ReadSecret(context.Background(), "app/key", 0); return err },
		"login": func(c *Client) error {
			_, err := c.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			return err
		},
	}
	tests := map[string]struct {
		budget      time.Duration
		failures    int32
		wantWaits   []time.Duration
		wantSuccess bool
	}{
		"stays sealed: fails within 5 s":    {time.Minute, 1000, []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}, false},
		"provider switch transient":         {time.Minute, 2, []time.Duration{500 * time.Millisecond, time.Second}, true},
		"budget below the cap still bounds": {2 * time.Second, 1000, []time.Duration{500 * time.Millisecond, time.Second}, false},
		"zero budget disables":              {0, 1000, nil, false},
	}
	for opName, operation := range operations {
		for name, test := range tests {
			t.Run(opName+": "+name, func(t *testing.T) {
				t.Parallel()
				success := func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost {
						appRoleAnswer(w, r)
						return
					}
					secretAnswer(w, r)
				}
				handler, requests := failThenServe(test.failures, sealed, success)
				client := readClient(t, handler)
				clock := installFakeRetry(client, test.budget)
				err := operation(client)
				waits := clock.recorded()
				if (err == nil) != test.wantSuccess || len(waits) != len(test.wantWaits) || int(requests.Load()) != len(test.wantWaits)+1 {
					t.Fatalf("error = %v, waits = %v, requests = %d", err, waits, requests.Load())
				}
				for i := range waits {
					if waits[i] != test.wantWaits[i] {
						t.Fatalf("waits = %v, want %v", waits, test.wantWaits)
					}
				}
			})
		}
	}
}

// An attempt never outlives the retry budget: the first one and the last one
// are cut at the time left, whatever the client timeout.
func TestAttemptsStopAtTheRetryBudget(t *testing.T) {
	t.Parallel()
	silentTLS, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held sync.Mutex
	var connections []net.Conn
	go func() {
		for {
			connection, err := silentTLS.Accept()
			if err != nil {
				return
			}
			// Accept the connection and never answer the TLS handshake.
			held.Lock()
			connections = append(connections, connection)
			held.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = silentTLS.Close()
		held.Lock()
		defer held.Unlock()
		for _, connection := range connections {
			_ = connection.Close()
		}
	})
	release := make(chan struct{})
	silentHTTP := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(silentHTTP.Close)
	t.Cleanup(func() { close(release) })

	peers := map[string]func(t *testing.T) *Client{
		"peer never completes TLS": func(t *testing.T) *Client {
			client, err := NewProtocolClient(Config{Address: "https://" + silentTLS.Addr().String(), Timeout: 10 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			return client
		},
		"peer never answers": func(t *testing.T) *Client {
			return newTestProtocolClient(t, silentHTTP, 10*time.Second)
		},
	}
	operations := map[string]func(*Client) error{
		"read": func(c *Client) error {
			c.token, c.namespace = "gv.token", "team-a"
			_, err := c.ReadSecret(context.Background(), "app/key", 0)
			return err
		},
		"login": func(c *Client) error {
			_, err := c.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			return err
		},
	}
	for peerName, peer := range peers {
		for opName, operation := range operations {
			t.Run(peerName+": "+opName, func(t *testing.T) {
				t.Parallel()
				client := peer(t)
				client.retry = newRetryPolicy(time.Second)
				started := time.Now()
				err := operation(client)
				elapsed := time.Since(started)
				if !errors.Is(err, context.DeadlineExceeded) || elapsed > 2*time.Second {
					t.Fatalf("error = %v, elapsed = %v, want a timeout within the 1 s budget", err, elapsed)
				}
			})
		}
	}
}

const loginOutageBody = `{"error":"authentication temporarily unavailable","code":"service_unavailable"}`

// markedAnswer answers with the given status, header values of
// GoVault-Login-Not-Applied and body, with Retry-After 1 like GoVault.
func markedAnswer(status int, markers []string, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for _, marker := range markers {
			w.Header().Add("GoVault-Login-Not-Applied", marker)
		}
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// A login 503 that carries the GoVault-Login-Not-Applied marker is proven to
// have changed nothing (no secret_id use spent), so the very same login is sent
// again; anything less than the full marker on a 503 stays an unknown outcome.
func TestLoginRetriesAnAnswerMarkedNotApplied(t *testing.T) {
	t.Parallel()
	marked := markedAnswer(http.StatusServiceUnavailable, []string{"true"},
		`{"error":"authentication temporarily unavailable","code":"service_unavailable","reason":"login_not_applied"}`)

	t.Run("approle: marked 503 retried then 200", func(t *testing.T) {
		t.Parallel()
		var bodies []string
		var mu sync.Mutex
		record := func(next http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies = append(bodies, string(body))
				mu.Unlock()
				next(w, r)
			}
		}
		handler, requests := failThenServe(2, record(marked), record(appRoleAnswer))
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		clock := installFakeRetry(client, time.Minute)
		session, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
		if err != nil || session.Token != "session" || requests.Load() != 3 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
		if waits := clock.recorded(); len(waits) != 2 || waits[0] != time.Second || waits[1] != time.Second {
			t.Fatalf("waits = %v, want Retry-After (1 s) twice", waits)
		}
		if len(bodies) != 3 || bodies[0] != bodies[2] || !strings.Contains(bodies[2], "secret-canary") {
			t.Fatal("the retried login did not resend the same body")
		}
	})

	t.Run("approle: header alone is enough", func(t *testing.T) {
		t.Parallel()
		handler, requests := failThenServe(1, markedAnswer(http.StatusServiceUnavailable, []string{"true"}, loginOutageBody), appRoleAnswer)
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		installFakeRetry(client, time.Minute)
		if _, err := client.LoginAppRole(context.Background(), "team-a", "role-canary", "secret-canary"); err != nil || requests.Load() != 2 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})

	t.Run("workload: marked 503 retried then 200", func(t *testing.T) {
		t.Parallel()
		success := func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"token":"session","access_token":"session","namespace":"team-a","expires_at":4102444800}`))
		}
		handler, requests := failThenServe(1, markedAnswer(http.StatusServiceUnavailable, []string{"true"}, `{"code":"service_unavailable"}`), success)
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		installFakeRetry(client, time.Minute)
		if _, err := client.LoginWorkload(context.Background(), "role-a", "assertion-canary"); err != nil || requests.Load() != 2 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})

	notRetried := map[string]http.HandlerFunc{
		"unmarked 503":                     markedAnswer(http.StatusServiceUnavailable, nil, loginOutageBody),
		"marker on 401":                    markedAnswer(http.StatusUnauthorized, []string{"true"}, `{"error":"invalid credentials","code":"unauthorized","reason":"login_not_applied"}`),
		"marker on 500":                    markedAnswer(http.StatusInternalServerError, []string{"true"}, `{"error":"internal","reason":"login_not_applied"}`),
		"marker on 502":                    markedAnswer(http.StatusBadGateway, []string{"true"}, `{"reason":"login_not_applied"}`),
		"body field without the header":    markedAnswer(http.StatusServiceUnavailable, nil, `{"error":"authentication temporarily unavailable","code":"service_unavailable","reason":"login_not_applied"}`),
		"header with a mismatched reason":  markedAnswer(http.StatusServiceUnavailable, []string{"true"}, `{"error":"authentication temporarily unavailable","code":"service_unavailable","reason":"something_else"}`),
		"header with a non-string reason":  markedAnswer(http.StatusServiceUnavailable, []string{"true"}, `{"error":"authentication temporarily unavailable","reason":true}`),
		"header with a null reason":        markedAnswer(http.StatusServiceUnavailable, []string{"true"}, `{"error":"authentication temporarily unavailable","reason":null}`),
		"header with an unreadable body":   markedAnswer(http.StatusServiceUnavailable, []string{"true"}, `not json`),
		"header with an empty body":        markedAnswer(http.StatusServiceUnavailable, []string{"true"}, ``),
		"header value false":               markedAnswer(http.StatusServiceUnavailable, []string{"false"}, loginOutageBody),
		"header value not exactly true":    markedAnswer(http.StatusServiceUnavailable, []string{"true, true"}, loginOutageBody),
		"header repeated":                  markedAnswer(http.StatusServiceUnavailable, []string{"true", "true"}, loginOutageBody),
		"marker only on a redirect answer": redirectToMarked(),
	}
	for name, failure := range notRetried {
		t.Run("not retried: "+name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(1, failure, appRoleAnswer)
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			client := newTestProtocolClient(t, server, time.Second)
			clock := installFakeRetry(client, time.Minute)
			_, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			if err == nil || requests.Load() != 1 || len(clock.recorded()) != 0 {
				t.Fatalf("error = %v, requests = %d", err, requests.Load())
			}
			assertAppRoleRedacted(t, err)
		})
	}

	t.Run("workload: unmarked 503 not retried", func(t *testing.T) {
		t.Parallel()
		handler, requests := failThenServe(1, markedAnswer(http.StatusServiceUnavailable, nil, `{"code":"service_unavailable"}`), appRoleAnswer)
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		installFakeRetry(client, time.Minute)
		if _, err := client.LoginWorkload(context.Background(), "role-a", "assertion-canary"); err == nil || requests.Load() != 1 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})

	budgets := map[string]struct {
		budget    time.Duration
		wantWaits int
	}{
		// Waits of max(backoff, Retry-After 1 s): 1, 1, 2, 4 = 8 s; the next 8 s wait would end past 10 s.
		"stops at the budget":  {10 * time.Second, 4},
		"zero budget disables": {0, 0},
	}
	for name, test := range budgets {
		t.Run("budget: "+name, func(t *testing.T) {
			t.Parallel()
			handler, requests := failThenServe(1000, marked, appRoleAnswer)
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			client := newTestProtocolClient(t, server, time.Second)
			clock := installFakeRetry(client, test.budget)
			_, err := client.LoginAppRole(context.Background(), "", "role-canary", "secret-canary")
			waits := clock.recorded()
			var total time.Duration
			for _, wait := range waits {
				total += wait
			}
			if err == nil || len(waits) != test.wantWaits || int(requests.Load()) != test.wantWaits+1 || total > test.budget {
				t.Fatalf("error = %v, waits = %v, requests = %d", err, waits, requests.Load())
			}
			assertAppRoleRedacted(t, err)
		})
	}

	t.Run("cancellation stops the wait", func(t *testing.T) {
		t.Parallel()
		handler, requests := failThenServe(1000, marked, appRoleAnswer)
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := newTestProtocolClient(t, server, time.Second)
		installFakeRetry(client, time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		base := client.retry.sleep
		client.retry.sleep = func(ctx context.Context, wait time.Duration) error {
			cancel()
			return base(ctx, wait)
		}
		if _, err := client.LoginAppRole(ctx, "", "role-canary", "secret-canary"); !errors.Is(err, context.Canceled) || requests.Load() != 1 {
			t.Fatalf("error = %v, requests = %d", err, requests.Load())
		}
	})
}

// redirectToMarked answers with a redirect that itself carries the marker; the
// client never follows redirects, and the marker of a non-503 is ignored.
func redirectToMarked() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("GoVault-Login-Not-Applied", "true")
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte(`{"reason":"login_not_applied"}`))
	}
}
