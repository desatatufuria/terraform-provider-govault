package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-log/tflog"
)

const (
	// DefaultRetryTimeout covers a GoVault takeover: 7-15 s usually, about
	// 30 s when the database fails over too, about 65 s in the worst case.
	DefaultRetryTimeout = 60 * time.Second
	// MaxRetryTimeout bounds a configured budget.
	MaxRetryTimeout = time.Hour

	retryBaseDelay = 500 * time.Millisecond
	retryMaxDelay  = 8 * time.Second
	// maxRefusalBody bounds what is read of a 503 to tell a refusal apart.
	maxRefusalBody = 64 << 10
)

// retryClass tells which failures a request may be sent again after.
type retryClass int

const (
	// retryRead is for reads: sending one again changes nothing, so every
	// transient failure is retried.
	retryRead retryClass = iota
	// retryRefusedOnly is for requests that create something (a login issues
	// a token and may spend a SecretID use). One is sent again only when it
	// provably never reached the server (a failed dial) or the server says it
	// refused it before doing anything (429, or a 503 from the seal guard, the
	// persistence gate or a standby instance).
	retryRefusedOnly
)

// refusalMessages are the 503 answers GoVault gives before any handler runs:
// the seal guard, the persistence gate and a standby instance. A sealed vault
// is retried within the budget: the guard refuses before doing anything, and a
// new active instance can be sealed for a moment while it unseals.
var refusalMessages = map[string]struct{}{
	"vault is sealed":                                        {},
	"persistence temporarily unavailable":                    {},
	"this instance is a standby: another instance is active": {},
}

type retryPolicy struct {
	budget time.Duration
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	// jitter returns a random duration in [0, limit].
	jitter func(limit time.Duration) time.Duration
}

func newRetryPolicy(budget time.Duration) retryPolicy {
	return retryPolicy{
		budget: budget,
		now:    time.Now,
		sleep: func(ctx context.Context, wait time.Duration) error {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		},
		jitter: func(limit time.Duration) time.Duration {
			if limit <= 0 {
				return 0
			}
			return rand.N(limit + 1)
		},
	}
}

func retryBudget(configured *time.Duration) (time.Duration, error) {
	if configured == nil {
		return DefaultRetryTimeout, nil
	}
	if *configured < 0 || *configured > MaxRetryTimeout {
		return 0, ErrInvalidConfiguration
	}
	return *configured, nil
}

// do sends the request that build makes, again while the failure is transient,
// class allows it and the budget lasts. It returns the last response or the
// sanitized last error. Bodies and URLs never reach the log.
func (c *Client) do(ctx context.Context, class retryClass, build func() (*http.Request, error)) (*http.Response, error) {
	var deadline time.Time
	for attempt := 1; ; attempt++ {
		request, err := build()
		if err != nil {
			return nil, ErrRequestFailed
		}
		response, err := c.httpClient.Do(request)
		if c.retry.budget <= 0 || ctx.Err() != nil {
			return finish(response, err)
		}
		if deadline.IsZero() {
			deadline = c.retry.now().Add(c.retry.budget)
		}
		var retryAfter time.Duration
		var retry bool
		reason := ""
		if err != nil {
			retry = retryableTransportError(class, err)
			reason = "connection failure"
		} else {
			retry, retryAfter = c.retryableResponse(class, response)
			reason = "HTTP " + strconv.Itoa(response.StatusCode)
		}
		if !retry {
			return finish(response, err)
		}
		wait := c.backoff(attempt)
		if retryAfter > wait {
			wait = retryAfter
		}
		if c.retry.now().Add(wait).After(deadline) {
			return finish(response, err)
		}
		if response != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxRefusalBody))
			_ = response.Body.Close()
		}
		tflog.Debug(ctx, "retrying GoVault request", map[string]any{
			"method": request.Method, "attempt": attempt, "reason": reason, "wait_ms": wait.Milliseconds(),
		})
		if err := c.retry.sleep(ctx, wait); err != nil {
			return nil, sanitizedRequestError(err)
		}
	}
}

func finish(response *http.Response, err error) (*http.Response, error) {
	if err != nil {
		return nil, sanitizedRequestError(err)
	}
	return response, nil
}

// backoff is the exponential delay of one attempt with jitter over its upper
// half: 0.5, 1, 2, 4, then 8 s at most.
func (c *Client) backoff(attempt int) time.Duration {
	delay := retryMaxDelay
	if attempt <= 5 {
		delay = min(retryBaseDelay<<(attempt-1), retryMaxDelay)
	}
	return delay/2 + c.retry.jitter(delay/2)
}

func retryableTransportError(class retryClass, err error) bool {
	if permanentTransportError(err) {
		return false
	}
	var opError *net.OpError
	if errors.As(err, &opError) && opError.Op == "dial" {
		// Nothing was sent: retrying is safe for every request.
		return true
	}
	// A reset or a timeout after the request left: a read can be repeated, a
	// create may have been applied.
	return class == retryRead
}

// permanentTransportError reports failures that a takeover does not cause and
// waiting does not fix: an untrusted certificate, a peer that does not speak
// TLS, a name that does not exist.
func permanentTransportError(err error) bool {
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	var dns *net.DNSError
	return errors.As(err, &verification) || errors.As(err, &unknownAuthority) || errors.As(err, &hostname) ||
		errors.As(err, &invalid) || errors.As(err, &record) || (errors.As(err, &dns) && dns.IsNotFound)
}

func (c *Client) retryableResponse(class retryClass, response *http.Response) (bool, time.Duration) {
	switch response.StatusCode {
	case http.StatusTooManyRequests:
		return true, c.retryAfter(response)
	case http.StatusServiceUnavailable:
		if class == retryRead || refusedBeforeHandling(response) {
			return true, c.retryAfter(response)
		}
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		// A proxy may have forwarded the request before it failed.
		return class == retryRead, 0
	}
	return false, 0
}

// refusedBeforeHandling reads the start of a 503 body to recognise a refusal
// GoVault makes before any handler runs, and puts the bytes back for the
// caller. The body is only compared, never kept or logged.
func refusedBeforeHandling(response *http.Response) bool {
	original := response.Body
	head, err := io.ReadAll(io.LimitReader(original, maxRefusalBody))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), original), original}
	if err != nil {
		return false
	}
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(head, &payload) != nil {
		return false
	}
	_, byError := refusalMessages[payload.Error]
	_, byMessage := refusalMessages[payload.Message]
	return byError || byMessage
}

// retryAfter parses Retry-After as seconds or an HTTP date. An invalid value
// counts as absent.
func (c *Client) retryAfter(response *http.Response) time.Duration {
	value := strings.TrimSpace(response.Header.Get("Retry-After"))
	if value == "" || len(value) > 64 {
		return 0
	}
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if wait := at.Sub(c.retry.now()); wait > 0 {
			return wait
		}
	}
	return 0
}
