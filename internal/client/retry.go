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

	// sealedRetryCap bounds the retrying of "vault is sealed". GoVault unseals
	// before it serves and a persisted HA seal waits for an administrator, so a
	// sealed vault normally needs a person; only a provider switch seals and
	// unseals it within one request, for a moment.
	sealedRetryCap = 5 * time.Second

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
	// a token and may spend a SecretID use, a PKI sign call issues a
	// certificate). One is sent again only when it
	// provably never reached the server (a failed dial) or the server says it
	// refused it before doing anything (429, or a 503 from the seal guard, the
	// persistence gate or a standby instance).
	retryRefusedOnly
	// retryLogin is retryRefusedOnly plus a 503 marked
	// GoVault-Login-Not-Applied, which only logins carry.
	retryLogin
)

const sealedMessage = "vault is sealed"

// The marker of a login 503 that GoVault proves changed nothing: no SecretID
// use spent, no token issued. Only the header counts; the body field, when
// present, must confirm it.
const (
	loginNotAppliedHeader = "GoVault-Login-Not-Applied"
	loginNotAppliedReason = "login_not_applied"
)

// refusalMessages are the 503 answers GoVault gives before any handler runs:
// the seal guard, the persistence gate and a standby instance. A sealed answer
// is retried only for sealedRetryCap.
var refusalMessages = map[string]struct{}{
	sealedMessage:                         {},
	"persistence temporarily unavailable": {},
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
	if c.retry.budget <= 0 {
		request, err := build()
		if err != nil {
			return nil, ErrRequestFailed
		}
		return finish(c.httpClient.Do(request))
	}
	// The budget starts before the first attempt and cuts every attempt at the
	// time left, so a hung handshake or a silent peer cannot outlive it.
	started := c.retry.now()
	deadline := started.Add(c.retry.budget)
	for attempt := 1; ; attempt++ {
		request, err := build()
		if err != nil {
			return nil, ErrRequestFailed
		}
		attemptCtx, cancel := context.WithTimeout(request.Context(), deadline.Sub(c.retry.now()))
		response, err := c.httpClient.Do(request.WithContext(attemptCtx))
		if err != nil {
			cancel()
		} else {
			// The caller reads the body after do returns; closing it ends the attempt.
			response.Body = cancelOnClose{ReadCloser: response.Body, cancel: cancel}
		}
		if ctx.Err() != nil {
			return finish(response, err)
		}
		var retryAfter time.Duration
		var retry, sealed bool
		reason := ""
		if err != nil {
			retry = retryableTransportError(class, err)
			reason = "connection failure"
		} else {
			retry, retryAfter, sealed = c.retryableResponse(class, response)
			reason = "HTTP " + strconv.Itoa(response.StatusCode)
		}
		if !retry {
			return finish(response, err)
		}
		wait := c.backoff(attempt)
		if retryAfter > wait {
			wait = retryAfter
		}
		limit := deadline
		if sealed {
			limit = started.Add(min(sealedRetryCap, c.retry.budget))
		}
		if c.retry.now().Add(wait).After(limit) {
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

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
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

// retryableResponse reports whether the answer may be retried, the wait it
// asks for, and whether it is a sealed vault (retried only briefly).
func (c *Client) retryableResponse(class retryClass, response *http.Response) (bool, time.Duration, bool) {
	switch response.StatusCode {
	case http.StatusTooManyRequests:
		return true, c.retryAfter(response), false
	case http.StatusServiceUnavailable:
		message, refused := refusalBeforeHandling(response)
		if refused && message == "" {
			// Recognised by the login marker alone.
			refused = class == retryLogin
		}
		if class == retryRead || refused {
			return true, c.retryAfter(response), message == sealedMessage
		}
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		// A proxy may have forwarded the request before it failed.
		return class == retryRead, 0, false
	}
	return false, 0, false
}

// refusalBeforeHandling reads the start of a 503 body to recognise a refusal
// GoVault makes before any handler runs, or a login it marks as not applied,
// and puts the bytes back for the caller. The body is only compared, never
// kept or logged. It is called for 503 answers only: a marker on any other
// status is ignored.
func refusalBeforeHandling(response *http.Response) (string, bool) {
	original := response.Body
	head, err := io.ReadAll(io.LimitReader(original, maxRefusalBody))
	response.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), original), original}
	if err != nil {
		return "", false
	}
	var payload struct {
		Error   string          `json:"error"`
		Message string          `json:"message"`
		Reason  json.RawMessage `json:"reason"`
	}
	if json.Unmarshal(head, &payload) != nil {
		return "", false
	}
	for _, message := range []string{payload.Error, payload.Message} {
		if _, ok := refusalMessages[message]; ok {
			return message, true
		}
	}
	return "", markedNotApplied(response.Header, payload.Reason)
}

// markedNotApplied reports a login answer that carries exactly one
// GoVault-Login-Not-Applied header set to "true" and, when the body has a
// reason, the reason "login_not_applied". The header is that of the answer
// itself: redirects are never followed and 1xx headers and trailers are not
// part of it.
func markedNotApplied(header http.Header, reason json.RawMessage) bool {
	values := header.Values(loginNotAppliedHeader)
	if len(values) != 1 || values[0] != "true" {
		return false
	}
	if len(reason) == 0 {
		return true
	}
	var text string
	return json.Unmarshal(reason, &text) == nil && text == loginNotAppliedReason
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
