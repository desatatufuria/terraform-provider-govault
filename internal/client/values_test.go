package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func valueTestClient(t *testing.T, status int, body string, requests *[]string) *Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*requests = append(*requests, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	client, err := New(Config{Address: server.URL, Token: "gv.token", RetryTimeout: noRetries()})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.httpClient = server.Client()
	client.namespace = "team a"
	return client
}

func TestReadValue(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want Value
	}{
		"secret":          {`{"name":"app/key","kind":"secret","value":"s3","version":4,"revision":"r"}`, Value{Kind: "secret", Value: "s3", Version: 4}},
		"parameter":       {`{"name":"app/key","kind":"parameter","value":"debug","version":2}`, Value{Kind: "parameter", Value: "debug", Version: 2}},
		"empty parameter": {`{"name":"app/key","kind":"parameter","value":"","version":1}`, Value{Kind: "parameter", Version: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			var requests []string
			client := valueTestClient(t, http.StatusOK, tc.body, &requests)
			value, err := client.ReadValue(context.Background(), "app/key")
			if err != nil || value != tc.want {
				t.Fatalf("value = %+v, err = %v", value, err)
			}
			if len(requests) != 1 || requests[0] != "GET /ns/team%20a/values/item?name=app%2Fkey Bearer gv.token" {
				t.Fatalf("requests = %q", requests)
			}
		})
	}
}

func TestReadValueFailures(t *testing.T) {
	const canary = "raw-body-canary"
	for name, tc := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"withheld":       {200, `{"name":"app/key","kind":"secret","value":"","version":1,"sensitive":true,"value_withheld":true}`, ErrValueWithheld},
		"bad request":    {400, canary, ErrInvalidRequest},
		"unauthorized":   {401, canary, ErrUnauthorized},
		"forbidden":      {403, canary, ErrForbidden},
		"not found":      {404, canary, ErrNotFound},
		"rate limited":   {429, canary, ErrRateLimited},
		"sealed":         {503, canary, ErrServiceUnavailable},
		"server error":   {500, canary, ErrUnexpectedStatus},
		"redirect":       {302, canary, ErrUnexpectedStatus},
		"not json":       {200, canary, ErrInvalidResponse},
		"trailing":       {200, `{"name":"app/key","kind":"secret","value":"v","version":1}{}`, ErrInvalidResponse},
		"other name":     {200, `{"name":"app/other","kind":"secret","value":"v","version":1}`, ErrInvalidResponse},
		"unknown kind":   {200, `{"name":"app/key","kind":"certificate","value":"v","version":1}`, ErrInvalidResponse},
		"no version":     {200, `{"name":"app/key","kind":"secret","value":"v"}`, ErrInvalidResponse},
		"no value":       {200, `{"name":"app/key","kind":"parameter","version":1}`, ErrInvalidResponse},
		"empty secret":   {200, `{"name":"app/key","kind":"secret","value":"","version":1}`, ErrInvalidResponse},
		"oversized body": {200, strings.Repeat(" ", maxSecretBody+1), ErrInvalidResponse},
	} {
		t.Run(name, func(t *testing.T) {
			var requests []string
			client := valueTestClient(t, tc.status, tc.body, &requests)
			value, err := client.ReadValue(context.Background(), "app/key")
			if !errors.Is(err, tc.want) || value != (Value{}) {
				t.Fatalf("value = %+v, err = %v, want %v", value, err, tc.want)
			}
			if strings.Contains(err.Error(), canary) || len(requests) != 1 {
				t.Fatalf("error = %v, requests = %d", err, len(requests))
			}
		})
	}
}

func TestReadValueRejectsInvalidInput(t *testing.T) {
	var requests []string
	client := valueTestClient(t, http.StatusOK, `{}`, &requests)
	if _, err := client.ReadValue(context.Background(), "  "); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("blank name error = %v", err)
	}
	client.namespace = ""
	if _, err := client.ReadValue(context.Background(), "app/key"); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("no namespace error = %v", err)
	}
	if len(requests) != 0 {
		t.Fatalf("requests = %q", requests)
	}
}
