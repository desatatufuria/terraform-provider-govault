package client

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// The login marker says nothing about a sign call.
func TestSignCSRIgnoresTheLoginNotAppliedMarker(t *testing.T) {
	t.Parallel()

	marked := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(loginNotAppliedHeader, "true")
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	handler, requests := failThenServe(1, marked, statusAnswer(http.StatusCreated, "", testSignBody))
	client := readClient(t, handler)
	installFakeRetry(client, time.Minute)
	_, err := client.SignCSR(context.Background(), "", "web", SignRequest{CSRPEM: "csr", CommonName: "api.example.test"})
	if err == nil || requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, requests.Load())
	}
}

// pem.Decode skips what it cannot parse; nothing skipped may reach state.
func TestOnlyCertificatesRejectsSkippedText(t *testing.T) {
	t.Parallel()

	certificate := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	for name, data := range map[string]string{
		"leading text":    "secret\n" + certificate,
		"broken block":    "-----BEGIN PRIVATE KEY-----\n!!!\n" + certificate,
		"between blocks":  certificate + "secret\n" + certificate,
		"broken as first": "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n!!!\n" + certificate,
	} {
		if onlyCertificates([]byte(data)) {
			t.Errorf("accepted %s", name)
		}
	}
	if !onlyCertificates([]byte("\n" + certificate + "\n" + certificate)) {
		t.Error("rejected two certificates")
	}
}
