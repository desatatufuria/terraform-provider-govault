package provider

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	govaultclient "github.com/desatatufuria/terraform-provider-govault/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	providerschema "github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestMetadata(t *testing.T) {
	t.Parallel()

	p := New("1.2.3")()
	var response provider.MetadataResponse
	p.Metadata(context.Background(), provider.MetadataRequest{}, &response)

	if response.TypeName != "govault" {
		t.Fatalf("unexpected type name %q", response.TypeName)
	}
	if response.Version != "1.2.3" {
		t.Fatalf("unexpected version %q", response.Version)
	}
	if RegistryAddress != "registry.terraform.io/desatatufuria/govault" {
		t.Fatalf("unexpected registry address %q", RegistryAddress)
	}
}

func TestSchemaContainsOnlyNonSecretSelectors(t *testing.T) {
	t.Parallel()

	s := providerSchema(t)
	want := map[string]bool{
		"address": true, "auth_method": true, "token_env": true, "ca_cert_file": true,
		"workload_role_ref": true, "workload_assertion_env": true, "workload_assertion_file": true,
		"approle_namespace": true, "retry_timeout_seconds": true,
	}
	if len(s.Attributes) != len(want) {
		t.Fatalf("got %d attributes, want %d: %#v", len(s.Attributes), len(want), s.Attributes)
	}
	for name := range s.Attributes {
		if !want[name] {
			t.Errorf("unexpected provider attribute %q", name)
		}
	}
	if _, exists := s.Attributes["token"]; exists {
		t.Fatal("provider schema must not expose an inline token")
	}
	for _, name := range []string{"role_id", "secret_id"} {
		if _, exists := s.Attributes[name]; exists {
			t.Fatalf("provider schema must not expose %s", name)
		}
	}
}

func TestConfigureRejectsInvalidSelectorsBeforeIO(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		address    any
		authMethod any
		tokenEnv   any
		caCertFile any
		selectors  []any
		wantError  string
	}{
		"unsupported authentication": {
			address:    "https://govault.example.com",
			authMethod: "other",
			tokenEnv:   nil,
			caCertFile: nil,
			wantError:  "Unsupported authentication method",
		},
		"missing address": {
			address:    nil,
			authMethod: "token",
			tokenEnv:   nil,
			caCertFile: nil,
			wantError:  "Missing GoVault address",
		},
		"missing authentication": {
			address:    "https://govault.example.com",
			authMethod: nil,
			tokenEnv:   nil,
			caCertFile: nil,
			wantError:  "Missing authentication method",
		},
		"unknown required selector": {
			address:    tftypes.UnknownValue,
			authMethod: "token",
			tokenEnv:   nil,
			caCertFile: nil,
			wantError:  "Unknown provider configuration",
		},
		"unknown optional selector": {
			address:    "https://govault.example.com",
			authMethod: "token",
			tokenEnv:   tftypes.UnknownValue,
			caCertFile: nil,
			wantError:  "Unknown provider configuration",
		},
		"unknown AppRole namespace": {
			address: "https://govault.example.com", authMethod: appRoleAuth,
			selectors: []any{nil, nil, nil, tftypes.UnknownValue}, wantError: "Unknown provider configuration",
		},
		"empty token environment selector": {
			address:    "https://govault.example.com",
			authMethod: "token",
			tokenEnv:   "",
			caCertFile: nil,
			wantError:  "Missing token environment selector",
		},
		"token rejects workload selector": {
			address: "https://govault.example.com", authMethod: "token", selectors: []any{"role", nil, nil},
			wantError: "Invalid token authentication selectors",
		},
		"token rejects AppRole namespace": {
			address: "https://govault.example.com", authMethod: tokenAuth, selectors: []any{nil, nil, nil, "team-a"},
			wantError: "Invalid token authentication selectors",
		},
		"workload requires role": {
			address: "https://govault.example.com", authMethod: "workload", selectors: []any{nil, "ASSERTION", nil},
			wantError: "Missing workload role reference",
		},
		"workload rejects token selector": {
			address: "https://govault.example.com", authMethod: "workload", tokenEnv: "TOKEN", selectors: []any{"role", "ASSERTION", nil},
			wantError: "Invalid workload authentication selectors",
		},
		"workload rejects AppRole namespace": {
			address: "https://govault.example.com", authMethod: workloadAuth, selectors: []any{"role", "ASSERTION", nil, "team-a"},
			wantError: "Invalid workload authentication selectors",
		},
		"workload requires exactly one source": {
			address: "https://govault.example.com", authMethod: "workload", selectors: []any{"role", nil, nil},
			wantError: "Invalid workload assertion source",
		},
		"workload rejects dual source": {
			address: "https://govault.example.com", authMethod: "workload", selectors: []any{"role", "ASSERTION", "/assertion"},
			wantError: "Invalid workload assertion source",
		},
		"AppRole rejects token selector": {
			address: "https://govault.example.com", authMethod: appRoleAuth, tokenEnv: "TOKEN",
			wantError: "Invalid AppRole authentication selectors",
		},
		"AppRole rejects workload selector": {
			address: "https://govault.example.com", authMethod: appRoleAuth, selectors: []any{"role", nil, nil},
			wantError: "Invalid AppRole authentication selectors",
		},
		"token environment selector outside the GoVault namespace": {
			address: "https://govault.example.com", authMethod: "token", tokenEnv: "AWS_SECRET_ACCESS_KEY",
			wantError: "Invalid token environment selector",
		},
		"token environment selector is only the prefix": {
			address: "https://govault.example.com", authMethod: "token", tokenEnv: "GOVAULT_",
			wantError: "Invalid token environment selector",
		},
		"token environment selector is lower case": {
			address: "https://govault.example.com", authMethod: "token", tokenEnv: "govault_token",
			wantError: "Invalid token environment selector",
		},
		"token environment selector has a forbidden character": {
			address: "https://govault.example.com", authMethod: "token", tokenEnv: "GOVAULT_TOKEN=x",
			wantError: "Invalid token environment selector",
		},
		"workload assertion environment selector outside the GoVault namespace": {
			address: "https://govault.example.com", authMethod: workloadAuth, selectors: []any{"role", "OIDC_TOKEN", nil},
			wantError: "Invalid workload assertion environment selector",
		},
		"workload assertion environment selector is only the prefix": {
			address: "https://govault.example.com", authMethod: workloadAuth, selectors: []any{"role", "GOVAULT_", nil},
			wantError: "Invalid workload assertion environment selector",
		},
		"AppRole rejects empty namespace": {
			address: "https://govault.example.com", authMethod: appRoleAuth, selectors: []any{nil, nil, nil, " "},
			wantError: "Invalid AppRole namespace",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := &goVaultProvider{version: "test", lookupEnv: func(string) (string, bool) {
				t.Fatal("invalid local configuration must not read the environment")
				return "", false
			}}
			s := providerSchema(t)
			request := provider.ConfigureRequest{Config: configFor(s, test.address, test.authMethod, test.tokenEnv, test.caCertFile, test.selectors...)}
			var response provider.ConfigureResponse

			p.Configure(context.Background(), request, &response)

			if response.DataSourceData != nil || response.ResourceData != nil || response.EphemeralResourceData != nil {
				t.Fatal("scaffold must leave all provider data unset")
			}
			if !hasDiagnosticSummary(response.Diagnostics.Errors(), test.wantError) {
				t.Fatalf("missing diagnostic %q in %v", test.wantError, response.Diagnostics)
			}
		})
	}
}

func TestConfigureAuthenticatesUsingOnlySelectedEnvironment(t *testing.T) {
	const token = "gv.selected-token"

	tests := map[string]struct {
		tokenEnv     any
		lookup       func(string) (string, bool)
		wantLookup   string
		wantError    string
		wantRequests int
	}{
		"default selector": {
			tokenEnv:     nil,
			lookup:       mapLookup(map[string]string{defaultTokenEnv: token}),
			wantLookup:   defaultTokenEnv,
			wantRequests: 1,
		},
		"explicit selector": {
			tokenEnv:     "GOVAULT_CUSTOM_TOKEN",
			lookup:       mapLookup(map[string]string{"GOVAULT_CUSTOM_TOKEN": token}),
			wantLookup:   "GOVAULT_CUSTOM_TOKEN",
			wantRequests: 1,
		},
		"no fallback": {
			tokenEnv:     "GOVAULT_CUSTOM_TOKEN",
			lookup:       mapLookup(map[string]string{defaultTokenEnv: token}),
			wantLookup:   "GOVAULT_CUSTOM_TOKEN",
			wantError:    "Missing GoVault token",
			wantRequests: 0,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var requestedEnv string
			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if got := r.Header.Get("Authorization"); got != "Bearer "+token {
					t.Errorf("authorization header = %q", got)
				}
				_, _ = w.Write([]byte(`{"namespace":"team-a"}`))
			}))
			defer server.Close()

			caFile := writeServerCA(t, server)
			p := &goVaultProvider{version: "test", lookupEnv: func(name string) (string, bool) {
				requestedEnv = name
				return test.lookup(name)
			}}
			s := providerSchema(t)
			request := provider.ConfigureRequest{Config: configFor(s, server.URL, "token", test.tokenEnv, caFile)}
			var response provider.ConfigureResponse

			p.Configure(context.Background(), request, &response)

			if requestedEnv != test.wantLookup {
				t.Fatalf("environment lookup = %q, want %q", requestedEnv, test.wantLookup)
			}
			if requests != test.wantRequests {
				t.Fatalf("requests = %d, want %d", requests, test.wantRequests)
			}
			if test.wantError != "" {
				if !hasDiagnosticSummary(response.Diagnostics.Errors(), test.wantError) {
					t.Fatalf("missing diagnostic %q in %v", test.wantError, response.Diagnostics)
				}
				return
			}
			if response.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", response.Diagnostics)
			}
			configuredClient, ok := response.EphemeralResourceData.(*govaultclient.Client)
			if !ok || configuredClient.Namespace() != "team-a" {
				t.Fatalf("unexpected ephemeral provider data: %#v", response.EphemeralResourceData)
			}
			if response.ResourceData != nil || !onlyStateSafeDataSourceData(response.DataSourceData) {
				t.Fatal("data sources get only the parameter and public bundle readers; there is no managed resource data")
			}
		})
	}
}

func TestConfigureWorkloadLoginThenReadsSecret(t *testing.T) {
	const assertion, session = "external-assertion", "gv.workload-session"
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/auth/workload/login":
			if r.Header.Get("Authorization") != "" {
				t.Error("workload login sent authorization header")
			}
			_, _ = w.Write([]byte(`{"token":"` + session + `","access_token":"` + session + `","namespace":"team-a","expires_at":4102444800}`))
		case "/ns/team-a/secrets/item":
			if r.Header.Get("Authorization") != "Bearer "+session {
				t.Errorf("authorization = %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"value":"secret","version":1}`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	}))
	defer server.Close()
	p := &goVaultProvider{lookupEnv: mapLookup(map[string]string{"GOVAULT_OIDC_ASSERTION": assertion})}
	s := providerSchema(t)
	request := provider.ConfigureRequest{Config: configFor(s, server.URL, workloadAuth, nil, writeServerCA(t, server), "role-a", "GOVAULT_OIDC_ASSERTION", nil)}
	var response provider.ConfigureResponse
	p.Configure(context.Background(), request, &response)
	client, ok := response.EphemeralResourceData.(secretReader)
	if response.Diagnostics.HasError() || !ok {
		t.Fatalf("configure diagnostics = %v", response.Diagnostics)
	}
	if _, err := client.ReadSecret(context.Background(), "app/key", 0); err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if strings.Join(paths, ",") != "/auth/workload/login,/ns/team-a/secrets/item" {
		t.Fatalf("paths = %v", paths)
	}
}

func TestConfigureAppRoleRequiresBothFixedEnvironmentCredentials(t *testing.T) {
	tests := map[string]map[string]string{
		"both unset":      {},
		"role ID unset":   {appRoleSecretEnv: "secret-id"},
		"secret ID unset": {appRoleRoleEnv: "role-id"},
		"role ID empty":   {appRoleRoleEnv: " ", appRoleSecretEnv: "secret-id"},
		"secret ID empty": {appRoleRoleEnv: "role-id", appRoleSecretEnv: "\t"},
	}
	for name, environment := range tests {
		t.Run(name, func(t *testing.T) {
			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
			defer server.Close()

			var lookups []string
			p := &goVaultProvider{lookupEnv: func(name string) (string, bool) {
				lookups = append(lookups, name)
				value, ok := environment[name]
				return value, ok
			}}
			s := providerSchema(t)
			request := provider.ConfigureRequest{Config: configFor(s, server.URL, appRoleAuth, nil, writeServerCA(t, server))}
			var response provider.ConfigureResponse
			p.Configure(context.Background(), request, &response)

			if got := strings.Join(lookups, ","); got != appRoleRoleEnv+","+appRoleSecretEnv {
				t.Fatalf("environment lookups = %q", got)
			}
			if requests != 0 {
				t.Fatalf("network requests = %d, want 0", requests)
			}
			if !hasDiagnosticSummary(response.Diagnostics.Errors(), "Missing AppRole credentials") {
				t.Fatalf("diagnostics = %v", response.Diagnostics)
			}
		})
	}
}

func TestConfigureAppRoleLoginThenReadsSecret(t *testing.T) {
	tests := map[string]struct {
		namespace string
		loginPath string
		sessionNS string
	}{
		"root":       {loginPath: "/auth/login", sessionNS: "root"},
		"namespaced": {namespace: "team-a", loginPath: "/ns/team-a/auth/login", sessionNS: "team-a"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			const roleID, secretID, token = "role-id", "secret-id", "gv.approle-session"
			var paths, lookups []string
			loginRequests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				switch r.URL.Path {
				case test.loginPath:
					loginRequests++
					if r.Header.Get("Authorization") != "" {
						t.Error("AppRole login sent authorization header")
					}
					var body struct {
						Method      string `json:"method"`
						Credentials struct {
							RoleID   string `json:"role_id"`
							SecretID string `json:"secret_id"`
						} `json:"credentials"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Fatalf("decode login: %v", err)
					}
					if body.Method != appRoleAuth || body.Credentials.RoleID != roleID || body.Credentials.SecretID != secretID {
						t.Errorf("unexpected login body: %#v", body)
					}
					_, _ = fmt.Fprintf(w, `{"token":%q,"access_token":%q,"namespace":%q,"created_at":2000000000,"expires_at":4102444800}`, token, token, test.sessionNS)
				case "/ns/" + test.sessionNS + "/secrets/item":
					if r.Header.Get("Authorization") != "Bearer "+token {
						t.Errorf("authorization = %q", r.Header.Get("Authorization"))
					}
					_, _ = w.Write([]byte(`{"value":"secret","version":1}`))
				default:
					t.Errorf("unexpected path %q", r.URL.Path)
				}
			}))
			defer server.Close()

			environment := map[string]string{appRoleRoleEnv: roleID, appRoleSecretEnv: secretID}
			p := &goVaultProvider{lookupEnv: func(name string) (string, bool) {
				lookups = append(lookups, name)
				value, ok := environment[name]
				return value, ok
			}}
			s := providerSchema(t)
			request := provider.ConfigureRequest{Config: configFor(s, server.URL, appRoleAuth, nil, writeServerCA(t, server), nil, nil, nil, optionalString(test.namespace))}
			var response provider.ConfigureResponse
			p.Configure(context.Background(), request, &response)
			client, ok := response.EphemeralResourceData.(secretReader)
			if response.Diagnostics.HasError() || !ok {
				t.Fatalf("configure diagnostics = %v", response.Diagnostics)
			}
			if _, err := client.ReadSecret(context.Background(), "app/key", 0); err != nil {
				t.Fatalf("read secret: %v", err)
			}
			if loginRequests != 1 {
				t.Fatalf("login requests = %d, want 1", loginRequests)
			}
			if got := strings.Join(lookups, ","); got != appRoleRoleEnv+","+appRoleSecretEnv {
				t.Fatalf("environment lookups = %q", got)
			}
			if got := strings.Join(paths, ","); got != test.loginPath+",/ns/"+test.sessionNS+"/secrets/item" {
				t.Fatalf("paths = %s", got)
			}
			if response.ResourceData != nil || !onlyStateSafeDataSourceData(response.DataSourceData) {
				t.Fatal("data sources get only the parameter and public bundle readers; there is no managed resource data")
			}
		})
	}
}

func TestConfigureAppRoleDiagnosticsRedactCredentialsAndResponse(t *testing.T) {
	const roleID, secretID, responseSecret = "role-id-canary", "secret-id-canary", "response-canary"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, roleID+" "+secretID+" "+responseSecret)
	}))
	defer server.Close()
	p := &goVaultProvider{lookupEnv: mapLookup(map[string]string{appRoleRoleEnv: roleID, appRoleSecretEnv: secretID})}
	s := providerSchema(t)
	request := provider.ConfigureRequest{Config: configFor(s, server.URL, appRoleAuth, nil, writeServerCA(t, server))}
	var response provider.ConfigureResponse
	p.Configure(context.Background(), request, &response)

	diagnostics := fmt.Sprint(response.Diagnostics)
	if !response.Diagnostics.HasError() {
		t.Fatal("expected AppRole authentication diagnostic")
	}
	for _, canary := range []string{roleID, secretID, responseSecret} {
		if strings.Contains(diagnostics, canary) {
			t.Fatalf("diagnostics leaked %q: %s", canary, diagnostics)
		}
	}
}

func TestConfigureClassifiesLocalAssertionSourceFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local source failure reached network") }))
	defer server.Close()
	p := &goVaultProvider{lookupEnv: mapLookup(nil)}
	s := providerSchema(t)
	request := provider.ConfigureRequest{Config: configFor(s, server.URL, workloadAuth, nil, writeServerCA(t, server), "role-a", "GOVAULT_MISSING_ASSERTION", nil)}
	var response provider.ConfigureResponse
	p.Configure(context.Background(), request, &response)
	if !hasDiagnosticSummary(response.Diagnostics.Errors(), "Invalid workload assertion source") || hasDiagnosticSummary(response.Diagnostics.Errors(), "GoVault workload authentication failed") {
		t.Fatalf("diagnostics = %v", response.Diagnostics)
	}
}

func TestConfigureDiagnosticsRedactTokenAndResponseBody(t *testing.T) {
	const (
		token  = "gv.provider-canary"
		secret = "provider-response-secret"
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(token + " " + secret))
	}))
	defer server.Close()

	p := &goVaultProvider{version: "test", lookupEnv: mapLookup(map[string]string{defaultTokenEnv: token})}
	s := providerSchema(t)
	request := provider.ConfigureRequest{Config: configFor(s, server.URL, "token", nil, writeServerCA(t, server))}
	var response provider.ConfigureResponse
	p.Configure(context.Background(), request, &response)

	if !response.Diagnostics.HasError() {
		t.Fatal("expected authentication diagnostic")
	}
	diagnostics := fmt.Sprint(response.Diagnostics)
	for _, value := range []string{token, secret} {
		if strings.Contains(diagnostics, value) {
			t.Fatalf("diagnostics leaked %q: %s", value, diagnostics)
		}
	}
}

func providerSchema(t *testing.T) providerschema.Schema {
	t.Helper()
	p := New("test")()
	var response provider.SchemaResponse
	p.Schema(context.Background(), provider.SchemaRequest{}, &response)
	if response.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %v", response.Diagnostics)
	}
	return response.Schema
}

func configFor(s providerschema.Schema, address, authMethod, tokenEnv, caCertFile any, workload ...any) tfsdk.Config {
	values := []any{nil, nil, nil, nil, nil}
	copy(values, workload)
	objectType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"address":           tftypes.String,
		"auth_method":       tftypes.String,
		"token_env":         tftypes.String,
		"ca_cert_file":      tftypes.String,
		"approle_namespace": tftypes.String,
		"workload_role_ref": tftypes.String, "workload_assertion_env": tftypes.String, "workload_assertion_file": tftypes.String,
		"retry_timeout_seconds": tftypes.Number,
	}}
	return tfsdk.Config{
		Raw: tftypes.NewValue(objectType, map[string]tftypes.Value{
			"address":                 tftypes.NewValue(tftypes.String, address),
			"auth_method":             tftypes.NewValue(tftypes.String, authMethod),
			"token_env":               tftypes.NewValue(tftypes.String, tokenEnv),
			"ca_cert_file":            tftypes.NewValue(tftypes.String, caCertFile),
			"workload_role_ref":       tftypes.NewValue(tftypes.String, values[0]),
			"workload_assertion_env":  tftypes.NewValue(tftypes.String, values[1]),
			"workload_assertion_file": tftypes.NewValue(tftypes.String, values[2]),
			"approle_namespace":       tftypes.NewValue(tftypes.String, values[3]),
			"retry_timeout_seconds":   tftypes.NewValue(tftypes.Number, values[4]),
		}),
		Schema: s,
	}
}

func TestConfigureRetryTimeoutBoundsRetries(t *testing.T) {
	tests := map[string]struct {
		seconds      any
		wantError    string
		wantRequests int
	}{
		"default retries a takeover": {nil, "", 2},
		"configured budget retries":  {big.NewFloat(5), "", 2},
		"zero disables retries":      {big.NewFloat(0), "GoVault authentication failed", 1},
		"negative is rejected":       {big.NewFloat(-1), "Invalid retry timeout", 0},
		"longer than an hour":        {big.NewFloat(3601), "Invalid retry timeout", 0},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				if requests == 1 {
					// A standby answers while the takeover runs.
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"message":"this instance is a standby: another instance is active"}`))
					return
				}
				_, _ = w.Write([]byte(`{"namespace":"team-a"}`))
			}))
			defer server.Close()
			p := &goVaultProvider{version: "test", lookupEnv: mapLookup(map[string]string{defaultTokenEnv: "gv.retry-token"})}
			s := providerSchema(t)
			request := provider.ConfigureRequest{Config: configFor(s, server.URL, tokenAuth, nil, writeServerCA(t, server), nil, nil, nil, nil, test.seconds)}
			var response provider.ConfigureResponse
			p.Configure(context.Background(), request, &response)
			if requests != test.wantRequests {
				t.Fatalf("requests = %d, want %d", requests, test.wantRequests)
			}
			if test.wantError == "" {
				if response.Diagnostics.HasError() {
					t.Fatalf("unexpected diagnostics: %v", response.Diagnostics)
				}
				return
			}
			if !hasDiagnosticSummary(response.Diagnostics.Errors(), test.wantError) {
				t.Fatalf("missing diagnostic %q in %v", test.wantError, response.Diagnostics)
			}
		})
	}
}

// noRetries keeps tests of one failed answer to one request; retries have their
// own tests.
func noRetries() *time.Duration {
	zero := time.Duration(0)
	return &zero
}

func optionalString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func hasDiagnosticSummary(diagnostics diag.Diagnostics, want string) bool {
	for _, diagnostic := range diagnostics {
		if strings.Contains(diagnostic.Summary(), want) {
			return true
		}
	}
	return false
}

func mapLookup(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func writeServerCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	certificate := server.Certificate()
	if certificate == nil {
		t.Fatal("test server has no certificate")
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return path
}

// onlyStateSafeDataSourceData reports whether data holds the parameter and public
// bundle readers and nothing that could read secrets or sign certificates.
func onlyStateSafeDataSourceData(data any) bool {
	_, bundles := data.(bundleReader)
	_, parameters := data.(parameterReader)
	_, values := data.(valueReader)
	_, secrets := data.(secretReader)
	_, signer := data.(certificateSigner)
	return bundles && parameters && !secrets && !values && !signer
}
