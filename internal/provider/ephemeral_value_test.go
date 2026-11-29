package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	govaultclient "github.com/desatatufuria/terraform-provider-govault/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestValueEphemeralMetadataSchemaAndConfigure(t *testing.T) {
	resource := newValueEphemeralResource().(*valueEphemeralResource)
	var metadata ephemeral.MetadataResponse
	resource.Metadata(context.Background(), ephemeral.MetadataRequest{ProviderTypeName: "govault"}, &metadata)
	if metadata.TypeName != "govault_value" {
		t.Fatalf("type = %q", metadata.TypeName)
	}
	var response ephemeral.SchemaResponse
	resource.Schema(context.Background(), ephemeral.SchemaRequest{}, &response)
	attributes := response.Schema.Attributes
	if len(attributes) != 4 || !attributes["name"].IsRequired() {
		t.Fatalf("attributes = %#v", attributes)
	}
	for _, name := range []string{"kind", "value", "version"} {
		if !attributes[name].IsComputed() {
			t.Errorf("%s must be computed", name)
		}
	}
	if !attributes["value"].IsSensitive() || !attributes["version"].IsSensitive() {
		t.Error("value and version must be sensitive")
	}
	var configured ephemeral.ConfigureResponse
	resource.Configure(context.Background(), ephemeral.ConfigureRequest{}, &configured)
	if configured.Diagnostics.HasError() {
		t.Fatal("nil provider data must be accepted")
	}
	resource.Configure(context.Background(), ephemeral.ConfigureRequest{ProviderData: "wrong"}, &configured)
	if !configured.Diagnostics.HasError() {
		t.Fatal("wrong provider data must fail")
	}
}

func TestValueEphemeralOpen(t *testing.T) {
	const canary = "gv.value-token-canary"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/whoami" {
			_, _ = w.Write([]byte(`{"namespace":"team-a"}`))
			return
		}
		if r.URL.Path != "/ns/team-a/values/item" {
			t.Errorf("request URL = %s", r.URL.String())
		}
		switch r.URL.Query().Get("name") {
		case "app/key":
			_, _ = w.Write([]byte(`{"name":"app/key","kind":"secret","value":"secret-canary","version":3}`))
		case "app/sensitive":
			_, _ = w.Write([]byte(`{"name":"app/sensitive","kind":"secret","value":"","version":1,"sensitive":true,"value_withheld":true}`))
		case "denied":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(canary))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(canary))
		}
	}))
	defer server.Close()
	client, err := govaultclient.New(govaultclient.Config{Address: server.URL, Token: canary, CACertFile: writeServerCA(t, server)})
	if err != nil || client.Authenticate(context.Background()) != nil {
		t.Fatalf("configure client: %v", err)
	}
	resource := &valueEphemeralResource{client: client}
	var schemaResponse ephemeral.SchemaResponse
	resource.Schema(context.Background(), ephemeral.SchemaRequest{}, &schemaResponse)

	request, response := valueOpenData(schemaResponse.Schema, "app/key")
	resource.Open(context.Background(), request, &response)
	if response.Diagnostics.HasError() {
		t.Fatalf("open diagnostics: %v", response.Diagnostics)
	}
	var result valueEphemeralModel
	if diagnostics := response.Result.Get(context.Background(), &result); diagnostics.HasError() ||
		result.Kind != types.StringValue("secret") || result.Value != types.StringValue("secret-canary") || result.Version != types.Int64Value(3) {
		t.Fatalf("result = %#v, diagnostics = %v", result, diagnostics)
	}

	for name, want := range map[string]string{
		"app/sensitive": "withheld",
		"denied":        "not allowed to read",
		"missing":       "No secret or parameter",
	} {
		request, response := valueOpenData(schemaResponse.Schema, name)
		resource.Open(context.Background(), request, &response)
		if !response.Diagnostics.HasError() {
			t.Fatalf("%s must fail", name)
		}
		detail := response.Diagnostics.Errors()[0].Detail()
		if !strings.Contains(detail, want) || strings.Contains(detail, canary) {
			t.Errorf("%s detail = %q", name, detail)
		}
		var failed valueEphemeralModel
		if diagnostics := response.Result.Get(context.Background(), &failed); diagnostics.HasError() || !failed.Value.IsNull() {
			t.Errorf("%s must leave no value: %#v", name, failed)
		}
	}

	request, response = valueOpenData(schemaResponse.Schema, tftypes.UnknownValue)
	resource.Open(context.Background(), request, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("unknown name must fail")
	}
}

func TestValueEphemeralOpenWithoutClientFails(t *testing.T) {
	var response ephemeral.OpenResponse
	(&valueEphemeralResource{}).Open(context.Background(), ephemeral.OpenRequest{}, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("open without configured client must fail")
	}
}

func TestWorkloadSessionReadValueAuthenticatesFirst(t *testing.T) {
	logins := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/workload/login":
			logins++
			_, _ = w.Write([]byte(`{"token":"gv.session","access_token":"gv.session","namespace":"team-a","expires_at":` + itoaUnix(time.Now().Add(time.Hour)) + `}`))
		case "/ns/team-a/values/item":
			_, _ = w.Write([]byte(`{"name":"app/key","kind":"parameter","value":"v","version":1}`))
		default:
			t.Errorf("unexpected request %s", r.URL.String())
		}
	}))
	defer server.Close()
	client, err := govaultclient.NewProtocolClient(govaultclient.Config{Address: server.URL, CACertFile: writeServerCA(t, server)})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	session := newWorkloadSession(client, "wr_ref", func() (string, error) { return "assertion", nil })
	value, err := session.ReadValue(context.Background(), "app/key")
	if err != nil || value.Value != "v" || logins != 1 {
		t.Fatalf("value = %+v, err = %v, logins = %d", value, err, logins)
	}
}

func itoaUnix(at time.Time) string { return strconv.FormatInt(at.Unix(), 10) }

func valueOpenData(resourceSchema schema.Schema, name any) (ephemeral.OpenRequest, ephemeral.OpenResponse) {
	objectType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"name": tftypes.String, "kind": tftypes.String, "value": tftypes.String, "version": tftypes.Number}}
	raw := tftypes.NewValue(objectType, map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, name), "kind": tftypes.NewValue(tftypes.String, nil),
		"value": tftypes.NewValue(tftypes.String, nil), "version": tftypes.NewValue(tftypes.Number, nil),
	})
	return ephemeral.OpenRequest{Config: tfsdk.Config{Raw: raw, Schema: resourceSchema}}, ephemeral.OpenResponse{Result: tfsdk.EphemeralResultData{Raw: raw, Schema: resourceSchema}}
}
