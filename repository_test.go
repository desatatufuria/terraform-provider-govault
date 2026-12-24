package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/desatatufuria/terraform-provider-govault/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

func TestProtocol6ProviderSchema(t *testing.T) {
	t.Parallel()

	server, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	if err != nil {
		t.Fatalf("create protocol 6 server: %v", err)
	}
	response, err := server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("get provider schema: %v", err)
	}
	if len(response.Diagnostics) != 0 {
		t.Fatalf("protocol diagnostics: %v", response.Diagnostics)
	}
	if response.Provider == nil {
		t.Fatal("protocol 6 server returned no provider schema")
	}
	if len(response.ResourceSchemas) != 0 {
		t.Fatal("provider must not register managed resources")
	}
	if len(response.DataSourceSchemas) != 3 || response.DataSourceSchemas["govault_parameter"] == nil || response.DataSourceSchemas["govault_parameters"] == nil || response.DataSourceSchemas["govault_pki_bundle"] == nil {
		t.Fatalf("unexpected data source schemas: %#v", response.DataSourceSchemas)
	}
	for name, source := range response.DataSourceSchemas {
		for _, attribute := range source.Block.Attributes {
			if attribute.Sensitive {
				t.Errorf("%s.%s: data sources hold non-secret data by design", name, attribute.Name)
			}
		}
	}
	if len(response.EphemeralResourceSchemas) != 3 || response.EphemeralResourceSchemas["govault_secret"] == nil || response.EphemeralResourceSchemas["govault_value"] == nil || response.EphemeralResourceSchemas["govault_pki_certificate"] == nil {
		t.Fatalf("unexpected ephemeral schemas: %#v", response.EphemeralResourceSchemas)
	}
}

func TestRegistryManifestDeclaresOnlyProtocol6(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("terraform-registry-manifest.json")
	if err != nil {
		t.Fatalf("read registry manifest: %v", err)
	}
	var manifest struct {
		Version  int `json:"version"`
		Metadata struct {
			ProtocolVersions []string `json:"protocol_versions"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("parse registry manifest: %v", err)
	}
	if manifest.Version != 1 || len(manifest.Metadata.ProtocolVersions) != 1 || manifest.Metadata.ProtocolVersions[0] != "6.0" {
		t.Fatalf("unexpected registry manifest: %+v", manifest)
	}
}

func TestRepositoryDocumentsFrozenIdentityAndFloor(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"README.md", "examples/provider/provider.tf"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		content := string(data)
		if !strings.Contains(content, ">= 1.10.0") {
			t.Errorf("%s does not document the Terraform 1.10 floor", file)
		}
		if !strings.Contains(content, "desatatufuria/govault") {
			t.Errorf("%s does not contain the Registry namespace and type", file)
		}
		if strings.Contains(content, "token =") {
			t.Errorf("%s must not show an inline token", file)
		}
	}
}

func TestRepositoryDocumentsEnvironmentOnlyAppRole(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"README.md", "examples/provider/provider.tf", "docs/index.md"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		content := string(data)
		for _, required := range []string{`auth_method`, `approle`} {
			if !strings.Contains(content, required) {
				t.Errorf("%s does not document AppRole %q", file, required)
			}
		}
		for _, forbidden := range []string{`role_id =`, `secret_id =`, `GOVAULT_ROLE_ID =`, `GOVAULT_SECRET_ID =`} {
			if strings.Contains(strings.ToLower(content), strings.ToLower(forbidden)) {
				t.Errorf("%s implies AppRole credentials belong in HCL: %q", file, forbidden)
			}
		}
	}
}

func TestRepositoryDocumentsPKIKeyHandling(t *testing.T) {
	t.Parallel()

	for _, file := range []string{
		"README.md", "docs/ephemeral-resources/pki_certificate.md", "docs/data-sources/pki_bundle.md",
		"examples/ephemeral-resources/govault_pki_certificate/ephemeral-resource.tf", "examples/data-sources/govault_pki_bundle/data-source.tf",
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if strings.Contains(string(data), "BEGIN") {
			t.Errorf("%s must not contain PEM material", file)
		}
	}
	for _, file := range []string{"README.md", "examples/ephemeral-resources/govault_pki_certificate/ephemeral-resource.tf"} {
		data, _ := os.ReadFile(file)
		if !strings.Contains(string(data), "write-only") {
			t.Errorf("%s must warn that the private key only goes to write-only destinations", file)
		}
	}
}
