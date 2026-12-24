package provider

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	govaultclient "github.com/desatatufuria/terraform-provider-govault/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const (
	// RegistryAddress is the fully-qualified Terraform Registry provider address.
	RegistryAddress  = "registry.terraform.io/desatatufuria/govault"
	defaultTokenEnv  = "GOVAULT_TOKEN"
	appRoleRoleEnv   = "GOVAULT_ROLE_ID"
	appRoleSecretEnv = "GOVAULT_SECRET_ID"
	tokenAuth        = "token"
	workloadAuth     = "workload"
	appRoleAuth      = "approle"
)

// envSelectorPattern is the only shape of environment variable name that
// token_env and workload_assertion_env may select. The provider configuration
// can be written by someone who does not control the runner, so a selector must
// never reach a variable that GoVault did not put there (cloud keys, CI tokens):
// the selected value is sent to the configured address.
var envSelectorPattern = regexp.MustCompile(`^GOVAULT_[A-Z0-9_]+$`)

const envSelectorRule = "must start with GOVAULT_ and use only upper case letters, digits and underscores"

func validEnvSelector(name string) bool { return envSelectorPattern.MatchString(name) }

var (
	_ provider.Provider                       = (*goVaultProvider)(nil)
	_ provider.ProviderWithEphemeralResources = (*goVaultProvider)(nil)
)

type goVaultProvider struct {
	version   string
	lookupEnv func(string) (string, bool)
}

type providerModel struct {
	Address               types.String `tfsdk:"address"`
	AuthMethod            types.String `tfsdk:"auth_method"`
	TokenEnv              types.String `tfsdk:"token_env"`
	WorkloadRoleRef       types.String `tfsdk:"workload_role_ref"`
	WorkloadAssertionEnv  types.String `tfsdk:"workload_assertion_env"`
	WorkloadAssertionFile types.String `tfsdk:"workload_assertion_file"`
	AppRoleNamespace      types.String `tfsdk:"approle_namespace"`
	CACertFile            types.String `tfsdk:"ca_cert_file"`
	RetryTimeoutSeconds   types.Int64  `tfsdk:"retry_timeout_seconds"`
}

// maxRetryTimeoutSeconds is the largest retry_timeout_seconds accepted.
var maxRetryTimeoutSeconds = int64(govaultclient.MaxRetryTimeout / time.Second)

// New returns a provider factory for Terraform protocol servers and tests.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &goVaultProvider{version: version, lookupEnv: os.LookupEnv}
	}
}

func (p *goVaultProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "govault"
	resp.Version = p.version
}

func (p *goVaultProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Configure the GoVault provider with explicit token, workload, or AppRole authentication, verified TLS, and server-derived namespace authority.",
		Attributes: map[string]schema.Attribute{
			"address": schema.StringAttribute{
				Description: "Base HTTPS address of the GoVault API.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"auth_method": schema.StringAttribute{
				Description: "Explicit authentication method: token, workload, or approle.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.OneOf(tokenAuth, workloadAuth, appRoleAuth),
				},
			},
			"token_env": schema.StringAttribute{
				Description: "Token mode only: name of the environment variable that supplies the GoVault token. This is a selector, not the token value. The name must start with GOVAULT_.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.RegexMatches(envSelectorPattern, "must start with GOVAULT_ and use only upper case letters, digits and underscores"),
				},
			},
			"workload_role_ref": schema.StringAttribute{Optional: true, Description: "Workload mode only: server-defined GoVault workload role reference."},
			"workload_assertion_env": schema.StringAttribute{
				Optional: true, Description: "Workload mode only: name of the environment variable supplying the assertion. The name must start with GOVAULT_.",
				Validators: []validator.String{stringvalidator.RegexMatches(envSelectorPattern, "must start with GOVAULT_ and use only upper case letters, digits and underscores")},
			},
			"workload_assertion_file": schema.StringAttribute{Optional: true, Description: "Workload mode only: path to a protected regular assertion file on Unix-like systems. File assertions are unsupported on Windows."},
			"approle_namespace": schema.StringAttribute{
				Optional: true, Description: "AppRole mode only: optional GoVault namespace containing the AppRole.",
				Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"retry_timeout_seconds": schema.Int64Attribute{
				Description: "Optional. Seconds one operation may spend retrying while GoVault fails over to a standby instance (default 60, at most 3600; 0 disables retries). " +
					"Reads are retried on connection failures, timeouts and HTTP 429, 502, 503 and 504, honouring Retry-After. " +
					"PKI certificate requests issue a certificate and logins issue a session, so they are retried only when the request never reached GoVault (the connection was refused) or GoVault refused it before doing anything (429, 503 from a sealed vault, a standby instance or unavailable persistence, or, for a login, a 503 carrying the header GoVault-Login-Not-Applied: true, which GoVault sends only when it proves the login spent no SecretID use and issued no token). A sealed vault is retried for 5 seconds at most. Any other login 503, such as \"authentication temporarily unavailable\" without that header, is not retried because the SecretID use may already be spent: that login fails, as it does with a GoVault server that does not send the header. Every attempt is cut at the time left in the budget.",
				Optional: true,
				Validators: []validator.Int64{
					int64validator.Between(0, maxRetryTimeoutSeconds),
				},
			},
			"ca_cert_file": schema.StringAttribute{
				Description: "Optional path to a PEM-encoded CA certificate file used to verify GoVault. It must be a regular file of at most 1 MiB and it is added to the system trust roots, not substituted for them.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
		},
	}
}

func (p *goVaultProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(validateKnownConfiguration(config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if config.Address.IsNull() {
		resp.Diagnostics.AddError("Missing GoVault address", "The provider address must be configured.")
	}
	if config.AuthMethod.IsNull() {
		resp.Diagnostics.AddError("Missing authentication method", "The provider auth_method must be configured.")
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}

	lookupEnv := p.lookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	configuredClient := p.configureClient(ctx, config, lookupEnv, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.EphemeralResourceData = configuredClient
	// Data sources land in state, so they only get the parameter and public PKI readers.
	resp.DataSourceData = dataSourceClient{parameterReader: configuredClient, bundleReader: configuredClient}
}

func (p *goVaultProvider) configureClient(ctx context.Context, config providerModel, lookupEnv func(string) (string, bool), diagnostics *diag.Diagnostics) govaultAPI {
	var retryTimeout *time.Duration
	if !config.RetryTimeoutSeconds.IsNull() {
		seconds := config.RetryTimeoutSeconds.ValueInt64()
		if seconds < 0 || seconds > maxRetryTimeoutSeconds {
			diagnostics.AddError("Invalid retry timeout", "retry_timeout_seconds must be between 0 and 3600.")
			return nil
		}
		budget := time.Duration(seconds) * time.Second
		retryTimeout = &budget
	}
	method := config.AuthMethod.ValueString()
	if method != tokenAuth && method != workloadAuth && method != appRoleAuth {
		diagnostics.AddError("Unsupported authentication method", "The provider auth_method must be \"token\", \"workload\", or \"approle\".")
		return nil
	}
	if method == tokenAuth {
		if !config.WorkloadRoleRef.IsNull() || !config.WorkloadAssertionEnv.IsNull() || !config.WorkloadAssertionFile.IsNull() || !config.AppRoleNamespace.IsNull() {
			diagnostics.AddError("Invalid token authentication selectors", "Workload and AppRole selectors cannot be configured when auth_method is token.")
			return nil
		}
		tokenEnv := defaultTokenEnv
		if !config.TokenEnv.IsNull() {
			tokenEnv = config.TokenEnv.ValueString()
		}
		if strings.TrimSpace(tokenEnv) == "" {
			diagnostics.AddError("Missing token environment selector", "The provider token_env must name exactly one environment variable.")
			return nil
		}
		if !validEnvSelector(tokenEnv) {
			diagnostics.AddError("Invalid token environment selector", "The provider token_env "+envSelectorRule+".")
			return nil
		}
		token, ok := lookupEnv(tokenEnv)
		if !ok || strings.TrimSpace(token) == "" {
			diagnostics.AddError("Missing GoVault token", "The environment variable selected by token_env is not set or is empty.")
			return nil
		}
		client, err := govaultclient.New(govaultclient.Config{Address: config.Address.ValueString(), Token: token, CACertFile: config.CACertFile.ValueString(), RetryTimeout: retryTimeout})
		if err != nil {
			diagnostics.AddError("Invalid GoVault client configuration", err.Error())
			return nil
		}
		if err := client.Authenticate(ctx); err != nil {
			diagnostics.AddError("GoVault authentication failed", err.Error())
			return nil
		}
		return client
	}
	if method == workloadAuth && (!config.TokenEnv.IsNull() || !config.AppRoleNamespace.IsNull()) {
		diagnostics.AddError("Invalid workload authentication selectors", "Token and AppRole selectors cannot be configured when auth_method is workload.")
		return nil
	}
	if method == appRoleAuth {
		if !config.TokenEnv.IsNull() || !config.WorkloadRoleRef.IsNull() || !config.WorkloadAssertionEnv.IsNull() || !config.WorkloadAssertionFile.IsNull() {
			diagnostics.AddError("Invalid AppRole authentication selectors", "Token and workload selectors cannot be configured when auth_method is approle.")
			return nil
		}
		if !config.AppRoleNamespace.IsNull() && strings.TrimSpace(config.AppRoleNamespace.ValueString()) == "" {
			diagnostics.AddError("Invalid AppRole namespace", "approle_namespace must be non-empty when configured.")
			return nil
		}
		roleID, roleOK := lookupEnv(appRoleRoleEnv)
		secretID, secretOK := lookupEnv(appRoleSecretEnv)
		if !roleOK || !secretOK || strings.TrimSpace(roleID) == "" || strings.TrimSpace(secretID) == "" {
			diagnostics.AddError("Missing AppRole credentials", "GOVAULT_ROLE_ID and GOVAULT_SECRET_ID must both be set and non-empty.")
			return nil
		}
		client, err := govaultclient.NewProtocolClient(govaultclient.Config{Address: config.Address.ValueString(), CACertFile: config.CACertFile.ValueString(), RetryTimeout: retryTimeout})
		if err != nil {
			diagnostics.AddError("Invalid GoVault client configuration", err.Error())
			return nil
		}
		session, err := client.LoginAppRole(ctx, config.AppRoleNamespace.ValueString(), roleID, secretID)
		if err != nil {
			diagnostics.AddError("GoVault AppRole authentication failed", err.Error())
			return nil
		}
		if err := client.InstallAppRoleSession(session); err != nil {
			diagnostics.AddError("Invalid GoVault AppRole session", err.Error())
			return nil
		}
		return client
	}
	roleRef := config.WorkloadRoleRef.ValueString()
	if config.WorkloadRoleRef.IsNull() || strings.TrimSpace(roleRef) == "" {
		diagnostics.AddError("Missing workload role reference", "workload_role_ref must be configured and non-empty.")
		return nil
	}
	if config.WorkloadAssertionEnv.IsNull() == config.WorkloadAssertionFile.IsNull() {
		diagnostics.AddError("Invalid workload assertion source", "Configure exactly one workload assertion source.")
		return nil
	}
	if !config.WorkloadAssertionEnv.IsNull() && strings.TrimSpace(config.WorkloadAssertionEnv.ValueString()) != "" && !validEnvSelector(config.WorkloadAssertionEnv.ValueString()) {
		diagnostics.AddError("Invalid workload assertion environment selector", "The provider workload_assertion_env "+envSelectorRule+".")
		return nil
	}
	client, err := govaultclient.NewProtocolClient(govaultclient.Config{Address: config.Address.ValueString(), CACertFile: config.CACertFile.ValueString(), RetryTimeout: retryTimeout})
	if err != nil {
		diagnostics.AddError("Invalid GoVault client configuration", err.Error())
		return nil
	}
	session := newWorkloadSession(client, roleRef, func() (string, error) { return readWorkloadAssertion(config, lookupEnv) })
	if err := session.authenticate(ctx); err != nil {
		var sourceError assertionSourceError
		if errors.As(err, &sourceError) {
			diagnostics.AddError("Invalid workload assertion source", err.Error())
		} else {
			diagnostics.AddError("GoVault workload authentication failed", err.Error())
		}
		return nil
	}
	return session
}

func (p *goVaultProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newParameterDataSource, newParametersDataSource, newPKIBundleDataSource}
}

func (p *goVaultProvider) Resources(context.Context) []func() resource.Resource {
	return nil
}

func (p *goVaultProvider) EphemeralResources(context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{newSecretEphemeralResource, newValueEphemeralResource, newPKICertificateEphemeralResource}
}

func validateKnownConfiguration(config providerModel) diag.Diagnostics {
	values := map[string]attr.Value{
		"address":                 config.Address,
		"auth_method":             config.AuthMethod,
		"token_env":               config.TokenEnv,
		"workload_role_ref":       config.WorkloadRoleRef,
		"workload_assertion_env":  config.WorkloadAssertionEnv,
		"workload_assertion_file": config.WorkloadAssertionFile,
		"approle_namespace":       config.AppRoleNamespace,
		"ca_cert_file":            config.CACertFile,
		"retry_timeout_seconds":   config.RetryTimeoutSeconds,
	}

	var diagnostics diag.Diagnostics
	for name, value := range values {
		if value.IsUnknown() {
			diagnostics.AddError(
				"Unknown provider configuration",
				"The provider cannot be configured while "+name+" is unknown. Use a value that is available during provider configuration.",
			)
		}
	}
	return diagnostics
}

// dataSourceClient narrows the configured client to what a data source may read:
// non-secret parameters and the unauthenticated public PKI certificates. A data
// source lands in state, so it can never reach secrets or sign certificates.
type dataSourceClient struct {
	parameterReader
	bundleReader
}
