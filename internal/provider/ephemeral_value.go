package provider

import (
	"context"
	"errors"

	govaultclient "github.com/desatatufuria/terraform-provider-govault/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ ephemeral.EphemeralResource              = (*valueEphemeralResource)(nil)
	_ ephemeral.EphemeralResourceWithConfigure = (*valueEphemeralResource)(nil)
)

// valueEphemeralResource reads one name that may hold a secret or a parameter.
// It is ephemeral, never a data source: the answer may be a secret.
type valueEphemeralResource struct{ client valueReader }

type valueEphemeralModel struct {
	Name    types.String `tfsdk:"name"`
	Kind    types.String `tfsdk:"kind"`
	Value   types.String `tfsdk:"value"`
	Version types.Int64  `tfsdk:"version"`
}

func newValueEphemeralResource() ephemeral.EphemeralResource { return &valueEphemeralResource{} }

func (r *valueEphemeralResource) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_value"
}

func (r *valueEphemeralResource) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Read the current value of one name, whether GoVault holds it as a secret or as a parameter, without storing it in Terraform state.",
		Attributes: map[string]schema.Attribute{
			"name":    schema.StringAttribute{Required: true, Description: "Slash-delimited name of a secret or a parameter.", Validators: []validator.String{stringvalidator.LengthAtLeast(1)}},
			"kind":    schema.StringAttribute{Computed: true, Description: "What holds the name: \"secret\" or \"parameter\"."},
			"value":   schema.StringAttribute{Computed: true, Sensitive: true, Description: "Ephemeral current value."},
			"version": schema.Int64Attribute{Computed: true, Sensitive: true, Description: "Version returned by GoVault."},
		},
	}
}

func (r *valueEphemeralResource) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(valueReader)
	if !ok {
		resp.Diagnostics.AddError("Invalid GoVault client", "The provider supplied unexpected ephemeral resource data.")
		return
	}
	r.client = client
}

func (r *valueEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	if r.client == nil {
		resp.Diagnostics.AddError("GoVault client unavailable", "Configure the provider before opening govault_value.")
		return
	}
	var config valueEphemeralModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.Name.IsUnknown() {
		resp.Diagnostics.AddError("Unknown value name", "The name must be known before govault_value can be opened.")
		return
	}
	value, err := r.client.ReadValue(ctx, config.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to read GoVault value", valueFailureDetail(err))
		return
	}
	config.Kind = types.StringValue(value.Kind)
	config.Value = types.StringValue(value.Value)
	config.Version = types.Int64Value(value.Version)
	resp.Diagnostics.Append(resp.Result.Set(ctx, &config)...)
}

// valueFailureDetail turns a client error class into an actionable message.
// It adds no response body and no credential; err itself carries only a class.
func valueFailureDetail(err error) string {
	switch {
	case errors.Is(err, govaultclient.ErrValueWithheld):
		return "The name holds a sensitive secret and its value was withheld from this session. GoVault does not give sensitive values to a person's session through this read; use a machine identity that is allowed to read sensitive secrets. " + err.Error()
	case errors.Is(err, govaultclient.ErrForbidden):
		return "The authenticated identity is not allowed to read this name: no policy grants it, the secret has expired, or it is sensitive and the identity may not read sensitive secrets. " + err.Error()
	case errors.Is(err, govaultclient.ErrNotFound):
		return "No secret or parameter with this name was found among the kinds this identity may read in the namespace of the session. A GoVault server without the value read also answers this way. " + err.Error()
	case errors.Is(err, govaultclient.ErrUnauthorized):
		return "GoVault rejected the session. Authenticate again and retry. " + err.Error()
	case errors.Is(err, govaultclient.ErrServiceUnavailable):
		return "GoVault is unavailable; the vault may be sealed. Unseal it or retry later. " + err.Error()
	case errors.Is(err, govaultclient.ErrRateLimited):
		return "GoVault rate limit reached. Retry later or reduce the number of reads. " + err.Error()
	}
	return err.Error()
}
