// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

// Package provider is the Terraform provider for the control plane REST API. Its resources and
// data sources come from the generated table; there is no per-resource code.
package provider

import (
	"context"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/416rehman/Guardrails/sdk/go/grdr"
)

const (
	endpointEnv         = "GRDR_ENDPOINT"
	tokenEnv            = "GRDR_TOKEN"
	operatorEndpointEnv = "GRDR_OPERATOR_ENDPOINT"
	operatorTokenEnv    = "GRDR_OPERATOR_TOKEN"
	operatorPlane       = "operator"
)

// ResourceSpec ties a Terraform resource type to the generated operations of its lifecycle.
// A nil Read keeps the stored state on refresh; a nil Update replaces the resource on change.
type ResourceSpec struct {
	TypeName string
	IDField  string
	Create   *grdr.Operation
	Read     *grdr.Operation
	Update   *grdr.Operation
	Delete   *grdr.Operation
}

// DataSourceSpec ties a Terraform data source to the generated operation that reads it.
type DataSourceSpec struct {
	TypeName string
	Read     *grdr.Operation
}

type grdrProvider struct {
	version string
}

type providerModel struct {
	Endpoint         types.String `tfsdk:"endpoint"`
	Token            types.String `tfsdk:"token"`
	OperatorEndpoint types.String `tfsdk:"operator_endpoint"`
	OperatorToken    types.String `tfsdk:"operator_token"`
}

// planeClients holds one client per listener. The operator listener is separate from the
// console one, so operator-plane operations need their own endpoint and credential.
type planeClients struct {
	console  *grdr.Client
	operator *grdr.Client
}

func (c *planeClients) invoke(
	ctx context.Context,
	op grdr.Operation,
	pathParams []string,
	body map[string]any,
) (map[string]any, error) {
	client := c.console
	if op.Plane == operatorPlane {
		client = c.operator
	}
	if client == nil {
		return nil, fmt.Errorf("%s runs on the %s plane; set operator_endpoint (or %s) on the provider", op.ID, op.Plane, operatorEndpointEnv)
	}
	return client.Invoke(ctx, op, pathParams, body)
}

// New returns the provider factory the plugin server serves.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &grdrProvider{version: version} }
}

func (p *grdrProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = grdr.BrandNamespace
	resp.Version = p.version
}

func (p *grdrProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage the control plane through its REST API.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Base URL of the control plane. Defaults to the " + endpointEnv + " environment variable.",
			},
			"token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Bearer token. Defaults to the " + tokenEnv + " environment variable.",
			},
			"operator_endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Base URL of the operator listener, for resources that run on the operator plane. Defaults to the " + operatorEndpointEnv + " environment variable.",
			},
			"operator_token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Operator bearer token. Defaults to the " + operatorTokenEnv + " environment variable.",
			},
		},
	}
}

func (p *grdrProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	endpoint := firstNonEmpty(cfg.Endpoint.ValueString(), os.Getenv(endpointEnv))
	if endpoint == "" {
		resp.Diagnostics.AddError("Missing endpoint", "Set the endpoint attribute or the "+endpointEnv+" environment variable.")
		return
	}
	userAgent := "terraform-provider-" + grdr.BrandNamespace + "/" + p.version
	clients := &planeClients{
		console: grdr.NewClient(grdr.ClientOptions{
			BaseURL:   endpoint,
			Token:     firstNonEmpty(cfg.Token.ValueString(), os.Getenv(tokenEnv)),
			UserAgent: userAgent,
		}),
	}
	if operatorEndpoint := firstNonEmpty(cfg.OperatorEndpoint.ValueString(), os.Getenv(operatorEndpointEnv)); operatorEndpoint != "" {
		clients.operator = grdr.NewClient(grdr.ClientOptions{
			BaseURL:   operatorEndpoint,
			Token:     firstNonEmpty(cfg.OperatorToken.ValueString(), os.Getenv(operatorTokenEnv)),
			UserAgent: userAgent,
		})
	}
	resp.ResourceData = clients
	resp.DataSourceData = clients
}

func (p *grdrProvider) Resources(_ context.Context) []func() resource.Resource {
	out := make([]func() resource.Resource, 0, len(generatedResources))
	for _, spec := range generatedResources {
		spec := spec
		out = append(out, func() resource.Resource { return &specResource{spec: spec} })
	}
	return out
}

func (p *grdrProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	out := make([]func() datasource.DataSource, 0, len(generatedDataSources))
	for _, spec := range generatedDataSources {
		spec := spec
		out = append(out, func() datasource.DataSource { return &specDataSource{spec: spec} })
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
