// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// specDataSource reads one generated operation and exposes its response as JSON.
type specDataSource struct {
	spec    DataSourceSpec
	clients *planeClients
}

type dataSourceModel struct {
	ID           types.String `tfsdk:"id"`
	ResponseJSON types.String `tfsdk:"response_json"`
}

var (
	_ datasource.DataSource              = (*specDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*specDataSource)(nil)
)

func (d *specDataSource) Metadata(_ context.Context, _ datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = d.spec.TypeName
}

func (d *specDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Read-only view of " + d.spec.Read.Summary + ".",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true},
			"response_json": schema.StringAttribute{
				Computed:    true,
				Description: "The operation's response, as JSON.",
			},
		},
	}
}

func (d *specDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	clients, ok := req.ProviderData.(*planeClients)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *planeClients, got %T", req.ProviderData))
		return
	}
	d.clients = clients
}

func (d *specDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	out, err := d.clients.invoke(ctx, *d.spec.Read, nil, nil)
	if err != nil {
		resp.Diagnostics.AddError("Read failed", err.Error())
		return
	}
	encoded, err := compactJSON(out)
	if err != nil {
		resp.Diagnostics.AddError("Response is not JSON", err.Error())
		return
	}
	state := dataSourceModel{ID: types.StringValue(d.spec.TypeName), ResponseJSON: types.StringValue(encoded)}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}
