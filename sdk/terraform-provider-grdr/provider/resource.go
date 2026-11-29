// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/416rehman/Guardrails/sdk/go/grdr"
)

// specResource is one Terraform resource, driven entirely by its ResourceSpec.
type specResource struct {
	spec    ResourceSpec
	clients *planeClients
}

type resourceModel struct {
	ID           types.String `tfsdk:"id"`
	BodyJSON     types.String `tfsdk:"body_json"`
	CreatedJSON  types.String `tfsdk:"created_json"`
	ObservedJSON types.String `tfsdk:"observed_json"`
}

var (
	_ resource.Resource              = (*specResource)(nil)
	_ resource.ResourceWithConfigure = (*specResource)(nil)
)

func (r *specResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = r.spec.TypeName
}

func (r *specResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	bodyModifiers := []planmodifier.String{}
	if r.spec.Update == nil {
		bodyModifiers = append(bodyModifiers, stringplanmodifier.RequiresReplace())
	}
	resp.Schema = schema.Schema{
		Description: "Control plane resource " + r.spec.TypeName + ".",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"body_json": schema.StringAttribute{
				Required:      true,
				Description:   "Request body of the create operation, as JSON.",
				PlanModifiers: bodyModifiers,
			},
			"created_json": schema.StringAttribute{
				Computed:      true,
				Sensitive:     true,
				Description:   "Response of the create operation, kept because it can carry one-time secrets.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"observed_json": schema.StringAttribute{
				Computed:    true,
				Description: "Latest state read from the control plane.",
			},
		},
	}
}

func (r *specResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	clients, ok := req.ProviderData.(*planeClients)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *planeClients, got %T", req.ProviderData))
		return
	}
	r.clients = clients
}

func (r *specResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan resourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, err := parseBody(plan.BodyJSON.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("body_json"), "Invalid body_json", err.Error())
		return
	}
	out, err := r.clients.invoke(ctx, *r.spec.Create, nil, body)
	if err != nil {
		resp.Diagnostics.AddError("Create failed", err.Error())
		return
	}
	id, ok := extractField(out, r.spec.IDField)
	if !ok {
		resp.Diagnostics.AddError("Create response has no id", "field "+r.spec.IDField+" is missing from the response")
		return
	}
	created, err := compactJSON(out)
	if err != nil {
		resp.Diagnostics.AddError("Create response is not JSON", err.Error())
		return
	}
	plan.ID = types.StringValue(id)
	plan.CreatedJSON = types.StringValue(created)
	plan.ObservedJSON = types.StringValue(created)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *specResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state resourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || r.spec.Read == nil {
		return
	}
	out, err := r.clients.invoke(ctx, *r.spec.Read, []string{state.ID.ValueString()}, nil)
	if err != nil {
		if isNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read failed", err.Error())
		return
	}
	observed, err := compactJSON(out)
	if err != nil {
		resp.Diagnostics.AddError("Read response is not JSON", err.Error())
		return
	}
	state.ObservedJSON = types.StringValue(observed)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *specResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state resourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.spec.Update == nil {
		resp.Diagnostics.AddError("Update unsupported", r.spec.TypeName+" is replaced on change")
		return
	}
	body, err := parseBody(plan.BodyJSON.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("body_json"), "Invalid body_json", err.Error())
		return
	}
	out, err := r.clients.invoke(ctx, *r.spec.Update, []string{state.ID.ValueString()}, body)
	if err != nil {
		resp.Diagnostics.AddError("Update failed", err.Error())
		return
	}
	observed, err := compactJSON(out)
	if err != nil {
		resp.Diagnostics.AddError("Update response is not JSON", err.Error())
		return
	}
	plan.ID = state.ID
	plan.CreatedJSON = state.CreatedJSON
	plan.ObservedJSON = types.StringValue(observed)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *specResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state resourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.spec.Delete == nil {
		resp.Diagnostics.AddWarning(
			"Removed from state only",
			r.spec.TypeName+" has no delete operation, so it stays on the control plane; Terraform stopped tracking it.",
		)
		return
	}
	if _, err := r.clients.invoke(ctx, *r.spec.Delete, []string{state.ID.ValueString()}, nil); err != nil && !isNotFound(err) {
		resp.Diagnostics.AddError("Delete failed", err.Error())
	}
}

func parseBody(raw string) (map[string]any, error) {
	var body map[string]any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		return nil, fmt.Errorf("body_json must be a JSON object: %w", err)
	}
	return body, nil
}

func compactJSON(value any) (string, error) {
	raw, err := json.Marshal(value)
	return string(raw), err
}

// extractField follows a dotted path such as "endpoint.id" through nested JSON objects.
func extractField(doc map[string]any, dotted string) (string, bool) {
	var current any = doc
	for _, segment := range strings.Split(dotted, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return "", false
		}
		current, ok = object[segment]
		if !ok {
			return "", false
		}
	}
	text, ok := current.(string)
	return text, ok && text != ""
}

func isNotFound(err error) bool {
	var apiErr *grdr.ApiError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}
