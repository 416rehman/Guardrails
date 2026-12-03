// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/416rehman/Guardrails/sdk/go/grdr"
)

var (
	providerType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"endpoint":          tftypes.String,
		"token":             tftypes.String,
		"operator_endpoint": tftypes.String,
		"operator_token":    tftypes.String,
	}}
	resourceType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":            tftypes.String,
		"body_json":     tftypes.String,
		"created_json":  tftypes.String,
		"observed_json": tftypes.String,
	}}
)

func newServer(t *testing.T) tfprotov6.ProviderServer {
	t.Helper()
	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatalf("provider server: %v", err)
	}
	return srv
}

func dynamic(t *testing.T, typ tftypes.Object, values map[string]tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, values))
	if err != nil {
		t.Fatalf("dynamic value: %v", err)
	}
	return &dv
}

func nullDynamic(t *testing.T, typ tftypes.Object) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, nil))
	if err != nil {
		t.Fatalf("null dynamic value: %v", err)
	}
	return &dv
}

func resourceValues(id, body, created, observed tftypes.Value) map[string]tftypes.Value {
	return map[string]tftypes.Value{"id": id, "body_json": body, "created_json": created, "observed_json": observed}
}

func failOnDiagnostics(t *testing.T, step string, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("%s: %s: %s", step, d.Summary, d.Detail)
		}
	}
}

type controlPlane struct {
	mu        sync.Mutex
	endpoints map[string]bool
	keysSeen  []string
	patched   []string
}

// fakeOperatorPlane stands in for the separate operator listener.
type fakeOperatorPlane struct {
	mu    sync.Mutex
	auths []string
}

func (o *fakeOperatorPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.auths = append(o.auths, r.Header.Get("Authorization"))
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPut && r.URL.Path == "/v1/gitops-binding" {
		_, _ = w.Write([]byte(`{"binding":{"repoUrl":"https://git.example/policy","source":"git"}}`))
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (c *controlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/webhook-endpoints":
		c.keysSeen = append(c.keysSeen, r.Header.Get("Idempotency-Key"))
		c.endpoints["wh_1"] = true
		_, _ = w.Write([]byte(`{"endpoint":{"id":"wh_1","url":"https://hooks.example.com/a"},"secret":"whsec_once"}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/webhook-endpoints/wh_1":
		if !c.endpoints["wh_1"] {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","message":"gone"}`))
			return
		}
		_, _ = w.Write([]byte(`{"endpoint":{"id":"wh_1","state":"ACTIVE"}}`))
	case r.Method == http.MethodPatch && r.URL.Path == "/v1/webhook-endpoints/wh_1":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		c.patched = append(c.patched, string(raw))
		_, _ = w.Write([]byte(`{"endpoint":{"id":"wh_1","url":"https://hooks.example.com/b"}}`))
	case r.Method == http.MethodPost && r.URL.Path == "/v1/policy-changes":
		_, _ = w.Write([]byte(`{"change":{"id":"pc_1","state":"DRAFT"}}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/policy-changes/pc_1":
		_, _ = w.Write([]byte(`{"change":{"id":"pc_1","state":"CHECKED"}}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/gitops-binding":
		_, _ = w.Write([]byte(`{"binding":{"repoUrl":"https://git.example/policy","driftStatus":"IN_SYNC"}}`))
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/webhook-endpoints/wh_1":
		delete(c.endpoints, "wh_1")
		_, _ = w.Write([]byte(`{"deleted":true}`))
	case r.Method == http.MethodGet && r.URL.Path == "/v1/devices":
		_, _ = w.Write([]byte(`{"devices":[{"id":"dev-1"}]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func configure(t *testing.T, srv tfprotov6.ProviderServer, endpoint string) {
	t.Helper()
	configureWithOperator(t, srv, endpoint, "")
}

func configureWithOperator(t *testing.T, srv tfprotov6.ProviderServer, endpoint, operatorEndpoint string) {
	t.Helper()
	operator := tftypes.NewValue(tftypes.String, nil)
	if operatorEndpoint != "" {
		operator = tftypes.NewValue(tftypes.String, operatorEndpoint)
	}
	resp, err := srv.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{
		TerraformVersion: "1.9.0",
		Config: dynamic(t, providerType, map[string]tftypes.Value{
			"endpoint":          tftypes.NewValue(tftypes.String, endpoint),
			"token":             tftypes.NewValue(tftypes.String, "tok"),
			"operator_endpoint": operator,
			"operator_token":    tftypes.NewValue(tftypes.String, "operator-tok"),
		}),
	})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	failOnDiagnostics(t, "configure", resp.Diagnostics)
}

func TestProviderServesTheGeneratedResourceAndDataSourceTable(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	resp, err := srv.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("schema: %v", err)
	}
	failOnDiagnostics(t, "schema", resp.Diagnostics)
	if len(resp.ResourceSchemas) != len(generatedResources) || len(generatedResources) == 0 {
		t.Fatalf("resource schemas %d, generated table %d", len(resp.ResourceSchemas), len(generatedResources))
	}
	for _, spec := range generatedResources {
		if _, ok := resp.ResourceSchemas[spec.TypeName]; !ok {
			t.Errorf("missing resource schema %s", spec.TypeName)
		}
		if spec.Create == nil {
			t.Errorf("%s has no create operation", spec.TypeName)
		}
	}
	for _, spec := range generatedDataSources {
		if _, ok := resp.DataSourceSchemas[spec.TypeName]; !ok {
			t.Errorf("missing data source schema %s", spec.TypeName)
		}
	}
}

func TestEveryGeneratedOperationIsDeclaredInTheOperationTable(t *testing.T) {
	t.Parallel()
	declared := map[string]bool{}
	for _, op := range grdr.Operations {
		declared[op.ID] = true
	}
	refs := []*grdr.Operation{}
	for _, spec := range generatedResources {
		refs = append(refs, spec.Create, spec.Read, spec.Update, spec.Delete)
	}
	for _, spec := range generatedDataSources {
		refs = append(refs, spec.Read)
	}
	for _, op := range refs {
		if op != nil && !declared[op.ID] {
			t.Errorf("operation %s is not in the generated operation table", op.ID)
		}
	}
}

func TestResourceLifecycleRunsThroughThePluginProtocol(t *testing.T) {
	t.Parallel()
	plane := &controlPlane{endpoints: map[string]bool{}}
	api := httptest.NewServer(plane)
	defer api.Close()
	srv := newServer(t)
	configure(t, srv, api.URL)
	ctx := context.Background()
	const typeName = "grdr_webhook_endpoint"
	body := tftypes.NewValue(tftypes.String, `{"url":"https://hooks.example.com/a"}`)
	null := tftypes.NewValue(tftypes.String, nil)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	config := dynamic(t, resourceType, resourceValues(null, body, null, null))
	plan, err := srv.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       nullDynamic(t, resourceType),
		ProposedNewState: dynamic(t, resourceType, resourceValues(unknown, body, unknown, unknown)),
		Config:           config,
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	failOnDiagnostics(t, "plan", plan.Diagnostics)

	applied, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:       typeName,
		PriorState:     nullDynamic(t, resourceType),
		PlannedState:   plan.PlannedState,
		Config:         config,
		PlannedPrivate: plan.PlannedPrivate,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	failOnDiagnostics(t, "apply", applied.Diagnostics)
	state, err := applied.NewState.Unmarshal(resourceType)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	var attrs map[string]tftypes.Value
	if err := state.As(&attrs); err != nil {
		t.Fatalf("state attrs: %v", err)
	}
	var id, created string
	if err := attrs["id"].As(&id); err != nil || id != "wh_1" {
		t.Fatalf("id = %q (%v)", id, err)
	}
	if err := attrs["created_json"].As(&created); err != nil || !strings.Contains(created, "whsec_once") {
		t.Fatalf("created_json must keep the one-time secret, got %q (%v)", created, err)
	}
	if len(plane.keysSeen) != 1 || plane.keysSeen[0] == "" {
		t.Fatalf("create must send an Idempotency-Key, saw %v", plane.keysSeen)
	}

	read, err := srv.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: typeName, CurrentState: applied.NewState})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	failOnDiagnostics(t, "read", read.Diagnostics)
	readState, _ := read.NewState.Unmarshal(resourceType)
	var readAttrs map[string]tftypes.Value
	if err := readState.As(&readAttrs); err != nil {
		t.Fatalf("read attrs: %v", err)
	}
	var stillCreated string
	if err := readAttrs["created_json"].As(&stillCreated); err != nil || !strings.Contains(stillCreated, "whsec_once") {
		t.Fatalf("a refresh must not drop the one-time secret, got %q (%v)", stillCreated, err)
	}

	changed := tftypes.NewValue(tftypes.String, `{"url":"https://hooks.example.com/b"}`)
	replan, err := srv.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       applied.NewState,
		ProposedNewState: dynamic(t, resourceType, resourceValues(attrs["id"], changed, attrs["created_json"], attrs["observed_json"])),
		Config:           dynamic(t, resourceType, resourceValues(null, changed, null, null)),
	})
	if err != nil {
		t.Fatalf("replan: %v", err)
	}
	failOnDiagnostics(t, "replan", replan.Diagnostics)
	if len(replan.RequiresReplace) != 0 {
		t.Fatal("a resource with an update operation must change in place")
	}
	updated, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     typeName,
		PriorState:   applied.NewState,
		PlannedState: replan.PlannedState,
		Config:       dynamic(t, resourceType, resourceValues(null, changed, null, null)),
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	failOnDiagnostics(t, "update", updated.Diagnostics)
	if len(plane.patched) != 1 || !strings.Contains(plane.patched[0], "hooks.example.com/b") {
		t.Fatalf("update must PATCH the endpoint in place, saw %v", plane.patched)
	}

	destroyed, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     typeName,
		PriorState:   applied.NewState,
		PlannedState: nullDynamic(t, resourceType),
		Config:       nullDynamic(t, resourceType),
	})
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	failOnDiagnostics(t, "destroy", destroyed.Diagnostics)
	if plane.endpoints["wh_1"] {
		t.Fatal("delete operation was not invoked")
	}

	gone, err := srv.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: typeName, CurrentState: applied.NewState})
	if err != nil {
		t.Fatalf("read after delete: %v", err)
	}
	failOnDiagnostics(t, "read after delete", gone.Diagnostics)
	goneState, _ := gone.NewState.Unmarshal(resourceType)
	if !goneState.IsNull() {
		t.Fatal("a resource that no longer exists must leave the state")
	}
}

func TestDataSourceReadsTheGeneratedOperation(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(&controlPlane{endpoints: map[string]bool{}})
	defer api.Close()
	srv := newServer(t)
	configure(t, srv, api.URL)
	dataType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":            tftypes.String,
		"response_json": tftypes.String,
	}}
	null := tftypes.NewValue(tftypes.String, nil)
	resp, err := srv.ReadDataSource(context.Background(), &tfprotov6.ReadDataSourceRequest{
		TypeName: "grdr_devices",
		Config:   dynamic(t, dataType, map[string]tftypes.Value{"id": null, "response_json": null}),
	})
	if err != nil {
		t.Fatalf("read data source: %v", err)
	}
	failOnDiagnostics(t, "data source", resp.Diagnostics)
	state, _ := resp.State.Unmarshal(dataType)
	var attrs map[string]tftypes.Value
	if err := state.As(&attrs); err != nil {
		t.Fatalf("attrs: %v", err)
	}
	var out string
	if err := attrs["response_json"].As(&out); err != nil {
		t.Fatalf("response_json: %v", err)
	}
	var parsed map[string][]map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil || parsed["devices"][0]["id"] != "dev-1" {
		t.Fatalf("unexpected response_json %q (%v)", out, err)
	}
}

func TestProviderRefusesToConfigureWithoutAnEndpoint(t *testing.T) {
	srv := newServer(t)
	t.Setenv(endpointEnv, "")
	resp, err := srv.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{
		TerraformVersion: "1.9.0",
		Config: dynamic(t, providerType, map[string]tftypes.Value{
			"endpoint":          tftypes.NewValue(tftypes.String, nil),
			"token":             tftypes.NewValue(tftypes.String, nil),
			"operator_endpoint": tftypes.NewValue(tftypes.String, nil),
			"operator_token":    tftypes.NewValue(tftypes.String, nil),
		}),
	})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Summary, "endpoint") {
			return
		}
	}
	t.Fatal("expected an error about the missing endpoint")
}

func createResource(t *testing.T, srv tfprotov6.ProviderServer, typeName, bodyJSON string) *tfprotov6.ApplyResourceChangeResponse {
	t.Helper()
	ctx := context.Background()
	body := tftypes.NewValue(tftypes.String, bodyJSON)
	null := tftypes.NewValue(tftypes.String, nil)
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	config := dynamic(t, resourceType, resourceValues(null, body, null, null))
	plan, err := srv.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         typeName,
		PriorState:       nullDynamic(t, resourceType),
		ProposedNewState: dynamic(t, resourceType, resourceValues(unknown, body, unknown, unknown)),
		Config:           config,
	})
	if err != nil {
		t.Fatalf("plan %s: %v", typeName, err)
	}
	failOnDiagnostics(t, "plan "+typeName, plan.Diagnostics)
	applied, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:       typeName,
		PriorState:     nullDynamic(t, resourceType),
		PlannedState:   plan.PlannedState,
		Config:         config,
		PlannedPrivate: plan.PlannedPrivate,
	})
	if err != nil {
		t.Fatalf("apply %s: %v", typeName, err)
	}
	return applied
}

func stateID(t *testing.T, state *tfprotov6.DynamicValue) string {
	t.Helper()
	value, err := state.Unmarshal(resourceType)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	var attrs map[string]tftypes.Value
	if err := value.As(&attrs); err != nil {
		t.Fatalf("attrs: %v", err)
	}
	var id string
	if err := attrs["id"].As(&id); err != nil {
		t.Fatalf("id: %v", err)
	}
	return id
}

func TestPolicyChangeResourceCreatesReadsAndIsReplacedOnChange(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(&controlPlane{endpoints: map[string]bool{}})
	defer api.Close()
	srv := newServer(t)
	configure(t, srv, api.URL)
	applied := createResource(t, srv, "grdr_policy_change", `{"title":"Tighten","operations":[]}`)
	failOnDiagnostics(t, "create policy change", applied.Diagnostics)
	if id := stateID(t, applied.NewState); id != "pc_1" {
		t.Fatalf("id = %q", id)
	}
	read, err := srv.ReadResource(context.Background(), &tfprotov6.ReadResourceRequest{TypeName: "grdr_policy_change", CurrentState: applied.NewState})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	failOnDiagnostics(t, "read policy change", read.Diagnostics)
	readState, _ := read.NewState.Unmarshal(resourceType)
	var attrs map[string]tftypes.Value
	if err := readState.As(&attrs); err != nil {
		t.Fatalf("attrs: %v", err)
	}
	var observed string
	if err := attrs["observed_json"].As(&observed); err != nil || !strings.Contains(observed, "CHECKED") {
		t.Fatalf("observed_json = %q (%v)", observed, err)
	}
}

func TestGitopsBindingResourceRunsOnTheOperatorPlaneAndIsNotDestroyedByTerraform(t *testing.T) {
	t.Parallel()
	console := httptest.NewServer(&controlPlane{endpoints: map[string]bool{}})
	defer console.Close()
	operator := &fakeOperatorPlane{}
	operatorAPI := httptest.NewServer(operator)
	defer operatorAPI.Close()
	srv := newServer(t)
	configureWithOperator(t, srv, console.URL, operatorAPI.URL)

	applied := createResource(t, srv, "grdr_gitops_binding", `{"source":"git","repoUrl":"https://git.example/policy"}`)
	failOnDiagnostics(t, "create binding", applied.Diagnostics)
	if id := stateID(t, applied.NewState); id != "https://git.example/policy" {
		t.Fatalf("id = %q", id)
	}
	if len(operator.auths) != 1 || operator.auths[0] != "Bearer operator-tok" {
		t.Fatalf("the create must reach the operator listener with the operator token, saw %v", operator.auths)
	}

	read, err := srv.ReadResource(context.Background(), &tfprotov6.ReadResourceRequest{TypeName: "grdr_gitops_binding", CurrentState: applied.NewState})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	failOnDiagnostics(t, "read binding", read.Diagnostics)

	destroyed, err := srv.ApplyResourceChange(context.Background(), &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "grdr_gitops_binding",
		PriorState:   applied.NewState,
		PlannedState: nullDynamic(t, resourceType),
		Config:       nullDynamic(t, resourceType),
	})
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	failOnDiagnostics(t, "destroy binding", destroyed.Diagnostics)
	warned := false
	for _, d := range destroyed.Diagnostics {
		warned = warned || (d.Severity == tfprotov6.DiagnosticSeverityWarning && strings.Contains(d.Summary, "state only"))
	}
	if !warned {
		t.Fatal("destroying a binding must say the lock stays in place")
	}
}

func TestOperatorPlaneResourceNeedsAnOperatorEndpoint(t *testing.T) {
	t.Parallel()
	console := httptest.NewServer(&controlPlane{endpoints: map[string]bool{}})
	defer console.Close()
	srv := newServer(t)
	configure(t, srv, console.URL)
	applied := createResource(t, srv, "grdr_gitops_binding", `{"source":"git","repoUrl":"https://git.example/policy"}`)
	for _, d := range applied.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Detail, "operator_endpoint") {
			return
		}
	}
	t.Fatalf("expected an error naming operator_endpoint, got %v", applied.Diagnostics)
}
