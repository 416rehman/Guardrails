// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { GENERATED_NOTICE, pascalCase, words } from "./model.mjs";

const SPDX_ID = ["SPDX", "License", "Identifier"].join("-");

const HEADER = [
  `// ${SPDX_ID}: Apache-2.0`,
  "// SPDX-FileCopyrightText: The Guardrails ADR Authors",
  "",
  `// ${GENERATED_NOTICE}`,
  "",
  "package grdr",
  "",
].join("\n");

const OPERATION_TYPE = `type Operation struct {
	ID         string
	Method     string
	Path       string
	Summary    string
	Idempotent bool
	Paginated  bool
	ItemsField string
	Plane      string
}
`;

function goArgName(snake) {
  const [head, ...rest] = words(snake);
  const tail = rest.map((w) => (w === "id" ? "ID" : w.charAt(0).toUpperCase() + w.slice(1)));
  return head + tail.join("");
}

function operationVar(op) {
  const fields = [
    `ID: ${JSON.stringify(op.id)}`,
    `Method: ${JSON.stringify(op.method.toUpperCase())}`,
    `Path: ${JSON.stringify(op.path)}`,
    `Summary: ${JSON.stringify(op.summary)}`,
    `Idempotent: ${op.idempotent}`,
    `Paginated: ${op.paginated}`,
    `ItemsField: ${JSON.stringify(op.itemsField ?? "")}`,
    `Plane: ${JSON.stringify(op.plane)}`,
  ];
  return `var Op${pascalCase(op.id)} = Operation{${fields.join(", ")}}`;
}

function methodSource(op) {
  const name = pascalCase(op.id);
  const params = ["ctx context.Context", ...op.pathParams.map((p) => `${goArgName(p)} string`)];
  if (op.hasBody) {
    params.push("body map[string]any");
  }
  params.push("opts ...CallOption");
  const pathArg = op.pathParams.length > 0 ? `[]string{${op.pathParams.map(goArgName).join(", ")}}` : "nil";
  const bodyArg = op.hasBody ? "body" : "nil";
  return [
    `// ${name}: ${op.summary}.`,
    `func (c *Client) ${name}(${params.join(", ")}) (map[string]any, error) {`,
    `\treturn c.Invoke(ctx, Op${name}, ${pathArg}, ${bodyArg}, opts...)`,
    "}",
  ].join("\n");
}

function operationsFile(model) {
  const vars = model.operations.map(operationVar).join("\n");
  const methods = model.operations.map(methodSource).join("\n\n");
  return [
    HEADER,
    'import "context"',
    "",
    `const APIPrefix = ${JSON.stringify(model.apiPrefix)}`,
    `const APIVersion = ${JSON.stringify(model.apiVersion)}`,
    `const BrandNamespace = ${JSON.stringify(model.brandNamespace)}`,
    "",
    OPERATION_TYPE,
    vars,
    "",
    "// Operations lists every generated operation.",
    "var Operations = []Operation{",
    ...model.operations.map((op) => `\tOp${pascalCase(op.id)},`),
    "}",
    "",
    methods,
    "",
  ].join("\n");
}

const PROVIDER_HEADER = HEADER.replace("package grdr", "package provider");

function resourceSpecs(model) {
  const byResource = new Map();
  for (const op of model.operations) {
    for (const binding of op.terraform.filter((b) => b.resource)) {
      const spec = byResource.get(binding.resource) ?? { name: binding.resource };
      spec[binding.role] = op;
      if (binding.id_field) {
        spec.idField = binding.id_field;
      }
      byResource.set(binding.resource, spec);
    }
  }
  return [...byResource.values()].sort((a, b) => a.name.localeCompare(b.name));
}

function opRef(op) {
  return op ? `&grdr.Op${pascalCase(op.id)}` : "nil";
}

function providerTable(model) {
  const resources = resourceSpecs(model).map((r) => {
    const fields = [
      `TypeName: ${JSON.stringify(r.name)}`,
      `IDField: ${JSON.stringify(r.idField ?? "")}`,
      `Create: ${opRef(r.create)}`,
      `Read: ${opRef(r.read)}`,
      `Update: ${opRef(r.update)}`,
      `Delete: ${opRef(r.delete)}`,
    ];
    return `\t{${fields.join(", ")}},`;
  });
  const dataSources = model.operations
    .flatMap((op) => op.terraform.filter((b) => b.data_source).map((b) => ({ name: b.data_source, op })))
    .sort((a, b) => a.name.localeCompare(b.name))
    .map(({ name, op }) => `\t{TypeName: ${JSON.stringify(name)}, Read: &grdr.Op${pascalCase(op.id)}},`);
  return [
    PROVIDER_HEADER,
    'import "github.com/416rehman/Guardrails/sdk/go/grdr"',
    "",
    "// generatedResources and generatedDataSources come from the x-grdr-terraform bindings.",
    "var generatedResources = []ResourceSpec{",
    ...resources,
    "}",
    "",
    "var generatedDataSources = []DataSourceSpec{",
    ...dataSources,
    "}",
    "",
  ].join("\n");
}

export function renderGo(model) {
  return [
    { path: "go/grdr/operations_generated.go", content: operationsFile(model) },
    { path: "terraform-provider-grdr/provider/resources_generated.go", content: providerTable(model) },
  ];
}
