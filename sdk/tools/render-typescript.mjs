// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { GENERATED_NOTICE, camelCase } from "./model.mjs";

const SPDX_ID = ["SPDX", "License", "Identifier"].join("-");

const LICENCE = [
  `// ${SPDX_ID}: Apache-2.0`,
  "// SPDX-FileCopyrightText: The Guardrails ADR Authors",
  "",
  `// ${GENERATED_NOTICE}`,
  "",
].join("\n");

const STATIC_TYPES = `export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
export type JsonObject = Record<string, unknown>;

export interface Operation {
  readonly id: string;
  readonly method: HttpMethod;
  readonly path: string;
  readonly summary: string;
  readonly idempotent: boolean;
  readonly paginated: boolean;
  readonly itemsField: string | null;
}

export interface ListQuery {
  pageSize?: number;
  pageToken?: string;
  filter?: string;
  orderBy?: string;
}

export interface CallOptions {
  idempotencyKey?: string;
}

export interface Invocation {
  pathParams: readonly string[];
  query?: ListQuery;
  body?: JsonObject;
  idempotencyKey?: string;
}
`;

function operationTable(operations) {
  const rows = operations.map((op) => {
    const fields = [
      `id: ${JSON.stringify(op.id)}`,
      `method: ${JSON.stringify(op.method.toUpperCase())}`,
      `path: ${JSON.stringify(op.path)}`,
      `summary: ${JSON.stringify(op.summary)}`,
      `idempotent: ${op.idempotent}`,
      `paginated: ${op.paginated}`,
      `itemsField: ${JSON.stringify(op.itemsField)}`,
    ];
    return `  ${camelCase(op.id)}: { ${fields.join(", ")} },`;
  });
  return `export const OPERATIONS = {\n${rows.join("\n")}\n} as const satisfies Record<string, Operation>;\n`;
}

function methodSource(op) {
  const name = camelCase(op.id);
  const params = op.pathParams.map((p) => `${camelCase(p)}: string`);
  const call = [`pathParams: [${op.pathParams.map(camelCase).join(", ")}]`];
  if (op.hasBody) {
    params.push("body?: JsonObject");
    call.push("body");
  }
  if (op.paginated) {
    params.push("query?: ListQuery");
    call.push("query");
  }
  if (op.idempotent) {
    params.push("options?: CallOptions");
    call.push("idempotencyKey: options?.idempotencyKey");
  }
  return [
    `  /** ${op.summary} */`,
    ["  ", name, "(", params.join(", "), "): Promise<JsonObject> {"].join(""),
    `    return this.invoke(OPERATIONS.${name}, { ${call.join(", ")} });`,
    "  }",
  ].join("\n");
}

function operationsFile(model) {
  const methods = model.operations.map(methodSource).join("\n\n");
  return [
    LICENCE,
    `export const API_PREFIX = ${JSON.stringify(model.apiPrefix)};`,
    `export const API_VERSION = ${JSON.stringify(model.apiVersion)};`,
    "",
    STATIC_TYPES,
    operationTable(model.operations),
    "export abstract class GeneratedOperations {",
    "  protected abstract invoke(operation: Operation, call: Invocation): Promise<JsonObject>;",
    "",
    methods,
    "}",
    "",
  ].join("\n");
}

function agentEndpointsFile(model) {
  const rows = model.operations
    .filter((op) => op.agentRuntime)
    .map((op) => `  ${camelCase(op.id)}: ${JSON.stringify(`${model.apiPrefix}${op.path}`)},`);
  return `${LICENCE}\nexport const AGENT_ENDPOINTS = {\n${rows.join("\n")}\n} as const;\n`;
}

export function renderTypeScript(model) {
  return [
    {
      path: "typescript/grdr-api/src/generated/operations.ts",
      content: operationsFile(model),
    },
    {
      path: "typescript/grdr-sdk/src/generated/endpoints.ts",
      content: agentEndpointsFile(model),
    },
  ];
}
