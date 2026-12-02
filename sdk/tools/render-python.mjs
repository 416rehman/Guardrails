// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { GENERATED_NOTICE } from "./model.mjs";

const SPDX_ID = ["SPDX", "License", "Identifier"].join("-");

const LICENCE = [
  `# ${SPDX_ID}: Apache-2.0`,
  "# SPDX-FileCopyrightText: The Guardrails ADR Authors",
  "",
  `# ${GENERATED_NOTICE}`,
  "",
].join("\n");

const STATIC_PRELUDE = `from __future__ import annotations

from dataclasses import dataclass
from typing import Any

JsonObject = dict[str, Any]


@dataclass(frozen=True)
class Operation:
    id: str
    method: str
    path: str
    summary: str
    idempotent: bool
    paginated: bool
    items_field: str | None


def _page_query(
    page_size: int | None,
    page_token: str | None,
    filter_expr: str | None,
    order_by: str | None,
) -> dict[str, str]:
    query: dict[str, str] = {}
    if page_size is not None:
        query["page_size"] = str(page_size)
    if page_token:
        query["page_token"] = page_token
    if filter_expr:
        query["filter"] = filter_expr
    if order_by:
        query["order_by"] = order_by
    return query
`;

const STATIC_BASE = `class GeneratedOperations:
    def _invoke(
        self,
        operation: Operation,
        path_params: tuple[str, ...],
        *,
        query: dict[str, str] | None = None,
        body: JsonObject | None = None,
        idempotency_key: str | None = None,
    ) -> JsonObject:
        raise NotImplementedError
`;

const PAGE_PARAMS =
  "page_size: int | None = None, page_token: str | None = None, filter_expr: str | None = None, order_by: str | None = None";

function pyString(value) {
  return JSON.stringify(value);
}

function pyBool(value) {
  return value ? "True" : "False";
}

function pyNullable(value) {
  return value === null ? "None" : pyString(value);
}

function operationTable(operations) {
  const rows = operations.map((op) => {
    const args = [
      pyString(op.id),
      pyString(op.method.toUpperCase()),
      pyString(op.path),
      pyString(op.summary),
      pyBool(op.idempotent),
      pyBool(op.paginated),
      pyNullable(op.itemsField),
    ];
    return `    ${pyString(op.id)}: Operation(${args.join(", ")}),`;
  });
  return `OPERATIONS: dict[str, Operation] = {\n${rows.join("\n")}\n}\n`;
}

function methodSource(op) {
  const positional = op.pathParams.map((p) => `${p}: str`);
  const keyword = [];
  const invokeArgs = [`OPERATIONS[${pyString(op.id)}]`, `(${op.pathParams.map((p) => `${p},`).join(" ")})`];
  if (op.hasBody) {
    positional.push("body: JsonObject | None = None");
    invokeArgs.push("body=body");
  }
  if (op.paginated) {
    keyword.push(PAGE_PARAMS);
    invokeArgs.push("query=_page_query(page_size, page_token, filter_expr, order_by)");
  }
  if (op.idempotent) {
    keyword.push("idempotency_key: str | None = None");
    invokeArgs.push("idempotency_key=idempotency_key");
  }
  const signature = ["self", ...positional];
  if (keyword.length > 0) {
    signature.push("*", ...keyword);
  }
  const argsText = invokeArgs.join(", ").replace("(,)", "()");
  return [
    `    def ${op.id}(${signature.join(", ")}) -> JsonObject:`,
    `        """${op.summary}"""`,
    `        return self._invoke(${argsText})`,
  ].join("\n");
}

function operationsFile(model) {
  const methods = model.operations.map(methodSource).join("\n\n");
  return [
    LICENCE,
    STATIC_PRELUDE,
    "",
    `API_PREFIX = ${pyString(model.apiPrefix)}`,
    `API_VERSION = ${pyString(model.apiVersion)}`,
    "",
    "",
    operationTable(model.operations),
    "",
    STATIC_BASE,
    methods,
    "",
  ].join("\n");
}

function agentEndpointsFile(model) {
  const rows = model.operations
    .filter((op) => op.agentRuntime)
    .map((op) => `    ${pyString(op.id)}: ${pyString(`${model.apiPrefix}${op.path}`)},`);
  return `${LICENCE}\nAGENT_ENDPOINTS: dict[str, str] = {\n${rows.join("\n")}\n}\n`;
}

export function renderPython(model) {
  return [
    { path: "python/grdr-api/grdr_api/_generated.py", content: operationsFile(model) },
    { path: "python/grdr/grdr/_endpoints.py", content: agentEndpointsFile(model) },
  ];
}
