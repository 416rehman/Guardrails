// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createRoot } from "react-dom/client";
import { createTraceSource } from "@grdr/api";
import brandManifest from "./brand.json";
import { EmbedHost } from "./EmbedHost";

const root = document.getElementById("root");
if (root) {
  const source = createTraceSource({
    baseUrl: window.location.origin,
    getToken: () => new URLSearchParams(window.location.search).get("token") ?? "",
  });
  createRoot(root).render(<EmbedHost source={source} brand={brandManifest.tokens} />);
}
