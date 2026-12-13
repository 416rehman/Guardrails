// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { defineDocs } from "fumadocs-mdx/macro";

export const docs = defineDocs({
  dir: "content",
  docs: {
    async: false,
    postprocess: {
      includeProcessedMarkdown: false,
    },
  },
});
