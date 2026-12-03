// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { getExtApi } from "./service-worker-config.js";
import { startExtension } from "./service-worker.js";

startExtension(getExtApi());
