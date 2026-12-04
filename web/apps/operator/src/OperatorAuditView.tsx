// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { EmptyState, GrdrIcon } from "@grdr/ui";

export function OperatorAuditView() {
  return (
    <EmptyState
      title="Operator audit unavailable"
      description="This deployment does not provide an Operator audit API."
      icon={<GrdrIcon name="file-text" size={20} />}
    />
  );
}
