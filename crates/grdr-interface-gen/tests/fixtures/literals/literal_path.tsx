// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// A screen that hard-codes console paths: the route literal check must report it.
export function Jump({ navigate }: { navigate: (to: string) => void }) {
  return (
    <div>
      <button onClick={() => navigate("/inventory/devices")}>Devices</button>
      <button onClick={() => navigate('/protect?ruleId=r1')}>Rules</button>
      <a href="grdr://open/privacy">Privacy</a>
    </div>
  );
}
