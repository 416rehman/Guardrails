// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { GrdrSelect } from "@grdr/ui";

export interface PickerOption {
  value: string;
  label: string;
}

interface PickerProps {
  label: string;
  value: string;
  options: readonly PickerOption[];
  onChange: (value: string) => void;
}

/** The window every time-scoped page shows. The active range is always visible. */
export function TimeRangePicker(props: PickerProps) {
  return <GrdrSelect {...props} size="sm" variant="secondary" />;
}

/** Where the viewer is looking from: this device, an organisation, a set of them or a provider. */
export function ScopeSwitcher(props: PickerProps) {
  return <GrdrSelect {...props} size="sm" variant="secondary" />;
}
