// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

type Grow<T, Acc extends readonly T[], Max extends number> = Acc["length"] extends Max
  ? Acc
  : Acc | Grow<T, readonly [...Acc, T], Max>;

/** A non-empty tuple of one to `Max` items. One more item than `Max` fails `tsc`. */
export type OneTo<T, Max extends number> = Grow<T, readonly [T], Max>;
