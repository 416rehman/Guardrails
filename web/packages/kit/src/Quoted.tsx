// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";

import { INTERFACE_LIMITS, t } from "@grdr/i18n";
import { Button, GrdrIcon, useGrdrLocale } from "@grdr/ui";

const BENIGN_WHITESPACE_REGEX = /[\t\n\r]+/g;
const HIDDEN_OR_BIDI_CHAR =
  "[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u180E\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]";
const HIDDEN_OR_BIDI_REGEX = new RegExp(HIDDEN_OR_BIDI_CHAR, "g");
const HIDDEN_OR_BIDI_TEST = new RegExp(HIDDEN_OR_BIDI_CHAR);

export function sanitizeUntrustedText(text: string): { safeText: string; stripped: boolean } {
  let stripped = false;
  const normalized = text.replace(BENIGN_WHITESPACE_REGEX, " ");
  const safeText = normalized.replace(HIDDEN_OR_BIDI_REGEX, () => {
    stripped = true;
    return "";
  });
  return { safeText, stripped };
}

export type QuotedPiece = { kind: "text"; value: string } | { kind: "hidden"; code: string };

export type QuotedView = {
  pieces: QuotedPiece[];
  hiddenCount: number;
  totalChars: number;
  truncated: boolean;
};

function codePointLabel(ch: string): string {
  const cp = ch.codePointAt(0) ?? 0;
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Splits untrusted text into visible runs and code-point markers for hidden characters, cut to `cap` characters. */
export function viewUntrustedText(text: string, cap: number, expanded: boolean): QuotedView {
  const chars = Array.from(text.replace(BENIGN_WHITESPACE_REGEX, " "));
  const truncated = !expanded && chars.length > cap;
  const shown = truncated ? chars.slice(0, cap) : chars;
  const pieces: QuotedPiece[] = [];
  let run = "";
  const hiddenCount = chars.filter((ch) => HIDDEN_OR_BIDI_TEST.test(ch)).length;
  for (const ch of shown) {
    if (HIDDEN_OR_BIDI_TEST.test(ch)) {
      if (run) {
        pieces.push({ kind: "text", value: run });
        run = "";
      }
      pieces.push({ kind: "hidden", code: codePointLabel(ch) });
    } else {
      run += ch;
    }
  }
  if (run) pieces.push({ kind: "text", value: run });
  return { pieces, hiddenCount, totalChars: chars.length, truncated };
}

export function Quoted({ text }: { text: string }) {
  const { locale } = useGrdrLocale();
  const [expanded, setExpanded] = useState(false);
  const cap = INTERFACE_LIMITS.quotedMaxChars;
  const view = viewUntrustedText(text, cap, expanded);
  const flagged = view.hiddenCount > 0;
  const warningLabel = flagged ? t("kit.quoted.bidi_flagged", undefined, locale) : undefined;
  const collapsible = expanded && view.totalChars > cap;
  return (
    <span style={{ display: "inline-flex", flexDirection: "column", alignItems: "flex-start", maxInlineSize: "100%" }}>
    <span className="grdr-ui-quoted" title={warningLabel}>
      <bdi dir="auto">
        {view.pieces.map((piece, index) =>
          piece.kind === "text" ? (
            piece.value
          ) : (
            <span
              key={`${index}-${piece.code}`}
              role="img"
              aria-label={t("kit.quoted.hidden_char", { code: piece.code }, locale)}
              data-hidden-char={piece.code}
              style={{
                color: "var(--tone-ask)",
                fontFamily: "var(--font-mono)",
                fontSize: "0.85em",
                unicodeBidi: "isolate",
                direction: "ltr",
              }}
            >
              {`\u2039${piece.code}\u203A`}
            </span>
          ),
        )}
        {view.truncated ? "\u2026" : ""}
      </bdi>
      {flagged && (
        <span
          role="status"
          aria-label={warningLabel}
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 4,
            fontSize: 11,
            color: "var(--tone-ask)",
            marginInlineStart: 6,
          }}
        >
          <GrdrIcon name="alert-triangle" size={12} />
          <span>{t("kit.quoted.flag_badge", { count: view.hiddenCount }, locale)}</span>
        </span>
      )}
    </span>
      {(view.truncated || collapsible) && (
        <Button
          variant="ghost"
          size="sm"
          label={
            view.truncated
              ? t("kit.quoted.show_full", { count: view.totalChars }, locale)
              : t("kit.quoted.show_less", undefined, locale)
          }
          onClick={() => setExpanded(!expanded)}
        />
      )}
    </span>
  );
}
