// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { advanceLine } from './markdown-blocks.mjs';

// CommonMark parenthesis nesting cap for unbracketed link destinations.
const MAX_PAREN_DEPTH = 32;
// CommonMark section 4.7 maximum character count inside a link label.
const MAX_REF_LABEL_LENGTH = 999;
const ANGLE_DESTINATION = /<((?:\\.|[^<>\\\r\n])*)>/y;
const HTML_TAG_NAME = /[A-Za-z][A-Za-z0-9-]*/y;
const HTML_ATTR_NAME = /[A-Za-z_:][A-Za-z0-9_.:-]*/y;
const URI_AUTOLINK = /<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^\x00-\x20\x7f<>]*)>/y;
const EMAIL_AUTOLINK = /<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*>/y;
const UNQUOTED_HTML_STOP = /[ \t\r\n"'=<>`]/;
export const ESCAPABLE_PUNCTUATION = /[!-/:-@[-`{-~]/;
const ESCAPED_PUNCTUATION = /\\([!-/:-@[-`{-~])/g;
const INLINE_SPACES = ' \t';

function isAsciiWhitespace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\f' || ch === '\r';
}

export function trimAsciiWhitespace(text, start, end) {
  let s = start;
  let e = end;
  while (s < e && isAsciiWhitespace(text[s])) s += 1;
  while (e > s && isAsciiWhitespace(text[e - 1])) e -= 1;
  return text.slice(s, e);
}

function isLineEnd(markdown, pos) {
  return pos >= markdown.length || markdown[pos] === '\n';
}

function skipHorizontalSpace(markdown, start) {
  let i = start;
  while (i < markdown.length && (markdown[i] === ' ' || markdown[i] === '\t')) i += 1;
  return i;
}

function skipSingleBreakWhitespace(markdown, start, spaceChars, containers = null) {
  let i = start;
  let seenNewline = false;
  while (i < markdown.length) {
    const ch = markdown[i];
    if (spaceChars.includes(ch)) {
      i += 1;
      continue;
    }
    if (ch === '\n') {
      if (seenNewline) return -1;
      seenNewline = true;
      const next = advanceLine(markdown, i, containers);
      if (next === -1) return -1;
      i = next;
      continue;
    }
    break;
  }
  return i;
}

function unescapeDestination(target) {
  return target.replace(ESCAPED_PUNCTUATION, '$1');
}

function normalizeLinkLabel(raw) {
  return trimAsciiWhitespace(raw, 0, raw.length)
    .replace(/[ \t\n]+/g, ' ')
    .toUpperCase()
    .toLowerCase();
}

export function matchBracketLabel(markdown, openBracket, containers = null) {
  if (markdown[openBracket] !== '[') return null;
  let i = openBracket + 1;
  let segStart = i;
  let raw = '';
  let length = 0;
  let hasNonSpace = false;

  while (i < markdown.length && length <= MAX_REF_LABEL_LENGTH) {
    const ch = markdown[i];
    if (ch === ']') {
      if (!hasNonSpace) return null;
      raw += markdown.slice(segStart, i);
      return { key: normalizeLinkLabel(raw), end: i + 1 };
    }
    if (ch === '[') return null;
    if (ch === '\\' && i + 1 < markdown.length && ESCAPABLE_PUNCTUATION.test(markdown[i + 1])) {
      length += 2;
      if (length > MAX_REF_LABEL_LENGTH) return null;
      hasNonSpace = true;
      i += 2;
      continue;
    }
    if (ch === '\n') {
      length += 1;
      if (length > MAX_REF_LABEL_LENGTH) return null;
      const next = advanceLine(markdown, i, containers);
      if (next === -1) return null;
      raw += markdown.slice(segStart, i) + ' ';
      i = next;
      segStart = next;
      continue;
    }
    length += 1;
    if (length > MAX_REF_LABEL_LENGTH) return null;
    if (ch !== ' ' && ch !== '\t') hasNonSpace = true;
    i += 1;
  }
  return null;
}

function matchLinkTitle(markdown, start, containers = null) {
  const open = markdown[start];
  const close = open === '"' || open === "'" ? open : open === '(' ? ')' : '';
  if (!close) return -1;

  let i = start + 1;
  while (i < markdown.length) {
    const ch = markdown[i];
    if (ch === '\\' && i + 1 < markdown.length && ESCAPABLE_PUNCTUATION.test(markdown[i + 1])) {
      i += 2;
      continue;
    }
    if (ch === close) return i + 1;
    if (open === '(' && ch === '(') return -1;
    if (ch === '\n') {
      const next = advanceLine(markdown, i, containers);
      if (next === -1) return -1;
      i = next;
      continue;
    }
    i += 1;
  }
  return -1;
}

function matchInlineLinkEnd(markdown, start, containers = null) {
  const beforeTitle = skipSingleBreakWhitespace(markdown, start, INLINE_SPACES, containers);
  if (beforeTitle === -1) return -1;
  if (markdown[beforeTitle] === ')') return beforeTitle + 1;
  if (beforeTitle === start) return -1;

  const titleEnd = matchLinkTitle(markdown, beforeTitle, containers);
  if (titleEnd === -1) return -1;
  const afterTitle = skipSingleBreakWhitespace(markdown, titleEnd, INLINE_SPACES, containers);
  if (afterTitle === -1 || markdown[afterTitle] !== ')') return -1;
  return afterTitle + 1;
}

function matchNextLineRefTitle(markdown, newlinePos, containers) {
  const next = advanceLine(markdown, newlinePos, containers);
  if (next === -1) return -1;
  const titleStart = skipHorizontalSpace(markdown, next);
  const titleEnd = matchLinkTitle(markdown, titleStart, containers);
  if (titleEnd === -1) return -1;
  const afterTitle = skipHorizontalSpace(markdown, titleEnd);
  if (!isLineEnd(markdown, afterTitle)) return -1;
  return afterTitle < markdown.length ? afterTitle + 1 : afterTitle;
}

function matchReferenceLinkEnd(markdown, start, containers) {
  const p = skipHorizontalSpace(markdown, start);
  if (isLineEnd(markdown, p)) {
    if (p >= markdown.length) return p;
    const withTitle = matchNextLineRefTitle(markdown, p, containers);
    return withTitle !== -1 ? withTitle : p + 1;
  }

  if (p === start) return -1;
  const titleEnd = matchLinkTitle(markdown, p, containers);
  if (titleEnd === -1) return -1;
  const afterTitle = skipHorizontalSpace(markdown, titleEnd);
  if (!isLineEnd(markdown, afterTitle)) return -1;
  return afterTitle < markdown.length ? afterTitle + 1 : afterTitle;
}

function destination(markdown, start, inline, lastCloseParen) {
  if (markdown[start] === '<') {
    ANGLE_DESTINATION.lastIndex = start;
    const match = ANGLE_DESTINATION.exec(markdown);
    if (match) return { target: match[1], end: ANGLE_DESTINATION.lastIndex };
    return null;
  }

  let end = start;
  let depth = 0;
  const limit = inline ? lastCloseParen : markdown.length;
  while (end < markdown.length) {
    if (inline && end > limit) return null;
    const char = markdown[end];
    if (char === ' ' || char === '\t' || char === '\n' || char === '\r' || (char === ')' && depth === 0)) break;
    const code = char.charCodeAt(0);
    if (code <= 0x1f || code === 0x7f) return null;
    if (char === '\\' && ESCAPABLE_PUNCTUATION.test(markdown[end + 1] ?? '')) {
      end += 2;
      continue;
    }
    if (char === '(') {
      depth += 1;
      if (depth > MAX_PAREN_DEPTH) return null;
    }
    if (char === ')') depth -= 1;
    end += 1;
  }
  if (depth !== 0) return null;
  return { target: markdown.slice(start, end), end };
}

export function matchInlineLinkTail(markdown, openParen, lastCloseParen, containers = null) {
  if (openParen >= lastCloseParen) return null;
  const destStart = skipSingleBreakWhitespace(markdown, openParen + 1, INLINE_SPACES, containers);
  if (destStart === -1) return null;
  if (markdown[destStart] === ')') return { target: '', end: destStart + 1 };

  const link = destination(markdown, destStart, true, lastCloseParen);
  if (!link || (markdown[destStart] !== '<' && !link.target)) return null;
  const end = matchInlineLinkEnd(markdown, link.end, containers);
  if (end === -1) return null;
  return { target: unescapeDestination(link.target), end };
}

export function matchReferenceDef(markdown, lead, containers, allowIndented = false) {
  if ((!allowIndented && lead.spaces > 3) || markdown[lead.pos] !== '[' || markdown[lead.pos + 1] === '^') return null;
  const label = matchBracketLabel(markdown, lead.pos, containers);
  if (!label || markdown[label.end] !== ':') return null;
  const destStart = skipSingleBreakWhitespace(markdown, label.end + 1, INLINE_SPACES, containers);
  if (destStart === -1 || isLineEnd(markdown, destStart)) return null;
  const link = destination(markdown, destStart, false, markdown.length);
  if (!link || (markdown[destStart] !== '<' && !link.target)) return null;
  const end = matchReferenceLinkEnd(markdown, link.end, containers);
  if (end === -1) return null;
  return { key: label.key, target: unescapeDestination(link.target), end };
}

function findHtmlQuoteEnd(markdown, start, quote, containers = null) {
  let i = start;
  while (i < markdown.length) {
    const ch = markdown[i];
    if (ch === quote) return i;
    if (ch === '\n') {
      const next = advanceLine(markdown, i, containers);
      if (next === -1) return -1;
      i = next;
      continue;
    }
    i += 1;
  }
  return -1;
}

function parseHtmlOpenTag(markdown, attrStart, linkAttribute, containers = null) {
  let j = attrStart;
  let linkValue = null;
  let needWhitespace = true;

  while (j < markdown.length) {
    const ws = skipSingleBreakWhitespace(markdown, j, INLINE_SPACES, containers);
    if (ws === -1) return null;
    const hadWhitespace = ws > j;
    j = ws;
    if (j >= markdown.length) return null;

    if (markdown[j] === '>') return { end: j + 1, value: linkValue };
    if (markdown[j] === '/') return markdown[j + 1] === '>' ? { end: j + 2, value: linkValue } : null;
    if (needWhitespace && !hadWhitespace) return null;

    HTML_ATTR_NAME.lastIndex = j;
    const nameMatch = HTML_ATTR_NAME.exec(markdown);
    if (!nameMatch) return null;
    const attrName = nameMatch[0].toLowerCase();
    const nameEnd = HTML_ATTR_NAME.lastIndex;

    const afterName = skipSingleBreakWhitespace(markdown, nameEnd, INLINE_SPACES, containers);
    if (afterName === -1) return null;
    if (markdown[afterName] !== '=') {
      j = afterName;
      needWhitespace = afterName === nameEnd;
      continue;
    }

    const valStart = skipSingleBreakWhitespace(markdown, afterName + 1, INLINE_SPACES, containers);
    if (valStart === -1 || valStart >= markdown.length) return null;

    let valContentStart;
    let valContentEnd;
    const quote = markdown[valStart];
    if (quote === '"' || quote === "'") {
      const closeQuote = findHtmlQuoteEnd(markdown, valStart + 1, quote, containers);
      if (closeQuote === -1) return null;
      valContentStart = valStart + 1;
      valContentEnd = closeQuote;
      j = closeQuote + 1;
    } else {
      let valEnd = valStart;
      while (valEnd < markdown.length && !UNQUOTED_HTML_STOP.test(markdown[valEnd])) valEnd += 1;
      if (valEnd === valStart) return null;
      valContentStart = valStart;
      valContentEnd = valEnd;
      j = valEnd;
    }
    needWhitespace = true;

    if (linkAttribute && attrName === linkAttribute && linkValue === null) {
      linkValue = trimAsciiWhitespace(markdown, valContentStart, valContentEnd);
    }
  }
  return null;
}

export function matchHtmlOpenTag(markdown, lt, lastGt, containers = null) {
  if (lt >= lastGt) return null;
  HTML_TAG_NAME.lastIndex = lt + 1;
  const match = HTML_TAG_NAME.exec(markdown);
  if (!match) return null;
  const tagName = match[0].toLowerCase();
  const linkAttribute = tagName === 'a' ? 'href' : tagName === 'img' ? 'src' : null;
  const parsed = parseHtmlOpenTag(markdown, HTML_TAG_NAME.lastIndex, linkAttribute, containers);
  if (!parsed) return null;
  return { end: parsed.end, value: parsed.value, tagName };
}

export function matchAutolink(markdown, lt, lastGt) {
  if (lt >= lastGt) return null;
  URI_AUTOLINK.lastIndex = lt;
  const uri = URI_AUTOLINK.exec(markdown);
  if (uri) return { end: URI_AUTOLINK.lastIndex, value: uri[1] };

  EMAIL_AUTOLINK.lastIndex = lt;
  if (EMAIL_AUTOLINK.exec(markdown)) return { end: EMAIL_AUTOLINK.lastIndex, value: null };
  return null;
}
