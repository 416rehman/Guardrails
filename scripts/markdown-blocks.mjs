// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

const HTML_TYPE1_START = /<(pre|script|style|textarea)(?:[ \t>]|(?=\n|$))/iy;
const HTML_TAG_NAME = /[A-Za-z][A-Za-z0-9-]*/y;
const HTML_ATTR_NAME = /[A-Za-z_:][A-Za-z0-9_.:-]*/y;
const UNQUOTED_HTML_STOP = /[ \t\r\n"'=<>`]/;
const HTML_TYPE1_TAGS = new Set(['pre', 'script', 'style', 'textarea']);
const HTML_TYPE6_TAGS = new Set([
  'address', 'article', 'aside', 'base', 'basefont', 'blockquote', 'body',
  'caption', 'center', 'col', 'colgroup', 'dd', 'details', 'dialog', 'dir',
  'div', 'dl', 'dt', 'fieldset', 'figcaption', 'figure', 'footer', 'form',
  'frame', 'frameset', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'head', 'header',
  'hr', 'html', 'iframe', 'legend', 'li', 'link', 'main', 'menu', 'menuitem',
  'nav', 'noframes', 'ol', 'optgroup', 'option', 'p', 'param', 'search',
  'section', 'summary', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead',
  'title', 'tr', 'track', 'ul',
]);

export function isBlankLineAt(markdown, start) {
  let i = start;
  while (i < markdown.length && (markdown[i] === ' ' || markdown[i] === '\t')) i += 1;
  return i >= markdown.length || markdown[i] === '\n';
}

export function measureSpaces(markdown, cursor) {
  let pos = cursor.pos;
  let col = cursor.col + cursor.virtualSpaces;
  let spaces = cursor.virtualSpaces;
  while (pos < markdown.length) {
    const ch = markdown[pos];
    if (ch === ' ') {
      pos += 1;
      col += 1;
      spaces += 1;
    } else if (ch === '\t') {
      const step = 4 - (col % 4);
      pos += 1;
      col += step;
      spaces += step;
    } else {
      break;
    }
  }
  return { pos, col, spaces, isBlank: pos >= markdown.length || markdown[pos] === '\n' };
}

export function advanceColumns(markdown, cursor, count) {
  let pos = cursor.pos;
  let col = cursor.col;
  let virtualSpaces = cursor.virtualSpaces;
  let remaining = count;
  if (virtualSpaces > 0) {
    if (virtualSpaces >= remaining) {
      return { pos, col: col + remaining, virtualSpaces: virtualSpaces - remaining };
    }
    col += virtualSpaces;
    remaining -= virtualSpaces;
    virtualSpaces = 0;
  }
  while (remaining > 0 && pos < markdown.length) {
    const ch = markdown[pos];
    if (ch === ' ') {
      pos += 1;
      col += 1;
      remaining -= 1;
    } else if (ch === '\t') {
      const step = 4 - (col % 4);
      pos += 1;
      if (step > remaining) {
        return { pos, col: col + remaining, virtualSpaces: step - remaining };
      }
      col += step;
      remaining -= step;
    } else {
      break;
    }
  }
  return { pos, col, virtualSpaces: 0 };
}

export function consumeQuoteMarker(markdown, gtPos, gtCol) {
  const pos = gtPos + 1;
  const col = gtCol + 1;
  const ch = markdown[pos];
  if (ch === ' ') return { pos: pos + 1, col: col + 1, virtualSpaces: 0 };
  if (ch === '\t') {
    const step = 4 - (col % 4);
    return { pos: pos + 1, col: col + 1, virtualSpaces: step - 1 };
  }
  return { pos, col, virtualSpaces: 0 };
}

export function pushContainer(stack, frame) {
  if (frame.kind === 'quote') stack.quotes.push(stack.frames.length);
  else if (!frame.hasContent) stack.emptyLists.push(stack.frames.length);
  stack.frames.push(frame);
}

export function truncateContainers(stack, newLen) {
  stack.frames.length = newLen;
  while (stack.quotes.length > 0 && stack.quotes[stack.quotes.length - 1] >= newLen) {
    stack.quotes.pop();
  }
  while (stack.emptyLists.length > 0 && stack.emptyLists[stack.emptyLists.length - 1] >= newLen) {
    stack.emptyLists.pop();
  }
}

export function markContainersHaveContent(stack) {
  const { frames, emptyLists } = stack;
  while (emptyLists.length > 0) {
    frames[emptyLists.pop()].hasContent = true;
  }
}

export function popEmptyLists(stack) {
  const { frames, emptyLists } = stack;
  while (frames.length > 0) {
    const top = frames[frames.length - 1];
    if (top.kind !== 'list' || top.hasContent) break;
    frames.pop();
    if (emptyLists.length > 0 && emptyLists[emptyLists.length - 1] === frames.length) {
      emptyLists.pop();
    }
  }
}

export function matchContainerPrefix(markdown, lineStart, stack) {
  let cursor = { pos: lineStart, col: 0, virtualSpaces: 0 };
  let lead = null;
  let q = 0;
  const { frames, quotes } = stack;
  for (let idx = 0; idx < frames.length; idx += 1) {
    if (!lead) lead = measureSpaces(markdown, cursor);
    if (lead.isBlank) {
      const matched = q < quotes.length ? quotes[q] : frames.length;
      return { matched, cursor, lead, isBlank: true };
    }
    const frame = frames[idx];
    if (frame.kind === 'quote') {
      if (lead.spaces > 3 || markdown[lead.pos] !== '>') {
        return { matched: idx, cursor, lead, isBlank: false };
      }
      cursor = consumeQuoteMarker(markdown, lead.pos, lead.col);
      lead = null;
      q += 1;
    } else {
      if (lead.spaces < frame.indent) {
        return { matched: idx, cursor, lead, isBlank: false };
      }
      cursor = advanceColumns(markdown, cursor, frame.indent);
      lead.spaces -= frame.indent;
    }
  }
  if (!lead) lead = measureSpaces(markdown, cursor);
  return { matched: frames.length, cursor, lead, isBlank: lead.isBlank };
}

export function matchFenceOpen(markdown, lead) {
  if (lead.spaces > 3) return null;
  const i = lead.pos;
  const marker = markdown[i];
  if (marker !== '`' && marker !== '~') return null;

  let len = 0;
  while (markdown[i + len] === marker) len += 1;
  if (len < 3) return null;

  let lineEnd = markdown.indexOf('\n', i + len);
  if (lineEnd === -1) lineEnd = markdown.length;
  if (marker === '`' && markdown.slice(i + len, lineEnd).includes('`')) return null;

  return { marker, len, nextLine: lineEnd < markdown.length ? lineEnd + 1 : markdown.length };
}

export function isFenceClose(markdown, lead, marker, minLen) {
  if (lead.spaces > 3) return false;
  const i = lead.pos;
  let len = 0;
  while (markdown[i + len] === marker) len += 1;
  if (len < minLen) return false;
  return isBlankLineAt(markdown, i + len);
}

function skipSpacesTabs(markdown, start, limit) {
  let i = start;
  while (i < limit && (markdown[i] === ' ' || markdown[i] === '\t')) i += 1;
  return i;
}

function matchHtmlType6(markdown, pos) {
  let nameStart = pos + 1;
  if (markdown[nameStart] === '/') nameStart += 1;
  HTML_TAG_NAME.lastIndex = nameStart;
  const match = HTML_TAG_NAME.exec(markdown);
  if (!match || !HTML_TYPE6_TAGS.has(match[0].toLowerCase())) return false;
  const after = HTML_TAG_NAME.lastIndex;
  if (after >= markdown.length) return true;
  const next = markdown[after];
  return next === ' ' || next === '\t' || next === '\n' || next === '>'
    || (next === '/' && markdown[after + 1] === '>');
}

function matchHtmlType7CloseTag(markdown, start, lineEnd) {
  HTML_TAG_NAME.lastIndex = start;
  const match = HTML_TAG_NAME.exec(markdown);
  if (!match || HTML_TAG_NAME.lastIndex > lineEnd) return false;
  const gt = skipSpacesTabs(markdown, HTML_TAG_NAME.lastIndex, lineEnd);
  if (gt >= lineEnd || markdown[gt] !== '>') return false;
  return skipSpacesTabs(markdown, gt + 1, lineEnd) === lineEnd;
}

function matchHtmlType7AttrValue(markdown, start, lineEnd) {
  if (start >= lineEnd) return -1;
  const quote = markdown[start];
  if (quote === '"' || quote === "'") {
    const close = markdown.indexOf(quote, start + 1);
    return close === -1 || close >= lineEnd ? -1 : close + 1;
  }
  let i = start;
  while (i < lineEnd && !UNQUOTED_HTML_STOP.test(markdown[i])) i += 1;
  return i === start ? -1 : i;
}

function matchHtmlType7Line(markdown, pos, lineEnd) {
  if (markdown[pos + 1] === '/') return matchHtmlType7CloseTag(markdown, pos + 2, lineEnd);
  HTML_TAG_NAME.lastIndex = pos + 1;
  const match = HTML_TAG_NAME.exec(markdown);
  if (!match || HTML_TAG_NAME.lastIndex > lineEnd) return false;
  if (HTML_TYPE1_TAGS.has(match[0].toLowerCase())) return false;

  let i = HTML_TAG_NAME.lastIndex;
  while (i < lineEnd) {
    const afterWs = skipSpacesTabs(markdown, i, lineEnd);
    const hadWs = afterWs > i;
    i = afterWs;
    if (i >= lineEnd) return false;
    if (markdown[i] === '>') return skipSpacesTabs(markdown, i + 1, lineEnd) === lineEnd;
    if (markdown[i] === '/') {
      return i + 1 < lineEnd && markdown[i + 1] === '>' && skipSpacesTabs(markdown, i + 2, lineEnd) === lineEnd;
    }
    if (!hadWs) return false;

    HTML_ATTR_NAME.lastIndex = i;
    const attr = HTML_ATTR_NAME.exec(markdown);
    if (!attr || HTML_ATTR_NAME.lastIndex > lineEnd) return false;
    const afterName = HTML_ATTR_NAME.lastIndex;
    const eqPos = skipSpacesTabs(markdown, afterName, lineEnd);
    if (eqPos >= lineEnd || markdown[eqPos] !== '=') {
      i = afterName;
      continue;
    }
    const valStart = skipSpacesTabs(markdown, eqPos + 1, lineEnd);
    const valEnd = matchHtmlType7AttrValue(markdown, valStart, lineEnd);
    if (valEnd === -1) return false;
    i = valEnd;
  }
  return false;
}

export function matchHtmlBlockOpen(markdown, lead, allowType7 = false, lineEnd = -1) {
  if (lead.spaces > 3 || markdown[lead.pos] !== '<') return null;
  const pos = lead.pos;

  HTML_TYPE1_START.lastIndex = pos;
  const type1 = HTML_TYPE1_START.exec(markdown);
  if (type1) {
    return { type: 1, tagName: type1[1].toLowerCase(), start: pos };
  }
  if (markdown.startsWith('<!--', pos)) return { type: 2, start: pos };
  if (markdown.startsWith('<?', pos)) return { type: 3, start: pos };
  if (markdown[pos + 1] === '!') {
    if (markdown.startsWith('<![CDATA[', pos)) return { type: 5, start: pos };
    const ch = markdown[pos + 2];
    if (ch >= 'A' && ch <= 'Z') return { type: 4, start: pos };
  }
  if (matchHtmlType6(markdown, pos)) return { type: 6, start: pos };
  if (allowType7 && lineEnd !== -1 && matchHtmlType7Line(markdown, pos, lineEnd)) {
    return { type: 7, start: pos };
  }
  return null;
}

export function matchAtxHeading(markdown, lead) {
  if (lead.spaces > 3) return -1;
  const i = lead.pos;
  let hashes = 0;
  while (hashes < 7 && markdown[i + hashes] === '#') hashes += 1;
  if (hashes === 0 || hashes > 6) return -1;
  const after = i + hashes;
  const ch = markdown[after];
  if (after < markdown.length && ch !== ' ' && ch !== '\t' && ch !== '\n') return -1;
  return after;
}

export function isThematicBreak(markdown, lead, failCache = null) {
  if (lead.spaces > 3) return false;
  let i = lead.pos;
  const marker = markdown[i];
  if (marker !== '*' && marker !== '-' && marker !== '_') return false;
  if (failCache && i <= failCache[marker]) return false;

  let count = 0;
  while (i < markdown.length && markdown[i] !== '\n') {
    if (markdown[i] === marker) {
      count += 1;
    } else if (markdown[i] !== ' ' && markdown[i] !== '\t') {
      if (failCache) failCache[marker] = i;
      return false;
    }
    i += 1;
  }
  if (count < 3) {
    if (failCache) failCache[marker] = i;
    return false;
  }
  return true;
}

export function isSetextUnderline(markdown, lead) {
  if (lead.spaces > 3) return false;
  let i = lead.pos;
  const marker = markdown[i];
  if (marker !== '=' && marker !== '-') return false;
  while (markdown[i] === marker) i += 1;
  return isBlankLineAt(markdown, i);
}

export function matchListMarker(markdown, lead, failCache = null) {
  if (lead.spaces > 3 || isThematicBreak(markdown, lead, failCache)) return null;
  let i = lead.pos;
  const ch = markdown[i];
  let isOrdered = false;
  let isOne = false;
  if (ch === '-' || ch === '+' || ch === '*') {
    i += 1;
  } else if (ch >= '0' && ch <= '9') {
    const digitStart = i;
    while (markdown[i] >= '0' && markdown[i] <= '9' && i - digitStart < 9) i += 1;
    if (markdown[i] !== '.' && markdown[i] !== ')') return null;
    isOrdered = true;
    isOne = Number(markdown.slice(digitStart, i)) === 1;
    i += 1;
  } else {
    return null;
  }

  const sep = markdown[i];
  if (i < markdown.length && sep !== ' ' && sep !== '\t' && sep !== '\n') return null;

  const markerWidth = i - lead.pos;
  const afterMarkerCol = lead.col + markerWidth;
  const afterMarker = { pos: i, col: afterMarkerCol, virtualSpaces: 0 };
  const after = measureSpaces(markdown, afterMarker);
  const isBlank = after.isBlank;
  const padding = isBlank || after.spaces >= 5 ? 1 : after.spaces;
  const cursor = isBlank
    ? { pos: after.pos, col: afterMarkerCol + 1, virtualSpaces: 0 }
    : after.spaces >= 5
      ? advanceColumns(markdown, afterMarker, 1)
      : { pos: after.pos, col: after.col, virtualSpaces: 0 };

  return {
    cursor,
    indent: lead.spaces + markerWidth + padding,
    isBlank,
    canInterruptParagraph: !isBlank && (!isOrdered || isOne),
  };
}

export function canInterruptParagraph(markdown, prefix, containers, failCache = null) {
  if (prefix.isBlank) return true;
  const { lead, matched } = prefix;
  const allMatched = matched === containers.frames.length;
  if (
    (lead.spaces <= 3 && markdown[lead.pos] === '>')
    || Boolean(matchFenceOpen(markdown, lead))
    || matchHtmlBlockOpen(markdown, lead) !== null
    || matchAtxHeading(markdown, lead) !== -1
    || isThematicBreak(markdown, lead, failCache)
    || (allMatched && isSetextUnderline(markdown, lead))
  ) {
    return true;
  }
  const list = matchListMarker(markdown, lead, failCache);
  if (!list) return false;
  return !allMatched || list.canInterruptParagraph;
}

export function advanceLine(markdown, newlinePos, containers = null) {
  const nextLine = newlinePos + 1;
  if (!containers) return nextLine;
  const prefix = matchContainerPrefix(markdown, nextLine, containers);
  if (canInterruptParagraph(markdown, prefix, containers)) return -1;
  return prefix.cursor.pos;
}
