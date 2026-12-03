// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { matchContainerPrefix } from './markdown-blocks.mjs';
import { matchHtmlOpenTag } from './markdown-destinations.mjs';

const HTML_TYPE1_CLOSE = /<\/(?:pre|script|style|textarea)>/gi;
const HTML_DECL_START = /<![A-Z]+[ \t\n\f]/y;
const HTML_RAWTEXT_CLOSE = Object.freeze({
  script: /<\/script[ \t\n\f]*>/gi,
  style: /<\/style[ \t\n\f]*>/gi,
  textarea: /<\/textarea[ \t\n\f]*>/gi,
});
const HTML_DELIMITED_SPEC = Object.freeze({
  2: { offset: 2, token: '-->', cacheKey: 'cachedCommentClose' },
  3: { offset: 1, token: '?>', cacheKey: 'cachedPiClose' },
  4: { offset: 3, token: '>', cacheKey: 'cachedDeclClose' },
  5: { offset: 9, token: ']]>', cacheKey: 'cachedCdataClose' },
});

export function createHtmlCloseCache() {
  return {
    cachedType1Close: -2,
    cachedType1CloseEnd: -1,
    cachedCommentClose: -2,
    cachedPiClose: -2,
    cachedDeclClose: -2,
    cachedCdataClose: -2,
    rawClose: {
      script: { start: -2, end: -1 },
      style: { start: -2, end: -1 },
      textarea: { start: -2, end: -1 },
    },
  };
}

function findCachedIndex(text, cache, key, token, searchFrom) {
  if (cache[key] !== -1 && cache[key] < searchFrom) {
    cache[key] = text.indexOf(token, searchFrom);
  }
  return cache[key];
}

function findCachedType1Close(markdown, cache, searchFrom) {
  if (cache.cachedType1Close !== -1 && cache.cachedType1Close < searchFrom) {
    HTML_TYPE1_CLOSE.lastIndex = searchFrom;
    const match = HTML_TYPE1_CLOSE.exec(markdown);
    cache.cachedType1Close = match ? match.index : -1;
    cache.cachedType1CloseEnd = match ? HTML_TYPE1_CLOSE.lastIndex : -1;
  }
  return cache.cachedType1Close;
}

function findCachedRawTextClose(text, rawClose, tagName, searchFrom) {
  const entry = rawClose[tagName];
  if (entry.start !== -1 && entry.start < searchFrom) {
    const re = HTML_RAWTEXT_CLOSE[tagName];
    re.lastIndex = searchFrom;
    const match = re.exec(text);
    entry.start = match ? match.index : -1;
    entry.end = match ? re.lastIndex : -1;
  }
  return entry;
}

export function matchInlineRawHtml(text, pos, cache, lastGt) {
  if (text.startsWith('<!--', pos)) {
    const close = findCachedIndex(text, cache, 'cachedCommentClose', '-->', pos + 2);
    return close !== -1 ? close + 3 : -1;
  }
  if (text.startsWith('<?', pos)) {
    const close = findCachedIndex(text, cache, 'cachedPiClose', '?>', pos + 2);
    return close !== -1 ? close + 2 : -1;
  }
  if (text.startsWith('<![CDATA[', pos)) {
    const close = findCachedIndex(text, cache, 'cachedCdataClose', ']]>', pos + 9);
    return close !== -1 ? close + 3 : -1;
  }
  if (pos < lastGt && text[pos] === '<' && text[pos + 1] === '!') {
    HTML_DECL_START.lastIndex = pos;
    if (HTML_DECL_START.exec(text)) {
      const gt = findCachedIndex(text, cache, 'cachedDeclClose', '>', HTML_DECL_START.lastIndex);
      return gt !== -1 ? gt + 1 : -1;
    }
  }
  return -1;
}

function scanRawHtml(text, targets) {
  scanRawHtmlSegment(text, 0, text.length, null, text.lastIndexOf('>'), targets, createHtmlCloseCache());
}

function scanRawHtmlSegment(markdown, start, lineEnd, containers, lastGt, targets, cache) {
  let i = start;
  while (i < lineEnd) {
    const lt = markdown.indexOf('<', i);
    if (lt === -1 || lt >= lineEnd) break;
    if (markdown.startsWith('<!--', lt)) {
      const close = findCachedIndex(markdown, cache, 'cachedCommentClose', '-->', lt + 2);
      if (close === -1 || close >= lineEnd) break;
      i = close + 3;
      continue;
    }
    const specialEnd = matchInlineRawHtml(markdown, lt, cache, lastGt);
    if (specialEnd !== -1 && specialEnd <= lineEnd) {
      i = specialEnd;
      continue;
    }
    const tag = matchHtmlOpenTag(markdown, lt, lastGt, containers);
    if (!tag) {
      i = lt + 1;
      continue;
    }
    if (tag.value) targets.push(tag.value);
    if (Object.hasOwn(HTML_RAWTEXT_CLOSE, tag.tagName)) {
      const close = findCachedRawTextClose(markdown, cache.rawClose, tag.tagName, tag.end);
      if (close.start === -1 || close.end > lineEnd) break;
      i = close.end;
      continue;
    }
    i = tag.end;
  }
  return i;
}

function finishHtmlBlockTail(markdown, closeEnd, containers, lastGt, targets, cache) {
  const nl = markdown.indexOf('\n', closeEnd);
  const lineEnd = nl === -1 ? markdown.length : nl;
  const nextLine = nl === -1 ? markdown.length : nl + 1;
  const scanEnd = closeEnd < lineEnd
    ? scanRawHtmlSegment(markdown, closeEnd, lineEnd, containers, lastGt, targets, cache)
    : closeEnd;
  if (scanEnd <= nextLine) return { nextPos: nextLine, tail: '', matchedContainers: -1 };

  const tailLineStart = markdown.lastIndexOf('\n', scanEnd - 1) + 1;
  const matchedContainers = matchContainerPrefix(markdown, tailLineStart, containers).matched;
  const tailNl = markdown.indexOf('\n', scanEnd);
  const tailEnd = tailNl === -1 ? markdown.length : tailNl;
  return {
    nextPos: tailNl === -1 ? markdown.length : tailNl + 1,
    tail: markdown.slice(scanEnd, tailEnd),
    matchedContainers,
  };
}

function consumeType1HtmlBlock(markdown, block, containers, lastGt, targets, cache) {
  const scanContent = block.tagName === 'pre';
  if (containers.frames.length === 0) {
    const close = findCachedType1Close(markdown, cache, block.start);
    if (close === -1) {
      if (scanContent) scanRawHtml(markdown.slice(block.start), targets);
      return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
    }
    const closeEnd = cache.cachedType1CloseEnd;
    if (!scanContent) {
      return finishHtmlBlockTail(markdown, closeEnd, containers, lastGt, targets, cache);
    }
    const firstNl = markdown.indexOf('\n', block.start);
    if (firstNl === -1 || closeEnd <= firstNl) {
      return finishHtmlBlockTail(markdown, block.start, containers, lastGt, targets, cache);
    }
    scanRawHtml(markdown.slice(block.start, closeEnd), targets);
    return finishHtmlBlockTail(markdown, closeEnd, containers, lastGt, targets, cache);
  }

  const htmlLines = [];
  let pos = block.start;
  let contentStart = block.start;
  while (pos < markdown.length) {
    const nl = markdown.indexOf('\n', pos);
    const lineEnd = nl === -1 ? markdown.length : nl;
    const close = findCachedType1Close(markdown, cache, contentStart);
    if (close !== -1 && close < lineEnd) {
      const closeEnd = cache.cachedType1CloseEnd;
      if (!scanContent) {
        return finishHtmlBlockTail(markdown, closeEnd, containers, lastGt, targets, cache);
      }
      if (htmlLines.length === 0) {
        return finishHtmlBlockTail(markdown, contentStart, containers, lastGt, targets, cache);
      }
      htmlLines.push(markdown.slice(contentStart, closeEnd));
      scanRawHtml(htmlLines.join('\n'), targets);
      return finishHtmlBlockTail(markdown, closeEnd, containers, lastGt, targets, cache);
    }
    if (scanContent) htmlLines.push(markdown.slice(contentStart, lineEnd));
    if (nl === -1) {
      if (scanContent) scanRawHtml(htmlLines.join('\n'), targets);
      return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
    }
    const nextLine = nl + 1;
    const prefix = matchContainerPrefix(markdown, nextLine, containers);
    if (prefix.matched < containers.frames.length) {
      if (scanContent) scanRawHtml(htmlLines.join('\n'), targets);
      return { nextPos: nextLine, tail: '', matchedContainers: -1 };
    }
    pos = nextLine;
    contentStart = prefix.cursor.pos;
  }
  if (scanContent && htmlLines.length > 0) scanRawHtml(htmlLines.join('\n'), targets);
  return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
}

function consumeDelimitedHtmlBlock(markdown, block, containers, lastGt, targets, cache) {
  const { offset, token, cacheKey } = HTML_DELIMITED_SPEC[block.type];
  let searchFrom = block.start + offset;
  if (containers.frames.length === 0) {
    const close = findCachedIndex(markdown, cache, cacheKey, token, searchFrom);
    if (close === -1) return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
    return finishHtmlBlockTail(markdown, close + token.length, containers, lastGt, targets, cache);
  }

  let pos = block.start;
  while (pos < markdown.length) {
    const nl = markdown.indexOf('\n', pos);
    const lineEnd = nl === -1 ? markdown.length : nl;
    const close = findCachedIndex(markdown, cache, cacheKey, token, searchFrom);
    if (close !== -1 && close < lineEnd) {
      return finishHtmlBlockTail(markdown, close + token.length, containers, lastGt, targets, cache);
    }
    if (nl === -1) return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
    const nextLine = nl + 1;
    const prefix = matchContainerPrefix(markdown, nextLine, containers);
    if (prefix.matched < containers.frames.length) {
      return { nextPos: nextLine, tail: '', matchedContainers: -1 };
    }
    pos = nextLine;
    searchFrom = prefix.cursor.pos;
  }
  return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
}

function consumeBlankEndedHtmlBlock(markdown, block, containers, targets) {
  const firstNl = markdown.indexOf('\n', block.start);
  const firstEnd = firstNl === -1 ? markdown.length : firstNl;
  const htmlLines = [markdown.slice(block.start, firstEnd)];
  if (firstNl === -1) {
    scanRawHtml(htmlLines[0], targets);
    return { nextPos: markdown.length, tail: '', matchedContainers: -1 };
  }

  let pos = firstNl + 1;
  while (pos < markdown.length) {
    const prefix = matchContainerPrefix(markdown, pos, containers);
    if (prefix.matched < containers.frames.length || prefix.isBlank) break;
    const nl = markdown.indexOf('\n', pos);
    const lineEnd = nl === -1 ? markdown.length : nl;
    htmlLines.push(markdown.slice(prefix.cursor.pos, lineEnd));
    if (nl === -1) {
      pos = markdown.length;
      break;
    }
    pos = nl + 1;
  }
  scanRawHtml(htmlLines.join('\n'), targets);
  return { nextPos: pos, tail: '', matchedContainers: -1 };
}

export function consumeHtmlBlock(markdown, block, containers, lastGt, targets, cache) {
  if (block.type === 1) {
    return consumeType1HtmlBlock(markdown, block, containers, lastGt, targets, cache);
  }
  if (block.type <= 5) {
    return consumeDelimitedHtmlBlock(markdown, block, containers, lastGt, targets, cache);
  }
  return consumeBlankEndedHtmlBlock(markdown, block, containers, targets);
}
