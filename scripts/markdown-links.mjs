// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  canInterruptParagraph,
  consumeQuoteMarker,
  isFenceClose,
  isSetextUnderline,
  isThematicBreak,
  markContainersHaveContent,
  matchAtxHeading,
  matchContainerPrefix,
  matchFenceOpen,
  matchHtmlBlockOpen,
  matchListMarker,
  measureSpaces,
  popEmptyLists,
  pushContainer,
  truncateContainers,
} from './markdown-blocks.mjs';
import {
  ESCAPABLE_PUNCTUATION,
  matchAutolink,
  matchBracketLabel,
  matchHtmlOpenTag,
  matchInlineLinkTail,
  matchReferenceDef,
  trimAsciiWhitespace,
} from './markdown-destinations.mjs';
import {
  consumeHtmlBlock,
  createHtmlCloseCache,
  matchInlineRawHtml,
} from './markdown-html.mjs';

const ALLOWED_EXTERNAL_SCHEME = /^(?:https?:\/\/|mailto:)/i;
const BLOCK_STATE = Object.freeze({
  OPEN: 'open',
  AFTER_REF_DEF: 'after_ref_def',
  PARAGRAPH: 'paragraph',
});

function flushParagraph(state) {
  if (state.paragraphLines.length > 0) {
    state.blocks.push(state.paragraphLines.join('\n'));
    state.paragraphLines.length = 0;
  }
  state.blockState = BLOCK_STATE.OPEN;
}

function appendParagraphLine(state, markdown, cursor, lineEnd) {
  const chunk = markdown.slice(cursor.pos, lineEnd);
  state.paragraphLines.push(cursor.virtualSpaces > 0 ? ' '.repeat(cursor.virtualSpaces) + chunk : chunk);
}

function findFenceEnd(markdown, start, marker, minLen, containers) {
  let pos = start;
  while (pos < markdown.length) {
    const prefix = matchContainerPrefix(markdown, pos, containers);
    if (prefix.matched < containers.frames.length) return pos;
    const nl = markdown.indexOf('\n', pos);
    const nextLine = nl === -1 ? markdown.length : nl + 1;
    if (!prefix.isBlank && isFenceClose(markdown, prefix.lead, marker, minLen)) {
      return nextLine;
    }
    pos = nextLine;
  }
  return markdown.length;
}

function skipIndentedCodeBlock(markdown, start, containers) {
  let pos = start;
  while (pos < markdown.length) {
    const prefix = matchContainerPrefix(markdown, pos, containers);
    if (prefix.matched < containers.frames.length) return pos;
    if (!prefix.isBlank && prefix.lead.spaces < 4) return pos;
    const nl = markdown.indexOf('\n', pos);
    pos = nl === -1 ? markdown.length : nl + 1;
  }
  return markdown.length;
}

function consumeLine(markdown, state, lastGt, targets) {
  const prefix = matchContainerPrefix(markdown, state.i, state.containers);
  const lineNl = markdown.indexOf('\n', state.i);
  const lineEnd = lineNl === -1 ? markdown.length : lineNl;
  const nextLine = lineNl === -1 ? markdown.length : lineNl + 1;

  if (prefix.isBlank) {
    flushParagraph(state);
    truncateContainers(state.containers, prefix.matched);
    popEmptyLists(state.containers);
    state.i = nextLine;
    return;
  }

  const failCache = { '-': -1, '*': -1, '_': -1 };
  let cursor = prefix.cursor;
  let lead = prefix.lead;
  if (prefix.matched < state.containers.frames.length) {
    const interrupts = state.blockState === BLOCK_STATE.OPEN
      || canInterruptParagraph(markdown, prefix, state.containers, failCache);
    if (!interrupts) {
      if (state.blockState === BLOCK_STATE.AFTER_REF_DEF) {
        const ref = matchReferenceDef(markdown, lead, state.containers, true);
        if (ref) {
          state.refLabels.add(ref.key);
          if (ref.target) targets.push(ref.target);
          state.i = ref.end;
          return;
        }
      }
      appendParagraphLine(state, markdown, cursor, lineEnd);
      state.blockState = BLOCK_STATE.PARAGRAPH;
      state.i = nextLine;
      return;
    }
    flushParagraph(state);
    truncateContainers(state.containers, prefix.matched);
  }

  while (cursor.pos < lineEnd) {
    if (lead.spaces <= 3 && markdown[lead.pos] === '>') {
      flushParagraph(state);
      markContainersHaveContent(state.containers);
      pushContainer(state.containers, { kind: 'quote' });
      cursor = consumeQuoteMarker(markdown, lead.pos, lead.col);
      lead = measureSpaces(markdown, cursor);
      if (lead.isBlank) {
        state.i = nextLine;
        return;
      }
      continue;
    }

    const list = matchListMarker(markdown, lead, failCache);
    if (list && (state.blockState === BLOCK_STATE.OPEN || list.canInterruptParagraph)) {
      flushParagraph(state);
      markContainersHaveContent(state.containers);
      pushContainer(state.containers, {
        kind: 'list',
        indent: list.indent,
        hasContent: !list.isBlank,
      });
      cursor = list.cursor;
      lead = measureSpaces(markdown, cursor);
      if (lead.isBlank) {
        state.i = nextLine;
        return;
      }
      continue;
    }
    break;
  }

  if (state.blockState === BLOCK_STATE.OPEN && lead.spaces >= 4) {
    markContainersHaveContent(state.containers);
    state.i = skipIndentedCodeBlock(markdown, nextLine, state.containers);
    return;
  }

  const fence = matchFenceOpen(markdown, lead);
  if (fence) {
    flushParagraph(state);
    markContainersHaveContent(state.containers);
    state.i = findFenceEnd(markdown, fence.nextLine, fence.marker, fence.len, state.containers);
    return;
  }

  const htmlBlock = matchHtmlBlockOpen(
    markdown,
    lead,
    state.blockState === BLOCK_STATE.OPEN,
    lineEnd,
  );
  if (htmlBlock) {
    flushParagraph(state);
    markContainersHaveContent(state.containers);
    const result = consumeHtmlBlock(
      markdown,
      htmlBlock,
      state.containers,
      lastGt,
      targets,
      state.htmlCache,
    );
    if (result.matchedContainers !== -1) {
      truncateContainers(state.containers, result.matchedContainers);
    }
    state.i = result.nextPos;
    if (result.tail && trimAsciiWhitespace(result.tail, 0, result.tail.length)) {
      state.paragraphLines.push(result.tail);
      state.blockState = BLOCK_STATE.PARAGRAPH;
    }
    return;
  }

  if (
    isThematicBreak(markdown, lead, failCache)
    || (state.blockState === BLOCK_STATE.PARAGRAPH && isSetextUnderline(markdown, lead))
  ) {
    flushParagraph(state);
    markContainersHaveContent(state.containers);
    state.i = nextLine;
    return;
  }

  const headingContent = matchAtxHeading(markdown, lead);
  if (headingContent !== -1) {
    flushParagraph(state);
    markContainersHaveContent(state.containers);
    state.blocks.push(markdown.slice(headingContent, lineEnd));
    state.i = nextLine;
    return;
  }

  if (state.blockState === BLOCK_STATE.OPEN || state.blockState === BLOCK_STATE.AFTER_REF_DEF) {
    const ref = matchReferenceDef(markdown, lead, state.containers, state.blockState === BLOCK_STATE.AFTER_REF_DEF);
    if (ref) {
      markContainersHaveContent(state.containers);
      state.refLabels.add(ref.key);
      if (ref.target) targets.push(ref.target);
      state.blockState = BLOCK_STATE.AFTER_REF_DEF;
      state.i = ref.end;
      return;
    }
  }

  markContainersHaveContent(state.containers);
  appendParagraphLine(state, markdown, cursor, lineEnd);
  state.blockState = BLOCK_STATE.PARAGRAPH;
  state.i = nextLine;
}

function parseBlocks(markdown, targets) {
  const lastGt = markdown.lastIndexOf('>');
  const state = {
    i: 0,
    blockState: BLOCK_STATE.OPEN,
    containers: { frames: [], quotes: [], emptyLists: [] },
    paragraphLines: [],
    blocks: [],
    refLabels: new Set(),
    htmlCache: createHtmlCloseCache(),
  };
  while (state.i < markdown.length) {
    consumeLine(markdown, state, lastGt, targets);
  }
  flushParagraph(state);
  return { blocks: state.blocks, refLabels: state.refLabels };
}

function indexLastBacktickRuns(text, start, end) {
  const lastRun = new Map();
  let i = start;
  while (i < end) {
    if (text[i] !== '`') {
      i += 1;
      continue;
    }
    const runStart = i;
    while (i < end && text[i] === '`') i += 1;
    lastRun.set(i - runStart, runStart);
  }
  return lastRun;
}

function findClosingBackticks(text, start, runLen, end) {
  let i = start;
  while (i < end) {
    if (text[i] !== '`') {
      i += 1;
      continue;
    }
    const runStart = i;
    while (i < end && text[i] === '`') i += 1;
    if (i - runStart === runLen) return i;
  }
  return -1;
}

function consumeLessThan(text, state, lastGt, targets) {
  const tag = matchHtmlOpenTag(text, state.i, lastGt)
    ?? matchAutolink(text, state.i, lastGt);
  if (tag) {
    if (tag.value) targets.push(tag.value);
    state.i = tag.end;
    return;
  }

  const rawEnd = matchInlineRawHtml(text, state.i, state.htmlCache, lastGt);
  if (rawEnd !== -1) {
    state.i = rawEnd;
    return;
  }
  state.i += 1;
}

function consumeBackticks(text, state) {
  if (!state.lastBacktickRun) {
    state.lastBacktickRun = indexLastBacktickRuns(text, state.i, text.length);
  }
  const runStart = state.i;
  while (state.i < text.length && text[state.i] === '`') state.i += 1;
  const runLen = state.i - runStart;
  const last = state.lastBacktickRun.get(runLen) ?? -1;
  const closeEnd = last > runStart ? findClosingBackticks(text, state.i, runLen, text.length) : -1;
  if (closeEnd !== -1) state.i = closeEnd;
}

function matchBracketUse(text, start, end, refLabels) {
  if (refLabels.size === 0) return false;
  const label = matchBracketLabel(text, start);
  return Boolean(label && label.end === end + 1 && refLabels.has(label.key));
}

function consumeCloseBracket(text, state, lastCloseParen, refLabels, targets) {
  const opener = state.openers.pop();
  const active = opener.isImage || opener.gen === state.linkGeneration;
  if (!active) {
    state.i += 1;
    return;
  }

  const nextPos = state.i + 1;
  if (text[nextPos] === '(') {
    const inline = matchInlineLinkTail(text, nextPos, lastCloseParen);
    if (inline) {
      if (inline.target) targets.push(inline.target);
      if (!opener.isImage) state.linkGeneration += 1;
      state.i = inline.end;
      return;
    }
  }

  if (text[nextPos] === '[') {
    if (text[nextPos + 1] === ']') {
      if (matchBracketUse(text, opener.start, state.i, refLabels)) {
        if (!opener.isImage) state.linkGeneration += 1;
        state.i = nextPos + 2;
        return;
      }
      state.i += 1;
      return;
    }
    const ref = matchBracketLabel(text, nextPos);
    if (ref) {
      if (refLabels.has(ref.key)) {
        if (!opener.isImage) state.linkGeneration += 1;
        state.i = ref.end;
        return;
      }
      state.i += 1;
      return;
    }
  }

  if (matchBracketUse(text, opener.start, state.i, refLabels)) {
    if (!opener.isImage) state.linkGeneration += 1;
  }
  state.i += 1;
}

function collectInlineDestinations(text, refLabels, targets) {
  const lastCloseParen = text.lastIndexOf(')');
  const lastGt = text.lastIndexOf('>');
  const state = {
    i: 0,
    openers: [],
    linkGeneration: 0,
    lastBacktickRun: null,
    htmlCache: createHtmlCloseCache(),
  };

  while (state.i < text.length) {
    const ch = text[state.i];
    if (ch === '<') {
      consumeLessThan(text, state, lastGt, targets);
      continue;
    }
    if (ch === '`') {
      consumeBackticks(text, state);
      continue;
    }
    if (ch === '\\' && state.i + 1 < text.length && ESCAPABLE_PUNCTUATION.test(text[state.i + 1])) {
      state.i += 2;
      continue;
    }
    if (ch === '!' && text[state.i + 1] === '[') {
      state.openers.push({ isImage: true, gen: state.linkGeneration, start: state.i + 1 });
      state.i += 2;
      continue;
    }
    if (ch === '[') {
      state.openers.push({ isImage: false, gen: state.linkGeneration, start: state.i });
      state.i += 1;
      continue;
    }
    if (ch === ']' && state.openers.length > 0) {
      consumeCloseBracket(text, state, lastCloseParen, refLabels, targets);
      continue;
    }
    state.i += 1;
  }
}

export function* relativeDestinations(markdown) {
  const normalized = markdown.replace(/\r\n?/g, '\n');
  const targets = [];
  const { blocks, refLabels } = parseBlocks(normalized, targets);
  for (const block of blocks) {
    collectInlineDestinations(block, refLabels, targets);
  }
  for (const target of targets) {
    if (ALLOWED_EXTERNAL_SCHEME.test(target)) continue;
    const pathname = target.split(/[?#]/, 1)[0];
    if (pathname) yield { target, pathname };
  }
}
