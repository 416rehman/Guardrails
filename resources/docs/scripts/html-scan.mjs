// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

const NAMED_HTML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", apos: "'" };
const REF_TAGS = new Set(["a", "link", "script", "img", "source", "iframe"]);
const RAW_SKIP_TAGS = new Set(["script", "style", "svg"]);

function isHtmlSpaceCode(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

function isAttrNameCode(code) {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 45 ||
    code === 58 ||
    code === 95
  );
}

/** Decodes common HTML entities in a single pass without double-unescaping. */
export function decodeHtmlEntities(value) {
  return String(value).replace(
    /&(?:(amp|lt|gt|quot|#39|apos)|#x([0-9a-fA-F]+)|#(\d+));/gi,
    (full, named, hex, dec) => {
      if (named) return NAMED_HTML_ENTITIES[named.toLowerCase()] ?? full;
      const cp = hex ? parseInt(hex, 16) : parseInt(dec, 10);
      return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    },
  );
}

function findTagClose(html, start) {
  let quote = 0;
  for (let i = start; i < html.length; i++) {
    const ch = html.charCodeAt(i);
    if (quote !== 0) {
      if (ch === quote) quote = 0;
    } else if (ch === 34 || ch === 39) {
      quote = ch;
    } else if (ch === 62) {
      return i;
    }
  }
  return html.length - 1;
}

function readTagAttributes(attrSource) {
  const attrs = {};
  let i = 0;
  while (i < attrSource.length) {
    while (i < attrSource.length && (isHtmlSpaceCode(attrSource.charCodeAt(i)) || attrSource.charCodeAt(i) === 47)) i++;
    const nameStart = i;
    while (i < attrSource.length && isAttrNameCode(attrSource.charCodeAt(i))) i++;
    if (i === nameStart) {
      i++;
      continue;
    }
    const name = attrSource.slice(nameStart, i).toLowerCase();
    while (i < attrSource.length && isHtmlSpaceCode(attrSource.charCodeAt(i))) i++;
    if (attrSource.charCodeAt(i) !== 61) {
      attrs[name] = "";
      continue;
    }
    i++;
    while (i < attrSource.length && isHtmlSpaceCode(attrSource.charCodeAt(i))) i++;
    const quoteCh = attrSource.charCodeAt(i);
    let rawVal = "";
    if (quoteCh === 34 || quoteCh === 39) {
      const endQ = attrSource.indexOf(attrSource[i], i + 1);
      rawVal = endQ === -1 ? attrSource.slice(i + 1) : attrSource.slice(i + 1, endQ);
      i = endQ === -1 ? attrSource.length : endQ + 1;
    } else {
      const valStart = i;
      while (i < attrSource.length && !isHtmlSpaceCode(attrSource.charCodeAt(i))) i++;
      rawVal = attrSource.slice(valStart, i);
    }
    attrs[name] = decodeHtmlEntities(rawVal);
  }
  return attrs;
}

function findRawElementClose(htmlLower, fromIdx, tagName) {
  const closeNeedle = `</${tagName}`;
  let from = fromIdx;
  while (from < htmlLower.length) {
    const idx = htmlLower.indexOf(closeNeedle, from);
    if (idx === -1) return htmlLower.length;
    const after = idx + closeNeedle.length;
    if (after >= htmlLower.length) return htmlLower.length;
    const ch = htmlLower.charCodeAt(after);
    if (ch === 62 || ch === 47 || isHtmlSpaceCode(ch)) {
      const gt = htmlLower.indexOf(">", after);
      return gt === -1 ? htmlLower.length : gt + 1;
    }
    from = after;
  }
  return htmlLower.length;
}

/** Scans an HTML document once to extract element IDs, href/src attributes, and visible auditable text. */
export function scanHtmlDocument(html) {
  const ids = new Set();
  const refs = [];
  const metaContents = [];
  const visibleChunks = [];
  const htmlLower = html.toLowerCase();
  let pos = 0;

  while (pos < html.length) {
    const lt = html.indexOf("<", pos);
    if (lt === -1) {
      visibleChunks.push(html.slice(pos));
      break;
    }
    if (lt > pos) visibleChunks.push(html.slice(pos, lt));

    if (html.startsWith("<!--", lt)) {
      const endComment = html.indexOf("-->", lt + 4);
      pos = endComment === -1 ? html.length : endComment + 3;
      continue;
    }

    const gt = findTagClose(html, lt + 1);
    const rawInside = html.slice(lt + 1, gt);
    const isClosingTag = rawInside.startsWith("/");
    let nameStart = isClosingTag ? 1 : 0;
    while (nameStart < rawInside.length && isHtmlSpaceCode(rawInside.charCodeAt(nameStart))) nameStart++;
    let nameEnd = nameStart;
    while (nameEnd < rawInside.length && !isHtmlSpaceCode(rawInside.charCodeAt(nameEnd)) && rawInside.charCodeAt(nameEnd) !== 47) {
      nameEnd++;
    }
    const tag = rawInside.slice(nameStart, nameEnd).toLowerCase();
    const attrSlice = rawInside.slice(nameEnd);
    const selfClosing = rawInside.trimEnd().endsWith("/");

    if (!isClosingTag && tag && /^[a-z0-9:-]+$/.test(tag)) {
      const attrs = readTagAttributes(attrSlice);
      if (attrs.id) ids.add(attrs.id);
      if (tag === "a" && attrs.name) ids.add(attrs.name);
      if (tag === "meta" && typeof attrs.content === "string" && attrs.content) {
        metaContents.push(attrs.content);
      }
      if (REF_TAGS.has(tag)) {
        if (typeof attrs.href === "string") refs.push({ tag, attr: "href", rawUrl: attrs.href.trim() });
        if (typeof attrs.src === "string") refs.push({ tag, attr: "src", rawUrl: attrs.src.trim() });
      }
    }

    pos = gt + 1;
    if (!isClosingTag && !selfClosing && RAW_SKIP_TAGS.has(tag)) {
      pos = findRawElementClose(htmlLower, pos, tag);
    }
  }

  return {
    ids,
    refs,
    auditableText: `${metaContents.join(" ")}\n${decodeHtmlEntities(visibleChunks.join(" "))}`,
  };
}

/** Extracts visible prose and meta content from HTML while ignoring script, style, and SVG bodies. */
export function extractHtmlAuditableText(html) {
  return scanHtmlDocument(html).auditableText;
}
