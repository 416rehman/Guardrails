// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileGlob } from './glob-match.mjs';
import { relativeDestinations } from './markdown-links.mjs';
import { parseSimpleToml } from './toml-parse.mjs';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
export const MANIFEST = 'scripts/readme-folders.toml';
const ALLOWED_MANIFEST_KEYS = new Set(['folders', 'parent_readme_folders']);
const SKIPPED_WILDCARD_DIRS = new Set(['.git', 'node_modules', 'target']);
const MISSING_PATH_CODES = new Set(['ENOENT', 'ENOTDIR', 'ELOOP', 'EINVAL', 'ENAMETOOLONG']);

function isFolderPattern(pattern) {
  return typeof pattern === 'string'
    && !/[\\:\0]/.test(pattern)
    && (pattern === '.' || pattern.split('/').every((segment) => segment && segment !== '.' && segment !== '..'));
}

function isInside(root, file) {
  const relative = path.relative(root, file);
  return relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

function realRepoPath(root, file) {
  if (file.includes('\0') || !isInside(root, file)) return undefined;
  try {
    const resolved = fs.realpathSync(file);
    if (isInside(root, resolved)) return resolved;
  } catch (error) {
    if (!MISSING_PATH_CODES.has(error.code)) throw error;
  }
  return undefined;
}

function* directories(root, folder, depth) {
  if (folder) yield folder;
  if (depth === 0) return;

  for (const entry of fs.readdirSync(path.join(root, folder), { withFileTypes: true })) {
    if (!entry.isDirectory() || SKIPPED_WILDCARD_DIRS.has(entry.name)) continue;
    yield* directories(root, path.posix.join(folder, entry.name), depth - 1);
  }
}

function* matchingFolders(root, pattern) {
  const segments = pattern.split('/');
  const wildcard = segments.findIndex((segment) => /[*?]/.test(segment));
  if (wildcard === -1) {
    yield pattern;
    return;
  }

  const prefix = segments.slice(0, wildcard).join('/');
  const directory = realRepoPath(root, path.join(root, prefix));
  if (!directory || !fs.statSync(directory).isDirectory()) return;

  const matcher = compileGlob(pattern);
  const depth = pattern.includes('**') ? Infinity : segments.length - wildcard;
  for (const folder of directories(root, prefix, depth)) {
    if (matcher.test(folder)) yield folder;
  }
}

function decodePathname(pathname) {
  if (/%2f/i.test(pathname)) return '';
  try {
    return decodeURIComponent(pathname);
  } catch {
    return pathname;
  }
}

function readRegularFile(file) {
  let descriptor;
  try {
    descriptor = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  } catch (error) {
    if (MISSING_PATH_CODES.has(error.code) || error.code === 'EISDIR') return undefined;
    throw error;
  }

  try {
    if (fs.fstatSync(descriptor).isFile()) return fs.readFileSync(descriptor, 'utf8');
  } finally {
    fs.closeSync(descriptor);
  }
  return undefined;
}

function loadManifest(root) {
  const manifest = realRepoPath(root, path.join(root, MANIFEST));
  if (!manifest) throw new Error('Missing README folder list: ' + MANIFEST);

  const parsed = parseSimpleToml(fs.readFileSync(manifest, 'utf8'));
  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_MANIFEST_KEYS.has(key)) {
      throw new Error(MANIFEST + ' contains unknown key: ' + key);
    }
  }
  const { folders, parent_readme_folders: parentReadmeFolders = [] } = parsed;
  if (!Array.isArray(folders) || folders.length === 0 || !folders.every(isFolderPattern)) {
    throw new Error(MANIFEST + ' must declare a nonempty folders array of repository-relative paths and globs');
  }
  if (!Array.isArray(parentReadmeFolders)
    || !parentReadmeFolders.every((folder) => isFolderPattern(folder) && folder !== '.' && !/[*?]/.test(folder))) {
    throw new Error(MANIFEST + ' must declare parent_readme_folders as repository-relative folder paths');
  }
  return { folders, parentReadmeFolders };
}

export function checkReadmes(root) {
  root = fs.realpathSync(root);
  const { folders, parentReadmeFolders } = loadManifest(root);

  const errors = [];
  const shared = new Set(parentReadmeFolders);
  for (const folder of parentReadmeFolders) {
    const dir = realRepoPath(root, path.join(root, folder));
    if (!dir || !fs.statSync(dir).isDirectory()) {
      errors.push('Missing parent_readme_folders directory: ' + folder);
    }
  }

  const readmes = new Set();
  for (const pattern of folders) {
    let matched = 0;
    for (const folder of matchingFolders(root, pattern)) {
      matched += 1;
      const readmeFolder = shared.has(folder) ? path.posix.dirname(folder) : folder;
      readmes.add(path.posix.join(readmeFolder, 'README.md'));
    }
    if (matched === 0) {
      errors.push('README folder pattern matched no directories: ' + pattern);
    }
  }

  for (const readme of [...readmes].sort()) {
    const file = path.join(root, readme);
    const realFile = realRepoPath(root, file);
    const contents = realFile && readRegularFile(realFile);
    if (contents === undefined) {
      errors.push('Missing README: ' + readme);
      continue;
    }

    for (const { target, pathname } of relativeDestinations(contents)) {
      const decoded = decodePathname(pathname);
      const message = 'Broken Markdown link in ' + readme + ': (' + target + ')';
      if (
        !decoded
        || decoded.includes('\0')
        || decoded.includes('\\')
        || decoded.includes(':')
        || decoded.startsWith('//')
      ) {
        errors.push(message);
        continue;
      }
      const resolved = decoded.startsWith('/') ? path.resolve(root, '.' + decoded) : path.resolve(path.dirname(file), decoded);
      const targetReal = realRepoPath(root, resolved);
      if (!targetReal || (decoded.endsWith('/') && !fs.statSync(targetReal).isDirectory())) {
        errors.push(message);
      }
    }
  }
  return errors;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const errors = checkReadmes(ROOT);
    for (const error of errors) console.error(error);
    if (errors.length > 0) process.exitCode = 1;
  } catch (error) {
    console.error('check-readmes: ' + error.message);
    process.exitCode = 1;
  }
}
