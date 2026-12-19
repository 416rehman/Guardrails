// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import {
  loadNativeHostDeclaration,
  renderHostManifestObject,
  syncPackagedManifests,
} from './generate-browser-native-manifests.mjs';

const decl = loadNativeHostDeclaration();

function copyOfRepoDeclaration(t) {
  const root = mkdtempSync(join(tmpdir(), 'grdr-native-manifests-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const relative = 'contracts/browser/native-messaging-host.json';
  mkdirSync(join(root, dirname(relative)), { recursive: true });
  cpSync(new URL(`../${relative}`, import.meta.url), join(root, relative));
  return root;
}

test('Chromium browsers list allowed origins and Firefox lists allowed extension IDs', () => {
  const chrome = renderHostManifestObject(decl, 'linux', 'chrome');
  assert.deepEqual(
    chrome.allowed_origins,
    decl.allowed_extensions.chrome.map((id) => `chrome-extension://${id}/`),
  );
  assert.equal(chrome.allowed_extensions, undefined);
  const edge = renderHostManifestObject(decl, 'windows', 'edge');
  assert.deepEqual(
    edge.allowed_origins,
    decl.allowed_extensions.edge.map((id) => `chrome-extension://${id}/`),
  );
  const firefox = renderHostManifestObject(decl, 'macos', 'firefox');
  assert.deepEqual(firefox.allowed_extensions, decl.allowed_extensions.firefox);
  assert.equal(firefox.allowed_origins, undefined);
});

test('every operating system and browser names the host, its description and its program', () => {
  for (const os of ['windows', 'macos', 'linux']) {
    for (const browser of ['chrome', 'edge', 'firefox']) {
      const manifest = renderHostManifestObject(decl, os, browser);
      assert.equal(manifest.name, decl.host_name);
      assert.equal(manifest.description, decl.description);
      assert.equal(manifest.type, 'stdio');
      assert.equal(manifest.path, decl.install_targets[os].binary_path);
    }
  }
});

test('a browser without a declared extension is refused rather than rendered open', () => {
  const none = structuredClone(decl);
  none.allowed_extensions.firefox = [];
  assert.throws(() => renderHostManifestObject(none, 'linux', 'firefox'), /No allowed extension IDs/);
  assert.throws(() => renderHostManifestObject(decl, 'plan9', 'chrome'), /Unknown OS key/);
});

test('the packaged manifests in the repository match the declaration', () => {
  const { drifted, total } = syncPackagedManifests();
  assert.deepEqual(drifted, []);
  assert.equal(total, 9);
});

test('changing the declaration shows every manifest that must be regenerated, and --write fixes them', (t) => {
  const root = copyOfRepoDeclaration(t);
  const first = syncPackagedManifests({ root, write: true });
  assert.equal(first.drifted.length, 9);
  assert.deepEqual(syncPackagedManifests({ root }).drifted, []);

  const path = join(root, 'contracts/browser/native-messaging-host.json');
  const edited = JSON.parse(readFileSync(path, 'utf8'));
  edited.allowed_extensions.chrome.push('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz');
  writeFileSync(path, `${JSON.stringify(edited, null, 2)}\n`);
  const stale = syncPackagedManifests({ root }).drifted;
  assert.equal(stale.length, 3, 'only the Chromium manifests that list Chrome IDs change');
  assert.ok(stale.every((file) => file.endsWith('.chrome.json')));
});
