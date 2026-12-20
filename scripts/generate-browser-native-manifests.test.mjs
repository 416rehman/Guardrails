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

const VALID_CHROME_ID = 'abcdefghijklmnopabcdefghijklmnop';
const VALID_EDGE_ID = 'bbcdefghijklmnopabcdefghijklmnop';

function configuredDecl() {
  const copy = structuredClone(decl);
  copy.allowed_extensions.chrome = [VALID_CHROME_ID];
  copy.allowed_extensions.edge = [VALID_EDGE_ID];
  return copy;
}

test('Chromium browsers list allowed origins and Firefox lists allowed extension IDs', () => {
  const full = configuredDecl();
  const chrome = renderHostManifestObject(full, 'linux', 'chrome');
  assert.deepEqual(
    chrome.allowed_origins,
    [`chrome-extension://${VALID_CHROME_ID}/`],
  );
  assert.equal(chrome.allowed_extensions, undefined);
  const edge = renderHostManifestObject(full, 'windows', 'edge');
  assert.deepEqual(
    edge.allowed_origins,
    [`chrome-extension://${VALID_EDGE_ID}/`],
  );
  const firefox = renderHostManifestObject(full, 'macos', 'firefox');
  assert.deepEqual(firefox.allowed_extensions, full.allowed_extensions.firefox);
  assert.equal(firefox.allowed_origins, undefined);
});

test('every operating system and browser names the host, its description and its program', () => {
  const full = configuredDecl();
  for (const os of ['windows', 'macos', 'linux']) {
    for (const browser of ['chrome', 'edge', 'firefox']) {
      const manifest = renderHostManifestObject(full, os, browser);
      assert.equal(manifest.name, full.host_name);
      assert.equal(manifest.description, full.description);
      assert.equal(manifest.type, 'stdio');
      assert.equal(manifest.path, full.install_targets[os].binary_path);
    }
  }
});

test('a browser without a declared extension or with an invalid Chromium ID is refused', () => {
  const none = structuredClone(decl);
  none.allowed_extensions.firefox = [];
  assert.throws(() => renderHostManifestObject(none, 'linux', 'firefox'), /No allowed extension IDs/);
  assert.throws(() => renderHostManifestObject(none, 'linux', 'chrome'), /No allowed extension IDs/);
  const shortId = structuredClone(decl);
  shortId.allowed_extensions.chrome = ['grdrkjhmpfghijklmno'];
  assert.throws(() => renderHostManifestObject(shortId, 'linux', 'chrome'), /Invalid Chromium extension ID/);
  const badAlphabet = structuredClone(decl);
  badAlphabet.allowed_extensions.edge = ['zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz'];
  assert.throws(() => renderHostManifestObject(badAlphabet, 'linux', 'edge'), /Invalid Chromium extension ID/);
  assert.throws(() => renderHostManifestObject(configuredDecl(), 'plan9', 'chrome'), /Unknown OS key/);
});

test('the packaged manifests in the repository match the declaration', () => {
  const { drifted, total } = syncPackagedManifests();
  assert.deepEqual(drifted, []);
  assert.equal(total, 3);
});

test('changing the declaration shows every manifest that must be regenerated, and --write fixes them', (t) => {
  const root = copyOfRepoDeclaration(t);
  const first = syncPackagedManifests({ root, write: true });
  assert.equal(first.drifted.length, 3);
  assert.deepEqual(syncPackagedManifests({ root }).drifted, []);

  const path = join(root, 'contracts/browser/native-messaging-host.json');
  const edited = JSON.parse(readFileSync(path, 'utf8'));
  edited.allowed_extensions.chrome.push('pppppppppppppppppppppppppppppppp');
  writeFileSync(path, `${JSON.stringify(edited, null, 2)}\n`);
  const stale = syncPackagedManifests({ root }).drifted;
  assert.equal(stale.length, 3, 'adding a Chrome ID emits the three Chrome manifests');
  assert.ok(stale.every((file) => file.endsWith('.chrome.json')));
  syncPackagedManifests({ root, write: true });
  edited.allowed_extensions.chrome = [];
  writeFileSync(path, `${JSON.stringify(edited, null, 2)}\n`);
  const removed = syncPackagedManifests({ root, write: true }).drifted;
  assert.equal(removed.length, 3, 'clearing Chrome IDs removes the three Chrome manifests');
  assert.deepEqual(syncPackagedManifests({ root }).drifted, []);
});
