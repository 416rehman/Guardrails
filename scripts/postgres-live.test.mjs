// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import test from 'node:test';

import { SUITES, dsn, passedCount, postgresImage } from './postgres-live.mjs';

const ROOT = resolve(import.meta.dirname, '..');

test('the image is the pinned postgres service of the ha compose file', () => {
  const image = postgresImage(readFileSync(join(ROOT, 'deploy/compose/ha.yml'), 'utf8'));
  assert.match(image, /\/postgres:18[^@]*@sha256:[0-9a-f]{64}$/);
  assert.throws(() => postgresImage('services:\n  postgres:\n    image: postgres:18\n'), /no pinned postgres image/);
});

test('suites verify the server certificate and use databases of their own', () => {
  const url = dsn({ user: 'grdr_runtime', password: 'p', port: '5432', database: 'live_a', caFile: '/tmp/ca.pem' });
  assert.equal(url, 'postgres://grdr_runtime:p@localhost:5432/live_a?sslmode=verify-full&sslrootcert=/tmp/ca.pem');
  const databases = SUITES.map((s) => s.database);
  assert.equal(new Set(databases).size, databases.length);
  for (const suite of SUITES) assert.ok(suite.cargo.includes('--ignored'), suite.database);
});

test('a filter that matches nothing counts as no test run', () => {
  assert.equal(passedCount('test result: ok. 0 passed; 0 failed; 5 filtered out'), 0);
  assert.equal(passedCount('test result: ok. 1 passed; 0 failed\ntest result: ok. 2 passed; 0 failed'), 3);
  assert.equal(passedCount('test result: FAILED. 1 passed; 1 failed'), 0);
});
