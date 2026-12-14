// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  findBannedCdnHost,
  findHygieneViolations,
  findInternalIdentifier,
  findThirdPartyViolation,
  loadDocsRulesContract,
  matchDesignReference,
  matchesPipeToShell,
  matchPlanningAnchor,
} from './docs-rules.mjs';

test('docs-rules matches design references, planning anchors, and skips decimals like 6.24-2.72', () => {
  const rules = loadDocsRulesContract();
  assert.equal(matchDesignReference('Closes #10 per D-42', rules), 'D-42');
  assert.equal(matchDesignReference('Follows P14', rules), 'P14');
  assert.equal(matchDesignReference('See dev-docs/design/34.md', rules), 'dev-docs/design/');
  assert.equal(matchDesignReference('See docs/design/34.md', rules), 'docs/design/');
  assert.equal(matchDesignReference('Priority P0 or P18 only', rules), null);

  assert.equal(matchPlanningAnchor('See W5-5 and OPS-2a', rules), 'W5-5');
  assert.equal(matchPlanningAnchor('See 24-2', rules), '24-2');
  assert.equal(matchPlanningAnchor('6.24-2.72a1.17', rules), null);
  assert.equal(matchPlanningAnchor('See docs/design/00.md', rules, { includeDesignPaths: false }), null);
  assert.equal(matchPlanningAnchor('See dev-docs/design/00.md', rules, { includeDesignPaths: true }), 'dev-docs/design/');
  assert.equal(matchPlanningAnchor('See D-42 and dev-docs/design/00.md', rules, { includeDesignPaths: true }), 'D-42');
});

test('docs-rules checks hygiene, pipe-to-shell, internal identifiers, and banned CDNs', () => {
  const rules = loadDocsRulesContract();
  assert.equal(matchesPipeToShell('curl -sSL https://x.example/i.sh | sudo bash', rules.pipe_to_shell), true);
  assert.equal(matchesPipeToShell('libcurl | sh', rules.pipe_to_shell), false);

  const violations = findHygieneViolations(
    'Posture \u2014 see /api/v1/ and grdr-daemon --bind and grdr server preflight --plan',
    rules,
    { includeNonexistentCli: true },
  );
  assert.equal(violations.length, 5);

  assert.equal(findInternalIdentifier('CODE_SAAS_LIMIT exceeded', rules), 'CODE_SAAS_LIMIT');
  assert.equal(findInternalIdentifier('CellRouter::pick()', rules), 'CellRouter::');
  assert.equal(findInternalIdentifier('InMemoryUsageLedger', rules), 'InMemoryUsageLedger');
  assert.equal(findBannedCdnHost('https://fonts.googleapis.com/css2?family=DM+Sans', rules), 'fonts.googleapis.com');
  assert.ok(findThirdPartyViolation('https://cdn.jsdelivr.net/npm/x.js', rules));
});
