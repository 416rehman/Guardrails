// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  RELOCATED_DOCS_PATHS,
  checkRelocatedDataCitations,
  findBannedCdnHost,
  findHygieneViolations,
  findInternalIdentifier,
  findThirdPartyViolation,
  loadDocsRulesContract,
  matchDesignReference,
  matchesPipeToShell,
  matchPlanningAnchor,
} from './docs-rules.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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

test('relocated_data_citations contract maps every moved docs/ path to an existing target', () => {
  const rules = loadDocsRulesContract(REPO_ROOT);
  const relocations = rules.relocated_data_citations?.relocations ?? [];
  assert.equal(relocations.length, 15);
  assert.deepEqual(RELOCATED_DOCS_PATHS, relocations.map((entry) => entry.old_path));
  for (const entry of relocations) {
    assert.ok(entry.new_path && fs.existsSync(path.join(REPO_ROOT, entry.new_path)), `missing target: ${entry.new_path}`);
    assert.ok(!fs.existsSync(path.join(REPO_ROOT, entry.old_path)), `old path still exists: ${entry.old_path}`);
    assert.ok(entry.unqualified?.startsWith('`') && entry.unqualified?.endsWith('`'));
  }

  const src = fs.readFileSync(path.join(REPO_ROOT, 'scripts/docs-rules.mjs'), 'utf8');
  const lastImportIdx = src.lastIndexOf('\nimport ');
  const relocatedIdx = src.indexOf('export const RELOCATED_DOCS_PATHS');
  assert.ok(lastImportIdx !== -1 && relocatedIdx > lastImportIdx);
});

test('checkRelocatedDataCitations scans top-level docs/*.md and enforces data-driven exemptions', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'grdr-docs-citations-'));
  try {
    fs.mkdirSync(path.join(dir, 'docs/legal'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/lifecycle'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/plan'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/design'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'security/advisories'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'docs/PLAN.md'),
      'See `build-order.toml`, `slo-rules.yaml`, and `docs/readme-folders.toml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/design/99-history.md'),
      'Historical note citing `docs/ops/bounds.toml` and `bounds.toml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/legal/README.md'),
      'Moved `counsel-register.yaml` and `model-terms.yaml` to contracts/legal/.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/lifecycle/README.md'),
      'Moved `deprecations.toml` and `known-issues.toml` to contracts/lifecycle/; stale `docs/lifecycle/deprecations.toml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/plan/README.md'),
      'Moved `build-order.toml`, `preconditions.toml`, `risks.toml`, and `spikes.toml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/legal/export.md'),
      'Check `deprecations.toml` and `model.json`.\n',
      'utf8',
    );

    const errs = checkRelocatedDataCitations(dir);
    assert.ok(errs.some((e) => e.includes('docs/PLAN.md') && e.includes('`build-order.toml`') && e.includes('contracts/plan/build-order.toml')));
    assert.ok(errs.some((e) => e.includes('docs/PLAN.md') && e.includes('`slo-rules.yaml`') && e.includes('deploy/observability/slo-rules.yaml')));
    assert.ok(errs.some((e) => e.includes('docs/PLAN.md') && e.includes('docs/readme-folders.toml')));
    assert.ok(errs.some((e) => e.includes('docs/lifecycle/README.md') && e.includes('docs/lifecycle/deprecations.toml')));
    assert.ok(!errs.some((e) => e.includes('docs/lifecycle/README.md') && e.includes('unqualified citation')));
    assert.ok(!errs.some((e) => e.includes('docs/legal/README.md')));
    assert.ok(!errs.some((e) => e.includes('docs/plan/README.md')));
    assert.ok(!errs.some((e) => e.includes('docs/design/99-history.md')));
    assert.ok(errs.some((e) => e.includes('docs/legal/export.md') && e.includes('`deprecations.toml`')));
    assert.ok(errs.some((e) => e.includes('docs/legal/export.md') && e.includes('`model.json`')));

    const emptyRulesErrs = checkRelocatedDataCitations(dir, { relocated_data_citations: { relocations: [] } });
    assert.ok(emptyRulesErrs.some((e) => e.includes('must not be empty')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
