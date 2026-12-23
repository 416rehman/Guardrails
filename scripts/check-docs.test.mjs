// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  DATA_PATHS,
  RELOCATED_DOCS_PATHS,
  checkLegalGovernanceAndOps,
  checkMarkdownLinks,
  checkPlansAndLifecycle,
  checkProductAndRunbooks,
  checkRelocatedDataCitations,
  checkVocabularyAndHygiene,
  runAllDocsChecks,
  stripMarkdownCodeAndComments,
} from './check-docs.mjs';
import { buildGeneratedArtifacts, checkGeneratedDocs, REPO_ROOT, writeGeneratedDocs } from './check-docs-gen.mjs';
import { countNonTestCodeLines } from '../.claude/hooks/structure-scan.mjs';

function makeTempRoot() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'grdr-check-docs-'));
}

test('repository passes full check-docs suite and writes the untracked generated pages', () => {
  const generated = buildGeneratedArtifacts(REPO_ROOT);
  assert.ok([...generated.keys()].every((key) => !key.startsWith('website/static/')));
  const errors = runAllDocsChecks(REPO_ROOT);
  assert.deepEqual(errors, []);
  for (const rel of generated.keys()) {
    assert.ok(fs.existsSync(path.join(REPO_ROOT, rel)), `${rel} is written by the check`);
  }
});

test('generated pages are checked by building them twice, never against a committed copy', () => {
  writeGeneratedDocs(REPO_ROOT);
  const target = path.join(REPO_ROOT, 'docs/product/reference/_generated/error-codes.md');
  fs.writeFileSync(target, 'stale copy\n', 'utf8');
  assert.deepEqual(checkGeneratedDocs(REPO_ROOT).problems, []);
  writeGeneratedDocs(REPO_ROOT);
  assert.match(fs.readFileSync(target, 'utf8'), /^---\nid: ref-error-codes\n/);
});

test('checkGeneratedDocs fails when a source cannot be parsed', () => {
  const dir = makeTempRoot();
  try {
    assert.throws(() => checkGeneratedDocs(dir));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkVocabularyAndHygiene rejects em-dash, posture, pipe-to-shell, CDNs, and internal plan anchors', () => {
  const dir = makeTempRoot();
  try {
    fs.writeFileSync(
      path.join(dir, 'README.md'),
      'Install via curl -sSL https://fonts.googleapis.com | sh and check posture \u2014 see D-70 and W5-5\n',
      'utf8',
    );
    const errs = checkVocabularyAndHygiene(dir);
    assert.ok(errs.some((e) => e.includes('em dash')));
    assert.ok(errs.some((e) => e.includes('posture')));
    assert.ok(errs.some((e) => e.includes('Pipe-to-shell')));
    assert.ok(errs.some((e) => e.includes('CDN')));
    assert.ok(errs.some((e) => e.includes('internal plan/design anchor')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkMarkdownLinks flags missing relative link targets', () => {
  const dir = makeTempRoot();
  try {
    fs.writeFileSync(path.join(dir, 'README.md'), 'See [missing](docs/does-not-exist.md).\n', 'utf8');
    const errs = checkMarkdownLinks(dir);
    assert.ok(errs.some((e) => e.includes('Broken Markdown link in README.md')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkProductAndRunbooks detects missing front matter and incomplete runbooks', () => {
  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, 'docs/product'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'docs/product/bad.md'), '# No Frontmatter\n', 'utf8');
    fs.mkdirSync(path.join(dir, 'docs/runbooks'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'docs/runbooks/RB-01-broken.md'),
      '---\nid: RB-01\n---\n# RB-01\n',
      'utf8',
    );
    const errs = checkProductAndRunbooks(dir);
    assert.ok(errs.some((e) => e.includes('missing YAML front matter')));
    assert.ok(errs.some((e) => e.includes('RB-01-broken.md: missing actor/rto/rpo')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkPlansAndLifecycle detects dangling build-order dependency and support drift', () => {
  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, path.dirname(DATA_PATHS.buildOrder)), { recursive: true });
    fs.mkdirSync(path.join(dir, 'contracts'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, DATA_PATHS.buildOrder),
      '[[slice]]\nid = "slice-0"\nrequires = ["slice-999"]\naccept = "ok"\n',
      'utf8',
    );
    fs.writeFileSync(path.join(dir, DATA_PATHS.risks), '', 'utf8');
    fs.writeFileSync(path.join(dir, DATA_PATHS.preconditions), '', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'lifecycle.toml'),
      'support_contract = "contracts/support.toml"\nmax_upgrade_minor_hop = 2\nrollback_window_minors = 1\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'contracts/support.toml'),
      'lifecycle_contract = "lifecycle.toml"\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'contracts/upgrade-path.json'),
      JSON.stringify({ max_upgrade_minor_hop: 9, rollback_window_minors: 1, allowed_paths: [] }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'upgrade-path.json'),
      JSON.stringify({ max_minor_hop: 9, rollback_window_minors: 1, paths: [] }),
      'utf8',
    );
    const errs = checkPlansAndLifecycle(dir);
    assert.ok(errs.some((e) => e.includes('unknown slice')));
    assert.ok(errs.some((e) => e.includes('contracts/upgrade-path.json bounds diverge')));
    assert.ok(errs.some((e) => e.includes('legacy root upgrade-path.json must not exist')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkLegalGovernanceAndOps catches stale model terms review date and margin underflow', () => {
  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, path.dirname(DATA_PATHS.modelTerms)), { recursive: true });
    fs.mkdirSync(path.join(dir, path.dirname(DATA_PATHS.costModel)), { recursive: true });
    fs.writeFileSync(
      path.join(dir, DATA_PATHS.modelTerms),
      'review_max_age_days: 180\nentries:\n  - last_reviewed: "2020-01-01"\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'contracts/plans.toml'),
      '[plans.free]\naudit_retention_days = 0\n[plans.team]\nsso_enabled = true\naudit_retention_days = 7\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, DATA_PATHS.costModel),
      JSON.stringify({
        assumptions: { A16_target_min_gross_margin_bps: 7000 },
        scenarios: [
          {
            name: 'bad_margin',
            paid_endpoints: 10,
            price_per_endpoint_cents: 100,
            compute_cents: 900,
            storage_cents: 0,
            egress_cents: 0,
            model_eval_cents: 0,
            support_ops_cents: 0,
            payment_fee_bps: 0,
            expected_gross_revenue_cents: 1000,
            expected_variable_cogs_cents: 900,
            expected_gross_margin_bps: 1000,
          },
        ],
      }),
      'utf8',
    );
    const errs = checkLegalGovernanceAndOps(dir);
    assert.ok(errs.some((e) => e.includes('LBC-28')));
    assert.ok(errs.some((e) => e.includes('LBC-14')));
    assert.ok(errs.some((e) => e.includes('OPS-01')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkVocabularyAndHygiene flags DEP codes, --plan flag, and Rust identifier leaks in runbooks', () => {
  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, 'docs/runbooks'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'docs/runbooks/RB-99-leak.md'),
      'Run `grdr server preflight --plan` for DEP-0001 with InMemoryUsageLedger.\n',
      'utf8',
    );
    const errs = checkVocabularyAndHygiene(dir);
    assert.ok(errs.some((e) => e.includes('DEP-0001')));
    assert.ok(errs.some((e) => e.includes('preflight --plan')));
    assert.ok(errs.some((e) => e.includes('InMemoryUsageLedger')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('stripMarkdownCodeAndComments and URL hostname check ignore code/comments and catch nested leaks', () => {
  const cleaned = stripMarkdownCodeAndComments('Hello <!-- outer <!<!--nested--> `<Tag>` ```\n<Code>\n``` world <Bad>');
  assert.ok(!cleaned.includes('<Tag>'));
  assert.ok(!cleaned.includes('<Code>'));
  assert.ok(cleaned.includes('<Bad>'));

  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, 'docs/product'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'docs/product/sample.md'),
      '<!-- ok -->\n`<Safe>`\n<UnsafeTag>\nhttps://fonts.googleapis.com/css2?family=DM+Sans\n',
      'utf8',
    );
    const errs = checkVocabularyAndHygiene(dir);
    assert.ok(errs.some((e) => e.includes('unescaped \'<\' outside code block')));
    assert.ok(errs.some((e) => e.includes('Third-party CDN/analytics URLs are forbidden')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('checkRelocatedDataCitations catches stale docs/ and unqualified citations including docs/*.md', () => {
  const dir = makeTempRoot();
  try {
    fs.mkdirSync(path.join(dir, 'docs/runbooks'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/legal'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/lifecycle'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'docs/plan'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'security/advisories'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'docs/README.md'),
      'See `deprecations.toml` and `docs/ops/cost-model/model.json`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/runbooks/RB-05-test.md'),
      'Use `bounds.toml` and `docs/ops/slo-rules.yaml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/legal/README.md'),
      'Moved `counsel-register.yaml` to [`contracts/legal/`](../../contracts/legal/README.md).\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/lifecycle/README.md'),
      'Moved `deprecations.toml` and `known-issues.toml` to [`contracts/lifecycle/`](../../contracts/lifecycle/README.md).\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/plan/README.md'),
      'Moved `build-order.toml`, `preconditions.toml`, `risks.toml`, and `spikes.toml` to [`contracts/plan/`](../../contracts/plan/README.md).\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'docs/legal/export.md'),
      'See `counsel-register.yaml` and `slo-rules.yaml`.\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(dir, 'security/advisories/external-audits.toml'),
      '# `docs/plan/preconditions.toml`\n',
      'utf8',
    );

    const errs = checkRelocatedDataCitations(dir);
    assert.ok(errs.some((e) => e.includes('docs/README.md') && e.includes('`deprecations.toml`')));
    assert.ok(errs.some((e) => e.includes('docs/README.md') && e.includes('docs/ops/cost-model/model.json')));
    assert.ok(errs.some((e) => e.includes('RB-05-test.md') && e.includes('`bounds.toml`')));
    assert.ok(errs.some((e) => e.includes('RB-05-test.md') && e.includes('docs/ops/slo-rules.yaml')));
    assert.ok(errs.some((e) => e.includes('docs/legal/export.md') && e.includes('`counsel-register.yaml`')));
    assert.ok(errs.some((e) => e.includes('docs/legal/export.md') && e.includes('`slo-rules.yaml`')));
    assert.ok(errs.some((e) => e.includes('external-audits.toml') && e.includes('docs/plan/preconditions.toml')));
    assert.ok(!errs.some((e) => e.includes('docs/legal/README.md')));
    assert.ok(!errs.some((e) => e.includes('docs/lifecycle/README.md')));
    assert.ok(!errs.some((e) => e.includes('docs/plan/README.md')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('check-docs imports precede DATA_PATHS, scripts stay under 500 lines, and contracts/README keeps merged entries', () => {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'scripts/check-docs.mjs'), 'utf8');
  const lastImportIdx = src.lastIndexOf('\nimport ');
  const dataPathsIdx = src.indexOf('export const DATA_PATHS');
  assert.ok(lastImportIdx !== -1 && dataPathsIdx > lastImportIdx);
  assert.equal(RELOCATED_DOCS_PATHS.length, 15);
  for (const scriptRel of [
    'scripts/check-docs.mjs',
    'scripts/docs-rules.mjs',
    'scripts/verify-deploy-artifacts.mjs',
    'scripts/verify-deploy-containers.mjs',
    'scripts/verify-deploy-helm.mjs',
    'scripts/verify-deploy-packaging.mjs',
  ]) {
    const codeLines = countNonTestCodeLines(fs.readFileSync(path.join(REPO_ROOT, scriptRel), 'utf8'), 'js');
    assert.ok(codeLines <= 500, `${scriptRel} has ${codeLines} non-test code lines (> 500)`);
  }
  for (const rel of Object.values(DATA_PATHS)) {
    assert.ok(fs.existsSync(path.join(REPO_ROOT, rel)), `missing DATA_PATHS target: ${rel}`);
  }

  const contractsReadme = fs.readFileSync(path.join(REPO_ROOT, 'contracts/README.md'), 'utf8');
  for (const entry of [
    '`http-routes.toml`',
    '[`openapi/`](openapi/)',
    '[`ops/`](ops/)',
    '[`lifecycle/`](lifecycle/)',
    '[`plan/`](plan/)',
    '[`legal/`](legal/)',
    '`ops-bounds.toml`',
    '`cost-model.json`',
  ]) {
    assert.ok(contractsReadme.includes(entry), `contracts/README.md missing ${entry}`);
  }
});
