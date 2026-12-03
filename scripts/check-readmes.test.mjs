// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { checkReadmes } from './check-readmes.mjs';

const OK = '../../guides/Install%20guide.md';

function assertAgentLinks(t, readme, expected, ignored = []) {
  const root = fixture(t);
  const content = Array.isArray(readme) ? readme.join('\n') : readme;
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), content);
  const errors = checkReadmes(root);
  assert.equal(errors.length, expected.length, `unexpected errors:\n${errors.join('\n')}`);
  for (const fragment of expected) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const fragment of ignored) {
    assert.ok(!errors.some((error) => error.includes(fragment)), `did not expect error for ${fragment}`);
  }
  return errors;
}

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'grdr-check-readmes-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  for (const dir of ['docs', 'guides', 'modules/agent']) {
    mkdirSync(join(root, dir), { recursive: true });
  }
  writeFileSync(join(root, 'docs', 'readme-folders.toml'), 'folders = ["guides", "modules/*"]\n');
  writeFileSync(join(root, 'guides', 'README.md'), '# Guides\n\n[Agent](../modules/agent/)\n');
  writeFileSync(join(root, 'guides', 'Install guide.md'), '# Install\n');
  writeFileSync(join(root, 'modules', 'manifest.toml'), 'name = "agent"\n');
  return root;
}

test('fails when a matched folder has no README', (t) => {
  const root = fixture(t);
  rmSync(join(root, 'guides', 'README.md'));

  const errors = checkReadmes(root);
  assert.equal(errors.length, 2);
  assert.match(errors.join('\n'), /guides[\\/]README\.md/);
  assert.match(errors.join('\n'), /modules[\\/]agent[\\/]README\.md/);
});

test('fails when a README has a broken relative link', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '<!--',
    '```',
    '-->',
    '[Missing](missing.md?raw=1#setup)',
    String.raw`[Titled](titled.md "A \"quoted\" title")`,
    '<a href="./raw.md">Raw link</a>',
    '<img src="./bad-image.png" alt="Image">',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 4);
  for (const error of errors) assert.match(error, /modules[\\/]agent[\\/]README\.md/);
  for (const path of ['missing.md', 'titled.md', 'raw.md', 'bad-image.png']) {
    assert.ok(errors.some((error) => error.includes(path)));
  }
});

test('passes when READMEs and their relative links resolve', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '[Install](../../guides/Install%20guide.md?raw=1#setup:1)',
    '[SingleBreak](\n  ../../guides/Install%20guide.md\n)',
    '[Root link](/guides/Install%20guide.md)',
    '[Reference][install]',
    '[This section](#agent)',
    '[Website](https://example.org/missing)',
    '[HTTP](http://example.org/missing)',
    '[Email](mailto:help@example.org)',
    '',
    '[install]: <../../guides/Install guide.md>',
    '[^1]: A footnote with no file destination.',
    'Plain text](not-a-link.md)',
    String.raw`\[Escaped label](not-a-link.md)`,
    '',
    '~~~~',
    '<!--',
    '[Example](example-only.md)',
    '~~~~',
    '`[Inline example](example-only.md)`',
    '<a href="../../guides/Install%20guide.md">Install</a>',
    '',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  assert.deepEqual(checkReadmes(root), []);
});

test('delegates signed-pack style folders listed in parent_readme_folders to their parent README', (t) => {
  const root = fixture(t);
  mkdirSync(join(root, 'packs', 'signed'), { recursive: true });
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), '# Agent\n');
  writeFileSync(
    join(root, 'docs', 'readme-folders.toml'),
    'folders = ["guides", "modules/*", "packs/*"]\nparent_readme_folders = ["packs/signed"]\n',
  );

  const missingParent = checkReadmes(root);
  assert.deepEqual(missingParent, ['Missing README: packs/README.md']);

  writeFileSync(join(root, 'packs', 'README.md'), '# Packs\n');
  assert.deepEqual(checkReadmes(root), []);
});

test('fails closed when a glob pattern matches no directories or manifest has an unknown key', (t) => {
  const root = fixture(t);
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), '# Agent\n');
  writeFileSync(
    join(root, 'docs', 'readme-folders.toml'),
    'folders = ["guides", "modules/*", "missing/*"]\nparent_readme_folders = ["packs/absent"]\n',
  );

  const errors = checkReadmes(root);
  assert.ok(errors.some((e) => e.includes('missing/*')));
  assert.ok(errors.some((e) => e.includes('packs/absent')));

  writeFileSync(join(root, 'docs', 'readme-folders.toml'), 'folders = ["guides"]\nparent_readme_folder = []\n');
  assert.throws(() => checkReadmes(root), /unknown key/i);
});

test('rejects path traversal, nul bytes, backslashes, drive paths, disallowed schemes, file trailing slash, and backtick edge cases', (t) => {
  const root = fixture(t);
  writeFileSync(join(root, 'modules', 'agent', 'Install guide.md'), '# Agent install\n');
  const rootDrive = /^[a-z]:/i.exec(root)?.[0] ?? 'C:';
  const insideDriveAbsolute = /^[a-z]:/i.test(root)
    ? join(root, 'guides', 'Install guide.md').replace(/\\/g, '/').replace(/ /g, '%20')
    : 'D:/guides/Install%20guide.md';
  const driveRelative = `${rootDrive}README.md`;
  const encodedDrive = `${rootDrive[0]}%3AREADME.md`;
  const readme = [
    '# Agent',
    '',
    'Stray ` backtick in an earlier paragraph.',
    '',
    '[AfterUnmatchedBacktick](after-backtick-missing.md)',
    '',
    '```sh',
    'echo `inside-fence`',
    '```',
    '',
    '```inline``` [AfterInline](after-inline-missing.md)',
    '[Escape](../../../../etc/passwd)',
    '[Nul](bad%00path.md)',
    '[Backslash](../../guides\\Install%20guide.md)',
    '[DriveOutside](C:/temp/guide.md)',
    `[DriveInside](${insideDriveAbsolute})`,
    `[DriveRelative](${driveRelative})`,
    `[EncodedDrive](${encodedDrive})`,
    '[RelativeColon](./Install%20guide.md::$DATA)',
    '[ParentColon](../../guides/Install%20guide.md::$DATA)',
    '[EncodedColon](../../guides/Install%20guide.md%3A%3A$DATA)',
    '[FileUri](file:///etc/passwd)',
    '[TripleSlash](///etc/passwd)',
    '[TripleSlashInside](///guides/Install%20guide.md)',
    '[ProtocolRelative](//missing/path.md)',
    '[ProtocolRelativeInside](//guides/Install%20guide.md)',
    '[JsUri](javascript:alert(1))',
    '[DataUri](data:text/plain,hello)',
    '[VbUri](vbscript:msgbox(1))',
    '[FileSlash](../../guides/Install%20guide.md/)',
    '[EncodedSlashUpper](..%2F..%2Fguides%2FInstall%20guide.md)',
    '[EncodedSlashLower](..%2f..%2fguides%2fInstall%20guide.md)',
    '[EncodedSlashMixed](../../guides%2FInstall%20guide.md)',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 24);
  for (const fragment of [
    'after-backtick-missing.md',
    'after-inline-missing.md',
    '../../../../etc/passwd',
    'bad%00path.md',
    '../../guides\\Install%20guide.md',
    'C:/temp/guide.md',
    insideDriveAbsolute,
    driveRelative,
    encodedDrive,
    './Install%20guide.md::$DATA',
    '../../guides/Install%20guide.md::$DATA',
    '../../guides/Install%20guide.md%3A%3A$DATA',
    'file:///etc/passwd',
    '///etc/passwd',
    '///guides/Install%20guide.md',
    '//missing/path.md',
    '//guides/Install%20guide.md',
    'javascript:alert(1)',
    'data:text/plain,hello',
    'vbscript:msgbox(1)',
    '../../guides/Install%20guide.md/',
    '..%2F..%2Fguides%2FInstall%20guide.md',
    '..%2f..%2fguides%2fInstall%20guide.md',
    '../../guides%2FInstall%20guide.md',
  ]) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
});

test('handles empty HTML comments and unclosed mid-line comment markers', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '<!-->',
    '[AfterEmpty](after-empty.md)',
    '<!--->',
    '[AfterShort](after-short.md)',
    'Prose with <!-- unclosed marker',
    '[AfterMidline](after-midline.md)',
    '[TitleComment](title-comment-missing.md "note <!--")',
    '[AfterTitleComment](after-title-comment.md)',
    '',
    '<!--',
    '[HiddenByComment](hidden-by-comment.md)',
    '-->',
    '    <!-- four-space indented marker',
    '[AfterIndented](after-indented.md)',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 6);
  for (const fragment of [
    'after-empty.md',
    'after-short.md',
    'after-midline.md',
    'title-comment-missing.md',
    'after-title-comment.md',
    'after-indented.md',
  ]) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  assert.ok(!errors.some((error) => error.includes('hidden-by-comment.md')));

  writeFileSync(
    join(root, 'modules', 'agent', 'README.md'),
    '# Agent\n\n<!-- unclosed block comment\n[HiddenToEof](hidden-to-eof.md)\n',
  );
  assert.deepEqual(checkReadmes(root), []);
});

test('validates reference link definitions and skips prose tags and titles', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '[Note]: This module runs on Linux.',
    '[Note]: This module links to [InlineInProse](prose-inline-missing.md) on Linux.',
    '',
    '[ref-same]: ../../guides/Install%20guide.md "see [example](same-line-title-ignored.md)"',
    '[ref-next]: ../../guides/Install%20guide.md',
    "  'see [example](next-line-title-ignored.md)'",
    '[ref-paren]: ../../guides/Install%20guide.md (Install guide)',
    '[ref-broken]: missing-ref.md "Broken target title"',
    '[ref-then-prose]: ../../guides/Install%20guide.md',
    '"quoted" [AfterRef](after-ref-missing.md)',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 3);
  for (const fragment of ['prose-inline-missing.md', 'missing-ref.md', 'after-ref-missing.md']) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const ignored of ['(This)', 'same-line-title-ignored.md', 'next-line-title-ignored.md']) {
    assert.ok(!errors.some((error) => error.includes(ignored)), `did not expect error for ${ignored}`);
  }
});

test('trims HTML URL whitespace and continues past malformed HTML tags', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '<a href=" https://example.com ">External</a>',
    '<a href=" ../../guides/Install%20guide.md ">Relative</a>',
    '<img src="  ../../guides/Install%20guide.md  " alt="Install">',
    '<a title="example <a href=\'not-a-tag.md\'>" href="../../guides/Install%20guide.md">Quoted</a>',
    '<a href=" ./trimmed-missing.md ">Trimmed broken</a>',
    "If x <a don't panic.",
    '',
    '<a href="after-prose-lt.md">Broken</a>',
    '<a title="unclosed',
    '<a href="after-unclosed-title.md">Broken</a>',
    '<a href="https://example.com"',
    '<a href="after-unclosed-href.md">Broken</a>',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 4);
  for (const fragment of [
    './trimmed-missing.md',
    'after-prose-lt.md',
    'after-unclosed-title.md',
    'after-unclosed-href.md',
  ]) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  assert.ok(!errors.some((error) => error.includes('not-a-tag.md')));
});

test('reports overlong link path segments as broken links instead of throwing', (t) => {
  const root = fixture(t);
  const overlong = 'a'.repeat(300) + '.md';
  const readme = [
    '# Agent',
    '',
    `[Overlong](${overlong})`,
    '[SecondBroken](still-checked.md)',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  assert.equal(errors.length, 2);
  assert.ok(errors.some((error) => error.includes(overlong)));
  assert.ok(errors.some((error) => error.includes('still-checked.md')));
});

test('rejects symlinks that escape the repository root', (t) => {
  const root = fixture(t);
  const outside = mkdtempSync(join(tmpdir(), 'grdr-check-readmes-outside-'));
  t.after(() => rmSync(outside, { recursive: true, force: true }));
  writeFileSync(join(outside, 'secret.md'), '# Outside\n');

  const linkDir = join(root, 'modules', 'agent', 'escaped');
  symlinkSync(outside, linkDir, process.platform === 'win32' ? 'junction' : 'dir');

  writeFileSync(join(root, 'modules', 'agent', 'README.md'), '# Agent\n\n[Escaped](escaped/secret.md)\n');
  const errors = checkReadmes(root);
  assert.equal(errors.length, 1);
  assert.ok(errors[0].includes('escaped/secret.md'));
});

test('stops inline links at blank lines and ignores markers inside HTML open tags and link titles', (t) => {
  const root = fixture(t);
  const ok = '../../guides/Install%20guide.md';
  const readme = [
    '# Agent',
    '',
    `[text](\n\n${ok} "See [BrokenAfterBlank](missing-after-blank.md)")`,
    '',
    `[text](\r\n\r\n${ok} "See [BrokenAfterCrlfBlank](missing-after-crlf-blank.md)")`,
    '',
    '[outer [inner](\n\nNot a link](not-a-link.md)',
    '',
    '[SingleBreakBroken](\n  single-break-missing.md\n)',
    '',
    '[TitleComment](title-comment-missing.md "note <!--")',
    '[AfterTitleComment](after-title-comment.md)',
    'See notes <!-- normal comment --> here.',
    '',
    '<a title="<!--" href="broken1.md">a</a>',
    '<a href="broken2.md">b</a>',
    '<a title="-->" href="../../guides/Install%20guide.md">c</a>',
    '',
    '<a title="`" href="../../guides/Install%20guide.md">a</a>',
    '[BrokenAfterTagTick](missing-after-tag-tick.md)',
    '`code`',
    '',
    `[TitleTick](${ok} "note \`")`,
    '[BrokenAfterTitleTick](missing-after-title-tick.md)',
    '`code`',
    '',
    `[ref-comment]: ${ok} "note <!--"`,
    '[BrokenAfterRefComment](missing-after-ref-comment.md)',
    'See notes <!-- normal comment --> here.',
    '',
    `[ref-tick]: ${ok} "note \`"`,
    '[BrokenAfterRefTick](missing-after-ref-tick.md)',
    '`code`',
    '',
    '<span title="["></span>',
    `Text](${ok} "See [BrokenAfterTagBracket](missing-after-tag-bracket.md)")`,
    '[<img alt="]" src="../../guides/Install%20guide.md">](missing-around-img.md "note <!--")',
    '[link text',
    '<span>',
    'continued](missing-multiline-tag-label.md)',
    '<!-- normal comment -->',
    '',
    '<a title="[NotALink](not-a-link-attr.md)" href="../../guides/Install%20guide.md">Attr</a>',
    '[LinkHtmlTitle](../../guides/Install%20guide.md "see <a href=\'not-a-link-title.md\'>x</a>")',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  const expected = [
    'missing-after-blank.md',
    'missing-after-crlf-blank.md',
    'single-break-missing.md',
    'title-comment-missing.md',
    'after-title-comment.md',
    'broken1.md',
    'broken2.md',
    'missing-after-tag-tick.md',
    'missing-after-title-tick.md',
    'missing-after-ref-comment.md',
    'missing-after-ref-tick.md',
    'missing-after-tag-bracket.md',
    'missing-around-img.md',
    'missing-multiline-tag-label.md',
  ];
  assert.equal(errors.length, expected.length);
  for (const fragment of expected) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const ignored of ['not-a-link.md', 'not-a-link-attr.md', 'not-a-link-title.md']) {
    assert.ok(!errors.some((error) => error.includes(ignored)), `did not expect error for ${ignored}`);
  }
});

test('validates CommonMark URI and email autolinks and masks their contents', (t) => {
  const root = fixture(t);
  const readme = [
    '# Agent',
    '',
    '<https://example.org/docs>',
    '<http://example.org/docs>',
    '<mailto:help@example.org>',
    '<help@example.org>',
    '<https://example.org/[foo](not-local.md)>',
    '`<javascript:alert(1)>`',
    String.raw`\<javascript:alert(1)>`,
    '<!-- <javascript:alert(1)> -->',
    'text <!--user@example.org--> [AfterCommentEmail](after-comment-email.md)',
    'text <!--user@example.org [InsideComment](inside-comment-email.md)-->',
    '[TitleAuto](../../guides/Install%20guide.md "see <javascript:alert(1)>")',
    '',
    '<javascript:alert(1)>',
    '<file:///etc/passwd>',
    '<data:text/plain,hello>',
    '<vbscript:msgbox(1)>',
    '<https://example.org/`> and [BrokenUriTick](broken-uri-tick.md) and `code`',
    '<a`b@example.org> and [BrokenEmailTick](broken-email-tick.md) and `code`',
    'text <!--a`b@example.org> and [BrokenCommentEmail](broken-comment-email.md) and `code` -->',
    '<https://example.org/[> and text](../../guides/Install%20guide.md "see [BrokenUriBracket](broken-uri-bracket.md)")',
    '![See <https://example.org/a]b>](broken-image-autolink.png)',
    '<https://example.org/<!--> and [BrokenUriComment](broken-uri-comment.md) and -->',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  const expected = [
    'after-comment-email.md',
    'javascript:alert(1)',
    'file:///etc/passwd',
    'data:text/plain,hello',
    'vbscript:msgbox(1)',
    'broken-uri-tick.md',
    'broken-email-tick.md',
    'broken-comment-email.md',
    'broken-uri-bracket.md',
    'broken-image-autolink.png',
    'broken-uri-comment.md',
  ];
  assert.equal(errors.length, expected.length);
  for (const fragment of expected) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const ignored of ['not-local.md', 'inside-comment-email.md']) {
    assert.ok(!errors.some((error) => error.includes(ignored)), `did not expect error for ${ignored}`);
  }
});

test('resets bracket nesting across reference definitions and line-start HTML comment blocks', (t) => {
  const root = fixture(t);
  const ok = '../../guides/Install%20guide.md';
  const readme = [
    '# Agent',
    '',
    '[unclosed',
    '<!-- comment --> trailing',
    `text](${ok} "see [BrokenAfterCommentTrailing](broken-after-comment-trailing.md)")`,
    '',
    '[unclosed',
    '   <!-- multiline',
    'comment --> trailing <a href="../../guides/Install%20guide.md">ok</a> <a href="broken-trailing-anchor.md">x</a> <img src="broken-trailing-img.png">',
    `text](${ok} "see [BrokenAfterMultilineComment](broken-after-multiline-comment.md)")`,
    '',
    '<!-- first --> <!-- <a href="commented-trailing.md">hidden</a> --> <a href="live-trailing.md">live</a>',
    '<!-- first --> <!-- <a href="unclosed-commented-trailing.md">hidden</a>',
    '',
    '[unclosed',
    `[ref-in-para]: ${ok}`,
    `text](${ok} "see [IgnoredInParaTitle](ignored-ref-in-para-title.md)")`,
    '',
    '[unclosed',
    '',
    `[ref-sync]: ${ok}`,
    `text](${ok} "see [BrokenAfterRefSync](broken-after-ref-sync.md)")`,
    '',
    `[unclosed\r\n<!-- crlf comment --> trailing\r\ntext](${ok} "see [BrokenAfterCrlfComment](broken-after-crlf-comment.md)")`,
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  const expected = [
    'broken-after-comment-trailing.md',
    'broken-trailing-anchor.md',
    'broken-trailing-img.png',
    'broken-after-multiline-comment.md',
    'live-trailing.md',
    'broken-after-ref-sync.md',
    'broken-after-crlf-comment.md',
  ];
  assert.equal(errors.length, expected.length);
  for (const fragment of expected) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const ignored of ['commented-trailing.md', 'unclosed-commented-trailing.md', 'ignored-ref-in-para-title.md']) {
    assert.ok(!errors.some((error) => error.includes(ignored)), `did not expect error for ${ignored}`);
  }
});

test('stops multiline link titles and HTML quotes at fences and line-start HTML comment blocks', (t) => {
  const root = fixture(t);
  const ok = '../../guides/Install%20guide.md';
  const readme = [
    '# Agent',
    '',
    `[MultiTitle](${ok} "line one`,
    'see [NotALink](ignored-multiline-title.md)")',
    '',
    '<a title="line one',
    '[NotALink](ignored-multiline-attr.md)" href="../../guides/Install%20guide.md">Ok</a>',
    '',
    '<a title="unclosed',
    '```',
    'code',
    '```',
    '[BrokenAfterHtmlFence](broken-after-html-fence.md)',
    'still ">',
    '',
    '<a title="unclosed',
    '~~~',
    'code',
    '~~~',
    '[BrokenAfterHtmlTildeFence](broken-after-html-tilde-fence.md)',
    'still ">',
    '',
    '<a title="unclosed',
    '<!-- comment -->',
    '[BrokenAfterHtmlComment](broken-after-html-comment.md)',
    'still ">',
    '',
    `[a](${ok} "title`,
    '```',
    'code',
    '```',
    '[BrokenAfterTitleFence](broken-after-title-fence.md)',
    'still ")',
    '',
    `[a](${ok} "title`,
    '<!-- comment -->',
    '[BrokenAfterTitleComment](broken-after-title-comment.md)',
    'still ")',
    '',
    '[a](',
    '<!-- comment --> trailing',
    `${ok} "see [BrokenAfterParenComment](broken-after-paren-comment.md)")`,
    '',
    '<a title=',
    '~~~',
    'foo="',
    '~~~',
    '[BrokenAfterUnquotedFence](broken-after-unquoted-fence.md)',
    '">',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), readme);

  const errors = checkReadmes(root);
  const expected = [
    'broken-after-html-fence.md',
    'broken-after-html-tilde-fence.md',
    'broken-after-html-comment.md',
    'broken-after-title-fence.md',
    'broken-after-title-comment.md',
    'broken-after-paren-comment.md',
    'broken-after-unquoted-fence.md',
  ];
  assert.equal(errors.length, expected.length);
  for (const fragment of expected) {
    assert.ok(errors.some((error) => error.includes(fragment)), `expected broken link for ${fragment}`);
  }
  for (const ignored of ['ignored-multiline-title.md', 'ignored-multiline-attr.md']) {
    assert.ok(!errors.some((error) => error.includes(ignored)), `did not expect error for ${ignored}`);
  }
});

test('handles adversarial markup in linear time without backtracking stalls', (t) => {
  const root = fixture(t);
  const distinctBackticks = Array.from({ length: 60 }, (_, idx) => '`'.repeat(idx + 1)).join(' x ');
  const hostile = [
    '# Agent',
    distinctBackticks,
    '`a '.repeat(4001),
    '<a href="unclosed '.repeat(2000),
    '<a href="after-repeated-html.md">Broken</a>',
    '>',
    'text ' + '<!-- '.repeat(20000),
    '<!-- block --> ' + '<!-- '.repeat(10000) + '<a href="unclosed-trailing-hostile.md">Hidden</a>',
    '<!-- block --> ' + '<!-- '.repeat(10000) + '--> <a href="after-trailing-comments.md">Broken</a>',
    '<https://example.org/a'.repeat(5000) + '>',
    '<user@a-'.repeat(5000) + '>',
    '[a]('.repeat(2000),
    '[a](x "'.repeat(2000),
    '> `a\nb\n'.repeat(1500),
    '[a\n'.repeat(1500),
    '<a href="a' + ' '.repeat(80000) + 'b">x</a>',
    '- '.repeat(20000) + 'a',
    '* '.repeat(20000) + 'a',
    '- '.repeat(5000) + 'a\n' + '\n'.repeat(5000),
    '>'.repeat(20000),
    '> '.repeat(20000) + 'a',
    '- ' + '>'.repeat(20000) + 'a',
    '- '.repeat(10000) + 'a\n' + '\t'.repeat(5000) + 'b',
    'text ' + '<? '.repeat(20000),
    'text ' + '<!A '.repeat(20000),
    'text ' + '<![CDATA[ '.repeat(20000),
    '<? a ?> <!-- unclosed\n'.repeat(5000),
    '<!-- a --> ' + '<!A x '.repeat(5000) + '\n>',
    '> <script>\na\n'.repeat(5000),
    '> <!DOCTYPE\na\n'.repeat(5000),
    `[hostile-ref]: ${OK}`,
    '',
    '['.repeat(2000) + 'a' + ']'.repeat(2000),
    '',
    '[Broken](still-caught.md)',
    '',
    '<!-- trailing comment -->',
  ].join('\n');
  writeFileSync(join(root, 'modules', 'agent', 'README.md'), hostile);

  const started = performance.now();
  const errors = checkReadmes(root);
  const elapsedMs = performance.now() - started;

  assert.ok(elapsedMs < 2000, `expected linear scan (<2000ms), took ${elapsedMs.toFixed(1)}ms`);
  assert.ok(errors.some((error) => error.includes('after-repeated-html.md')));
  assert.ok(errors.some((error) => error.includes('after-trailing-comments.md')));
  assert.ok(errors.some((error) => error.includes('still-caught.md')));
  assert.ok(!errors.some((error) => error.includes('unclosed-trailing-hostile.md')));
});

test('extracts wrapped inline code, inline comments, and non-link HTML tags in a single pass', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      'See the [Windows helper',
      '`grdr-wsl-guest`',
      'guide](broken-wrapped-code.md)',
      '',
      '[See the',
      '`grdr-daemon`',
      'documentation](missing-daemon-doc.md)',
      '',
      '[Click',
      '`here`',
      'now](javascript:alert(1))',
      '',
      '[See <!-- comment',
      '-->',
      'guide](broken-wrapped-comment.md)',
      '',
      '[See <!-- a',
      'b',
      'c --> docs](missing-multiline-comment.md)',
      '',
      '[See',
      '`code`',
      `](${OK} "note [NotALink](ignored-wrapped-code-title.md)")`,
      '',
      '`x`[foo]: ignored-after-code-ref.md',
      `\`x\`[foo]: ${OK} "see [Broken](broken-after-code-fake-ref.md)"`,
      '',
      '[label](prefix`a b`)',
      '[text](foo<a href="../../guides/Install%20guide.md">bar</a>)',
      '[text](foo<a href="broken-inside-nonlink-html.md">bar</a>)',
      '[text](foo<span title="a b">bar</span>)',
      '[Note]: foo<a href="../../guides/Install%20guide.md">bar</a> "see [Broken](broken-after-nonlink-ref.md)"',
      '',
      '[![alt](broken-badge.png)](broken-badge-target.md)',
      `[outer [inner](${OK}) text](${OK} "see [Broken](broken-after-nested-link.md)")`,
    ],
    [
      'broken-wrapped-code.md',
      'missing-daemon-doc.md',
      'javascript:alert(1)',
      'broken-wrapped-comment.md',
      'missing-multiline-comment.md',
      'broken-after-code-fake-ref.md',
      'broken-inside-nonlink-html.md',
      'broken-after-nonlink-ref.md',
      'broken-badge.png',
      'broken-badge-target.md',
      'broken-after-nested-link.md',
    ],
    ['ignored-wrapped-code-title.md', 'ignored-after-code-ref.md', 'prefix', 'foo<'],
  );
});

test('enforces CommonMark reference definition paragraph rules, multiline labels, and container prefixes', (t) => {
  const overlongLabel = 'a'.repeat(1000);
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      'See below:',
      '[x]: ../../guides/Install%20guide.md "[Broken](mid-para-ref-md.md) <a href=\'mid-para-ref-html.md\'>x</a> <javascript:alert(1)>"',
      '',
      'See below:',
      `[x]: ${OK}`,
      '  "[Broken](mid-para-multiline-title.md)"',
      '',
      'Paragraph line.',
      `2. [x]: ${OK} "[Broken](mid-para-two-dot.md)"`,
      '',
      '# After Heading',
      '[after-heading]: missing-after-heading.md',
      '',
      'Paragraph',
      '---',
      '[after-hr]: missing-after-hr.md',
      '',
      'Setext Heading',
      '===',
      '[after-setext]: missing-after-setext.md',
      '',
      '[my',
      'ref]: missing-multiline-ref.md',
      '[my',
      `valid-ref]: ${OK} "see [NotALink](ignored-multiline-ref-title.md)"`,
      `[${overlongLabel}]: ${OK} "[Broken](missing-overlong-label.md)"`,
      '',
      '> [qref]: missing-quote-ref.md',
      '> > [nqref]: missing-nested-quote-ref.md',
      '> [my',
      '> qref]: missing-multiline-quote-ref.md',
      '> See the [quoted',
      '> guide](missing-quoted-wrapped-link.md)',
      '',
      '- [lref]: missing-bullet-ref.md',
      '1. [oref]: missing-ordered-ref.md',
      '1. First item',
      '2. [oref2]: missing-second-ordered-ref.md',
      '',
      '- First paragraph.',
      '',
      '    Continuation with [Broken](missing-four-space-list-continuation.md).',
    ],
    [
      'mid-para-ref-md.md',
      'mid-para-ref-html.md',
      'javascript:alert(1)',
      'mid-para-multiline-title.md',
      'mid-para-two-dot.md',
      'missing-after-heading.md',
      'missing-after-hr.md',
      'missing-after-setext.md',
      'missing-multiline-ref.md',
      'missing-overlong-label.md',
      'missing-quote-ref.md',
      'missing-nested-quote-ref.md',
      'missing-multiline-quote-ref.md',
      'missing-quoted-wrapped-link.md',
      'missing-bullet-ref.md',
      'missing-ordered-ref.md',
      'missing-second-ordered-ref.md',
      'missing-four-space-list-continuation.md',
    ],
    ['ignored-multiline-ref-title.md'],
  );
});

test('handles Unicode whitespace, ASCII control chars, and bare carriage returns per CommonMark', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '[Broken](missing-nbsp.md\u00a0)',
      '[XSS](javascript:alert(1)//\u00a0)',
      '<a href=missing-html-nbsp.md\u00a0>Broken</a>',
      '<a href=javascript:alert(1)//\u00a0>XSS</a>',
      '[WideSpace](missing-ideographic.md\u3000)',
      `[CtrlReject](${OK}\x0c "see [Broken](missing-after-ctrl.md)")`,
      '',
      '<!-- comment -->\r[Broken](missing-cr-comment.md)',
      '```\rcode\r```\r[Broken](missing-cr-fence.md)',
      `[a](${OK} "line1\r\r[Broken](missing-cr-blank.md)")`,
      `Paragraph\r[x]: ${OK} "[Broken](missing-cr-ref.md)"`,
    ],
    [
      'missing-nbsp.md\u00a0',
      'javascript:alert(1)//\u00a0',
      'missing-html-nbsp.md\u00a0',
      'javascript:alert(1)//\u00a0',
      'missing-ideographic.md\u3000',
      'missing-after-ctrl.md',
      'missing-cr-comment.md',
      'missing-cr-fence.md',
      'missing-cr-blank.md',
      'missing-cr-ref.md',
    ],
  );
});

test('stops unclosed HTML quotes, link titles, backticks, and inline comments at all CommonMark block starts', (t) => {
  const openers = [
    ['html', '<a title="unclosed', '">'],
    ['title', `[a](${OK} "unclosed`, '")'],
    ['tick', 'text `unclosed', '`'],
    ['comment', 'text <!-- unclosed', '-->'],
  ];
  const blocks = [
    ['heading', (name) => `# [H](broken-${name}.md)`],
    ['quote', (name) => `> [Q](broken-${name}.md)`],
    ['rule', (name) => `---\n[R](broken-${name}.md)`],
    ['setext', (name) => `===\n[S](broken-${name}.md)`],
    ['bullet', (name) => `- [B](broken-${name}.md)`],
    ['ordered', (name) => `1. [O](broken-${name}.md)`],
  ];
  const lines = ['# Agent', '', '1. <a title="unclosed', '2. [OrderedTwo](broken-html-ordered-two.md)', '">'];
  const expected = ['broken-html-ordered-two.md'];
  for (const [kind, open, close] of openers) {
    for (const [block, render] of blocks) {
      const name = `${kind}-${block}`;
      lines.push('', open, render(name), close);
      expected.push(`broken-${name}.md`);
    }
  }
  assertAgentLinks(t, lines, expected);
});

test('tracks list-item content indentation for fenced code blocks and HTML comment blocks', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '- Outer',
      '  - ```sh',
      '    echo hi',
      '    ```',
      '',
      '[BrokenNestedListFence](missing-nested-list-fence.md)',
      '',
      '10. ```sh',
      '    cargo build',
      '    ```',
      '',
      '[BrokenOrderedTenFence](missing-ordered-10-fence.md)',
      '',
      '- - ```',
      '    code',
      '    ```',
      '',
      '[BrokenDoubleBulletFence](missing-double-bullet-fence.md)',
      '',
      '-\t```sh',
      '\techo hi',
      '\t```',
      '',
      '[BrokenTabListFence](missing-tab-list-fence.md)',
      '',
      '- ```',
      '  code',
      '',
      '[DedentUnclosedFence](javascript:alert(1))',
      '',
      '- <!--',
      '  comment',
      '',
      '[DedentUnclosedComment](javascript:alert(2))',
      '',
      '- Outer',
      '  - ```',
      '    code',
      '  [DedentNestedFence](missing-dedent-nested-fence.md)',
    ],
    [
      'missing-nested-list-fence.md',
      'missing-ordered-10-fence.md',
      'missing-double-bullet-fence.md',
      'missing-tab-list-fence.md',
      'javascript:alert(1)',
      'javascript:alert(2)',
      'missing-dedent-nested-fence.md',
    ],
  );
});

test('keeps paragraph continuation in sync for non-interrupting list markers and lazy setext lines', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      'See `foo',
      '2. bar` and [AfterTwoDotCode](javascript:alert(3)) and `baz`',
      '',
      'See `foo',
      '+',
      'bar` and [AfterBlankPlusCode](javascript:alert(4)) and `baz`',
      '',
      '- `code',
      '  +',
      '  still code` [AfterListBlankPlus](javascript:alert(5)) `x`',
      '',
      '- `code',
      '  2. still code` [AfterListTwoDot](javascript:alert(6)) `x`',
      '',
      '> `foo',
      '===',
      'bar` and [AfterLazySetextEq](javascript:alert(7)) and `baz`',
      '',
      '> `foo',
      '--',
      'bar` and [AfterLazySetextDash](javascript:alert(8)) and `baz`',
      '',
      '> [label',
      '===',
      'text](missing-lazy-setext-link.md)',
      '',
      '<a title="line1',
      '2. line2" href="missing-html-two-dot.md">click</a>',
      '',
      '[outer <!-- a ]',
      '2. b --> text](missing-comment-two-dot.md)',
      '',
      '[label',
      '2. continued]: missing-ref-two-dot.md',
      '',
      'In section `v1',
      '2. [NotALink](false-positive-two-dot.md)`',
    ],
    [
      'javascript:alert(3)',
      'javascript:alert(4)',
      'javascript:alert(5)',
      'javascript:alert(6)',
      'javascript:alert(7)',
      'javascript:alert(8)',
      'missing-lazy-setext-link.md',
      'missing-html-two-dot.md',
      'missing-comment-two-dot.md',
      'missing-ref-two-dot.md',
    ],
    ['false-positive-two-dot.md'],
  );
});

test('enforces CommonMark raw HTML attribute whitespace and multiline tags after comment blocks', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '<span a="x"b="[NoSpaceAttr](javascript:alert(9))">',
      '<span\fa="[FormFeedAttr](javascript:alert(10))">',
      '<span a="x"b="[NoSpaceBroken](missing-html-no-space.md)">',
      '<span\fa="[FormFeedBroken](missing-html-ff-space.md)">',
      '<a href=missing-html-unquoted-ff.md\f>Unquoted form feed</a>',
      '',
      '<!-- comment --> <a title="',
      '" href="javascript:alert(11)">click</a>',
      '',
      '<!-- comment --> <a title="',
      '" href="../../guides/Install%20guide.md">click</a> [TrailingAfterMultilineTag](missing-after-comment-multiline-tag.md)',
      '',
      '> <!-- comment --> <a title="',
      '> " href="missing-quoted-comment-multiline-tag.md">click</a>',
    ],
    [
      'javascript:alert(9)',
      'javascript:alert(10)',
      'missing-html-no-space.md',
      'missing-html-ff-space.md',
      'missing-html-unquoted-ff.md',
      'javascript:alert(11)',
      'missing-after-comment-multiline-tag.md',
      'missing-quoted-comment-multiline-tag.md',
    ],
  );
});

test('skips CommonMark indented code blocks while preserving list continuation and reference link nesting', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '    code `',
      '[AfterIndentedTick](javascript:alert(12)) `x`',
      '',
      '    <!--',
      '[AfterIndentedComment](javascript:alert(13)) -->',
      '',
      '    <a title="unclosed',
      '[AfterIndentedHtml](javascript:alert(14)) " href="x">',
      '',
      '    code 1 `',
      '',
      '    code 2',
      '[AfterBlankIndentedCode](missing-after-blank-indented-code.md) `x`',
      '',
      '    [NotALinkInIndentedCode](ignored-indented-code.md)',
      '',
      '-',
      '',
      '    code `',
      '[AfterEmptyListIndentedCode](missing-after-empty-list-indented-code.md) `x`',
      '',
      '- First paragraph.',
      '',
      '    Continuation [ListFourSpace](missing-list-four-space.md)',
      '',
      `[outer [inner][ref] text](${OK} "see [FullRefNested](javascript:alert(15))")`,
      `[outer [ref][] text](${OK} "see [CollapsedRefNested](javascript:alert(16))")`,
      `[outer [ref] text](${OK} "see [ShortcutRefNested](javascript:alert(17))")`,
      '[outer [inner][My',
      `Ref] text](${OK} "see [MultilineRefNested](javascript:alert(18))")`,
      `[outer [ref](not a link) text](${OK} "see [ShortcutAfterFailedInline](javascript:alert(19))")`,
      '[outer ![alt][img] text](missing-outer-around-img-ref.md)',
      '[outer [ref][undef] text](missing-outer-with-undef-ref.md)',
      '',
      `[ref]: ${OK}`,
      `[  MY   ref  ]: ${OK}`,
      `[img]: ${OK}`,
    ],
    [
      'javascript:alert(12)',
      'javascript:alert(13)',
      'javascript:alert(14)',
      'missing-after-blank-indented-code.md',
      'missing-after-empty-list-indented-code.md',
      'missing-list-four-space.md',
      'javascript:alert(15)',
      'javascript:alert(16)',
      'javascript:alert(17)',
      'javascript:alert(18)',
      'javascript:alert(19)',
      'missing-outer-around-img-ref.md',
      'missing-outer-with-undef-ref.md',
    ],
    ['ignored-indented-code.md'],
  );
});

test('keeps link reference definitions in paragraph state against indented code and non-interrupting blocks', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      `[ref-ind]: ${OK}`,
      '    [BypassIndented](javascript:alert(20))',
      '',
      `[ref-title]: ${OK}`,
      '  "t"',
      '    [BypassAfterTitle](javascript:alert(21))',
      '',
      `[ref-html]: ${OK}`,
      '    <a href="javascript:alert(22)">x</a>',
      '',
      `> [ref-quote]: ${OK}`,
      '    [BypassLazy](javascript:alert(23))',
      '',
      `[ref-two]: ${OK}`,
      '2.     [BypassTwoDot](missing-after-ref-two-dot.md)',
      '',
      `[ref-first]: ${OK}`,
      '[ref-second]: missing-second-ref.md',
      '    [ref-indented-second]: javascript:alert(24)',
      '    [BypassAfterTwoRefs](missing-after-two-refs.md)',
      '',
      `> [ref-q1]: ${OK}`,
      '[ref-q2]: missing-lazy-second-ref.md',
      '    [BypassAfterLazyTwoRefs](missing-after-lazy-two-refs.md)',
      '',
      `[ref-eq]: ${OK}`,
      '===',
      '    [AfterRefEq](missing-after-ref-eq.md)',
      '',
      `[ref-eq2]: ${OK}`,
      '===',
      `[NotRefAfterEq]: ${OK} "[Broken](missing-not-ref-after-eq.md)"`,
      '',
      `[ref-span]: ${OK}`,
      '<span>',
      '[AfterRefSpan](missing-after-ref-span.md)',
      '',
      `[ref-blank]: ${OK}`,
      '',
      '    [IndentedAfterBlank](ignored-indented-after-ref-blank.md)',
    ],
    [
      'javascript:alert(20)',
      'javascript:alert(21)',
      'javascript:alert(22)',
      'javascript:alert(23)',
      'missing-after-ref-two-dot.md',
      'missing-second-ref.md',
      'javascript:alert(24)',
      'missing-after-two-refs.md',
      'missing-lazy-second-ref.md',
      'missing-after-lazy-two-refs.md',
      'missing-after-ref-eq.md',
      'missing-not-ref-after-eq.md',
      'missing-after-ref-span.md',
    ],
    ['ignored-indented-after-ref-blank.md'],
  );
});

test('closes paragraphs on dedented list markers across list containers and blockquotes', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '- `foo',
      '-',
      '[EmptyDash](broken-dedent-empty-dash.md) `',
      '',
      '1. `foo',
      '2.',
      '[EmptyOrdered](broken-dedent-empty-ordered.md) `',
      '',
      '1. foo',
      '2. `bar',
      '3) [DelimChange](broken-dedent-delim-change.md) `',
      '',
      '- `foo',
      '+',
      '[DiffBullet](broken-dedent-diff-bullet.md) `',
      '',
      '- `foo',
      '2. [BulletToOrdered](broken-dedent-bullet-to-ordered.md) `',
      '',
      '> `foo',
      '2. [QuoteToOrdered](broken-dedent-quote-to-ordered.md) `',
      '',
      '> `foo',
      '-',
      '[QuoteToEmptyBullet](broken-dedent-quote-to-empty-bullet.md) `',
      '',
      '> `foo',
      '> 2. [InQuoteCode](ignored-in-quote-two-dot.md)`',
      '',
      '- `foo',
      '  2. [InListCode](ignored-in-list-two-dot.md)`',
    ],
    [
      'broken-dedent-empty-dash.md',
      'broken-dedent-empty-ordered.md',
      'broken-dedent-delim-change.md',
      'broken-dedent-diff-bullet.md',
      'broken-dedent-bullet-to-ordered.md',
      'broken-dedent-quote-to-ordered.md',
      'broken-dedent-quote-to-empty-bullet.md',
    ],
    ['ignored-in-quote-two-dot.md', 'ignored-in-list-two-dot.md'],
  );
});

test('handles CommonMark 4.6 HTML blocks, 6.6 inline raw HTML, and multiline comment tag dedents', (t) => {
  assertAgentLinks(
    t,
    [
      '# Agent',
      '',
      '<table>',
      '<tr><td><kbd>`</kbd></td><td><a href="broken-table-link.md">Docs</a></td><td><kbd>`</kbd></td></tr>',
      '</table>',
      '',
      '<div>',
      '`',
      '<a href="broken-div-link.md">Docs</a>',
      '`',
      '[NotMarkdownInDiv](ignored-md-in-div.md)',
      '</div>',
      '',
      'See `unclosed',
      '<details>',
      '<summary>More</summary>',
      '<a href="broken-details-link.md">Docs</a>',
      '</details>',
      '`',
      '',
      '<pre>',
      '`',
      '<a href="broken-pre-link.md">Docs</a>',
      '`',
      '</pre>',
      '',
      '<script>',
      'const s = "<a href=\'ignored-in-script.md\'>x</a>";',
      'const t = `;',
      '</script> <a href="broken-after-script-inline.md">x</a>',
      '[AfterScript](broken-after-script-line.md) `',
      '',
      '<style>',
      '/* <a href="ignored-in-style.md">x</a> */',
      '</style>',
      '',
      '<textarea>',
      '<a href="ignored-in-textarea.md">x</a>',
      '</textarea>',
      '',
      '<div>',
      '<script>const x = "<a href=\'ignored-div-script.md\'>x</a>";</script>',
      '<!-- <a href="ignored-div-comment.md">x</a> -->',
      '<a href="broken-div-after-script.md">Live</a>',
      '</div>',
      '',
      '<span class="x">',
      '`',
      '<a href="broken-type7-span.md">x</a>',
      '`',
      '',
      'Paragraph',
      '<span class="x">',
      '[InParaAfterType7](broken-md-after-type7-in-para.md)',
      '',
      '<?',
      '`',
      '?>',
      '[AfterPiBlock](broken-after-pi-block.md) `',
      '',
      '<!DOCTYPE',
      '`',
      'a>',
      '[AfterDeclBlock](broken-after-decl-block.md) `',
      '',
      '> <!DOCTYPE',
      '> `',
      '> a>',
      '> [AfterQuotedDecl](broken-after-quoted-decl.md) `',
      '',
      '<![CDATA[',
      '`',
      ']]>',
      '[AfterCdataBlock](broken-after-cdata-block.md) `',
      '',
      'text <? ` ?> [InlinePi](broken-inline-pi.md) `',
      'text <!DOCTYPE ` > [InlineDecl](broken-inline-decl.md) `',
      'text <![CDATA[ ` ]]> [InlineCdata](broken-inline-cdata.md) `',
      'text <!A[NoSpaceDecl](broken-no-space-decl.md)>',
      'text <!foo [LowerDecl](broken-lower-decl.md) >',
      '',
      '> <!-- c --> <a title="',
      `" href="${OK}"> \`unclosed`,
      '===',
      '[AfterCommentTagDedent](broken-after-comment-tag-dedent.md) `x`',
    ],
    [
      'broken-table-link.md',
      'broken-div-link.md',
      'broken-details-link.md',
      'broken-pre-link.md',
      'broken-after-script-inline.md',
      'broken-after-script-line.md',
      'broken-div-after-script.md',
      'broken-type7-span.md',
      'broken-md-after-type7-in-para.md',
      'broken-after-pi-block.md',
      'broken-after-decl-block.md',
      'broken-after-quoted-decl.md',
      'broken-after-cdata-block.md',
      'broken-inline-pi.md',
      'broken-inline-decl.md',
      'broken-inline-cdata.md',
      'broken-no-space-decl.md',
      'broken-lower-decl.md',
      'broken-after-comment-tag-dedent.md',
    ],
    [
      'ignored-md-in-div.md',
      'ignored-in-script.md',
      'ignored-in-style.md',
      'ignored-in-textarea.md',
      'ignored-div-script.md',
      'ignored-div-comment.md',
    ],
  );
});
