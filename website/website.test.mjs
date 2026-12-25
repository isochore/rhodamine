import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { check } from './check.mjs';
import { convert, sidebar } from './sync.mjs';

const page = 'docs/concepts/labels.md';
const body = (markdown) => convert(page, `# Title\n${markdown}`).split('---\n')[2];

test('the page gets its title and the link to its source', () => {
  assert.equal(
    convert(page, '# The `probe`: "one"\n\nText\n'),
    '---\ntitle: "The probe: \\"one\\""\neditUrl: https://github.com/isochore/rhodamine/edit/main/docs/concepts/labels.md\n---\n\nText\n',
  );
  assert.throws(() => convert(page, 'Text\n'), /does not start with an H1/);
});

test('links go to the site or to the repository', () => {
  for (const [source, target] of [
    ['lattice.md', '/rhodamine/concepts/lattice/'],
    ['../limits.md#dns', '/rhodamine/limits/#dns'],
    ['../README.md#reference', '/rhodamine/docs/#reference'],
    ['../../SECURITY.md', 'https://github.com/isochore/rhodamine/blob/main/SECURITY.md'],
    ['../../sdk/go', 'https://github.com/isochore/rhodamine/tree/main/sdk/go'],
    ['#scope', '#scope'],
    ['https://example.com/a.md', 'https://example.com/a.md'],
  ]) {
    assert.equal(body(`See [a \`b\`](${source}).\n`), `See [a \`b\`](${target}).\n`);
    assert.equal(body(`[a]: ${source}\n`), `[a]: ${target}\n`);
  }
});

test('code stays as it is', () => {
  for (const code of ['`[a](none.md)`\n', '```sh\n[a](none.md)\n```\n', '- a\n\n  ```sh\n  [a](none.md)\n  ```\n']) assert.equal(body(code), code);
});

test('a link without a target stops the build', () => {
  for (const target of ['none.md', '../../none.go', '../../../outside.md']) {
    assert.throws(() => body(`[a](${target})\n`), new RegExp(`${page}: the target of the link "${target}" does not exist`));
  }
});

test('an alert becomes an aside', () => {
  assert.equal(body('> [!WARNING]\n> One\n>\n> [two](lattice.md)\n\nText\n'), ':::caution[Warning]\nOne\n\n[two](/rhodamine/concepts/lattice/)\n:::\n\nText\n');
});

test('the sidebar has each page', () => {
  const readme = '# Docs\n\n[Labels](concepts/labels.md)\n\n## Reference\n\n| [`tool`](reference/cli.md) | [B](b.md) |\n';
  assert.deepEqual(sidebar(readme, ['docs/README.md', 'docs/reference/cli.md']), [
    { label: 'All documents', slug: 'docs' },
    { label: 'Reference', items: [{ label: 'tool', slug: 'reference/cli' }] },
  ]);
  assert.throws(() => sidebar(readme, ['docs/concepts/labels.md']), /no table has a link to docs\/concepts\/labels\.md/);
});

test('the check finds broken links, broken anchors and external files', (t) => {
  const dist = mkdtempSync(join(tmpdir(), 'website-'));
  t.after(() => rmSync(dist, { recursive: true }));
  mkdirSync(join(dist, 'a'));
  writeFileSync(join(dist, 'a/index.html'), '<h2 id="one">One</h2>');
  const run = (html) => {
    writeFileSync(join(dist, 'index.html'), html);
    return check(dist);
  };
  assert.deepEqual(run('<a href="/rhodamine/a/#one">a</a> <a class="x" href="https://example.com/">b</a> &lt;a href="/none">'), []);
  for (const html of [
    '<a href="/rhodamine/b/">a</a>',
    '<a href="/a/">a</a>',
    '<a href="a.md">a</a>',
    '<a href="/rhodamine/a/#two">a</a>',
    '<script type="module" src="https://example.com/a.js"></script>',
    '<link rel="stylesheet" href="https://example.com/a.css">',
  ]) assert.equal(run(html).length, 1, html);
});
