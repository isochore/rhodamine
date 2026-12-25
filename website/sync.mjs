// Makes the Starlight content from docs/, which stays readable on GitHub.
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { dirname, normalize } from 'node:path/posix';

export const site = 'https://isochore.github.io';
export const base = '/rhodamine';
export const repository = 'https://github.com/isochore/rhodamine';

export const root = join(import.meta.dirname, '..');
const out = join(import.meta.dirname, 'src/content/docs');
const landing = 'website/index.md';
const index = 'docs/README.md';

function slug(file) {
  return file === index ? 'docs' : file.replace(/^docs\//, '').replace(/\.md$/, '');
}

function rewrite(from, target) {
  if (/^([a-z][a-z\d+.-]*:|\/\/|#)/i.test(target)) return target;
  const [path, hash = ''] = target.split(/(?=#)/);
  const file = normalize(join(dirname(from), decodeURIComponent(path))).replace(/\/$/, '');
  const stat = file.startsWith('..') ? undefined : statSync(join(root, file), { throwIfNoEntry: false });
  if (!stat) throw new Error(`${from}: the target of the link "${target}" does not exist`);
  if (file.startsWith('docs/') && file.endsWith('.md')) return `${base}/${slug(file)}/${hash}`;
  return `${repository}/${stat.isDirectory() ? 'tree' : 'blob'}/main/${file}${hash}`;
}

// The first two alternatives skip fenced code and inline code. The others are an inline link, and a link definition.
const links =
  /^[ \t]*(`{3,}|~{3,}).*\n[^]*?^[ \t]*\1|(`+)(?!`)(?:(?!\n\n)[^])*?(?<!`)\2(?!`)|(\]\(\s*<?|^ {0,3}\[(?!\^)[^\]]+\]:\s*<?)([^\s<>)]+)/gm;

const alerts = /^> \[!(NOTE|IMPORTANT|WARNING)\]\n((?:>.*\n)+)/gm;
const asides = { NOTE: 'note[Note]', IMPORTANT: 'note[Important]', WARNING: 'caution[Warning]' };

export function convert(file, markdown) {
  const heading = /^# (.+)\n/.exec(markdown);
  if (!heading) throw new Error(`${file}: the page does not start with an H1`);
  const body = markdown
    .slice(heading[0].length)
    .replace(links, (match, _fence, _code, prefix, target) => (target ? prefix + rewrite(file, target) : match))
    .replace(alerts, (_, type, text) => `:::${asides[type]}\n${text.replace(/^> ?/gm, '')}:::\n`);
  const title = JSON.stringify(heading[1].replaceAll('`', ''));
  return `---\ntitle: ${title}\neditUrl: ${repository}/edit/main/${file}\n---\n${body}`;
}

// The sidebar has one group for each section of docs/README.md, with the pages of its table.
export function sidebar(readme, pages) {
  const groups = readme.split(/^## /m).slice(1).map((section) => ({
    label: section.split('\n', 1)[0],
    items: [...section.matchAll(/^\| \[([^\]]+)\]\(([^)#:]+\.md)\)/gm)].map(([, label, target]) => ({
      label: label.replaceAll('`', ''),
      slug: slug(`docs/${target}`),
    })),
  }));
  const listed = new Set([slug(index), ...groups.flatMap((group) => group.items.map((item) => item.slug))]);
  const missing = pages.filter((page) => !listed.has(slug(page)));
  if (missing.length) throw new Error(`${index}: no table has a link to ${missing.join(', ')}`);
  return [{ label: 'All documents', slug: slug(index) }, ...groups.filter((group) => group.items.length)];
}

export function write(file) {
  const target = join(out, file === landing ? 'index.md' : `${slug(file)}.md`);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, convert(file, readFileSync(join(root, file), 'utf8')));
}

export function sync() {
  const pages = readdirSync(join(root, 'docs'), { recursive: true })
    .filter((file) => file.endsWith('.md'))
    .map((file) => `docs/${file}`);
  rmSync(out, { recursive: true, force: true });
  [landing, ...pages].forEach(write);
  return sidebar(readFileSync(join(root, index), 'utf8'), pages);
}
