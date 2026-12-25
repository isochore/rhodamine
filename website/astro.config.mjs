import { join, relative } from 'node:path';
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import katex from 'katex';
import mermaid from 'mermaid';
import { base, repository, root, site, sync, write } from './sync.mjs';

// This theme has no fixed colors, so src/custom.css can set them.
mermaid.initialize({ theme: 'redux' });
let diagrams = 0;
// Starlight gives no margins to the parts of an element with the class not-content.
function formula(source, displayMode) {
  const math = katex
    .renderToString(source, { displayMode, output: 'mathml', strict: 'error' })
    // Browsers ignore this attribute, so use the script letters of Unicode.
    .replace(/<mi mathvariant="script">([A-Z])/g, (_, letter) => `<mi>${String.fromCodePoint(0x1d4d0 + letter.charCodeAt() - 65)}`);
  return { type: 'html', value: displayMode ? `<div class="formula not-content">${math}</div>` : `<span class="not-content">${math}</span>` };
}
const docs = {
  name: 'docs',
  hooks: {
    'astro:config:setup': ({ config }) => {
      const { options } = config.markdown.processor;
      options.features = { ...options.features, math: true };
      options.mdastPlugins.push({
        name: 'diagrams-and-formulas',
        async code(node) {
          if (node.lang === 'math') return formula(node.value, true);
          if (node.lang !== 'mermaid') return;
          const { svg, width } = await mermaid.render(`diagram-${diagrams++}`, node.value);
          return { type: 'html', value: `<div class="diagram" style="--diagram-width: ${width}px">${svg}</div>` };
        },
        inlineMath: (node) => formula(node.value, false),
      });
    },
    'astro:server:setup': ({ server, logger }) => {
      server.watcher.add(join(root, 'docs'));
      server.watcher.on('change', (path) => {
        const file = relative(root, path);
        if (!/^docs\/.*\.md$/.test(file)) return;
        try {
          write(file);
        } catch (error) {
          logger.error(error.message);
        }
      });
    },
  },
};

export default defineConfig({
  site,
  base,
  trailingSlash: 'always',
  integrations: [
    docs,
    starlight({
      title: 'Rhodamine',
      description: 'Information flow control for Kubernetes',
      social: [{ icon: 'github', label: 'GitHub', href: repository }],
      customCss: ['./src/custom.css'],
      sidebar: sync(),
      expressiveCode: { shiki: { langAlias: { cedar: 'txt', rego: 'txt' } } },
    }),
  ],
});
