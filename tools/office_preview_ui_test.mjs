#!/usr/bin/env node
// Exercise the managed Office preview path from the file-editor dispatch to the plugin request.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const moduleSource = readFileSync(
  new URL('../modules/office-preview/src/lib.rs', import.meta.url),
  'utf8',
);

function namedFunctionSource(source, name) {
  const signature = `async function ${name}(`;
  const start = source.indexOf(signature);
  assert.ok(start >= 0, `source includes ${signature}`);
  const bodyStart = source.indexOf('{', start + signature.length);
  let depth = 0;
  for (let index = bodyStart; index < source.length; index += 1) {
    if (source[index] === '{') depth += 1;
    if (source[index] === '}') depth -= 1;
    if (depth === 0) return source.slice(start, index + 1);
  }
  assert.fail(`${name} has a complete function body`);
}

const managedOpeners = app.slice(
  app.indexOf('function managedFileOpeners('),
  app.indexOf('function hostFileOpeners('),
);
const renderEditor = namedFunctionSource(app, 'renderFileEditor');
const officeRenderer = namedFunctionSource(app, 'renderManagedOfficePreview');
const formats = ['docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp'];
assert.ok(moduleSource.includes('targets: vec![FileOpenTarget::Managed]'));
assert.ok(moduleSource.includes('access: FileOpenAccess::ReadOnly'));
for (const extension of formats) {
  assert.ok(moduleSource.includes(`"${extension}"`), `plugin declares .${extension}`);
}

const opened = [];
const requestLog = [];
const element = () => ({
  append() {},
  replaceChildren() {},
  setAttribute() {},
  removeAttribute() {},
  showModal() {},
});
const contribution = {
  type: 'file_opener',
  targets: ['managed'],
  access: 'read_only',
  extensions: formats.map((extension) => `.${extension}`),
  operation: 'preview',
  title: 'Document preview',
  description: 'Read-only fixture preview',
};
const context = vm.createContext({
  pluginUi: [['office.preview', contribution]],
  document: { querySelector: () => ({ ...element(), mediaPreviewToken: undefined }) , createElement: element },
  ui: { button: () => element() },
  json: async (url, options) => {
    requestLog.push({ url, options });
    return { component_tree: { type: 'card', title: 'Fixture' } };
  },
  appendOperationResult: (target, result, pluginId) => opened.push({ result, pluginId }),
  renderOfficeDocumentDownload: (_editor, _path, name) => opened.push({ download: name }),
  managedMediaDescriptor: () => null,
  renderManagedCsvPreview: async () => assert.fail('Office files must not use CSV preview'),
});
vm.runInContext(
  `${managedOpeners}\n${officeRenderer}\n${renderEditor}\nthis.open = renderFileEditor;`,
  context,
);

for (const extension of formats) {
  const name = `report.${extension.toUpperCase()}`;
  await context.open({}, `docs/${name}`, name);
  const request = requestLog.at(-1);
  assert.equal(
    request.url,
    '/api/v1/plugins/office.preview/operations/preview',
    `${name} reaches the declared Office preview operation`,
  );
  assert.deepEqual(JSON.parse(request.options.body), { path: `docs/${name}` });
  assert.equal(opened.at(-1).pluginId, 'office.preview');
  assert.equal(opened.at(-1).result.component_tree.title, 'Fixture');
}

await context.open({}, 'docs/legacy.doc', 'legacy.doc');
assert.deepEqual(opened.at(-1), { download: 'legacy.doc' });
assert.equal(requestLog.length, formats.length, 'legacy binary Office files remain download-only');

console.log('Office file-editor dispatch: all six supported formats reach the plugin; legacy .doc stays download-only.');
