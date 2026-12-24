#!/usr/bin/env node
// Keep the reviewed catalog-bundle UI local, bounded, and tied to the atomic Apps API.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readWebSource();
const appsModule = readFileSync(new URL('../modules/apps/src/lib.rs', import.meta.url), 'utf8');

function body(name) {
  const start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} exists`);
  const open = source.indexOf('{', start);
  let depth = 0;
  for (let index = open; index < source.length; index += 1) {
    if (source[index] === '{') depth += 1;
    if (source[index] === '}') depth -= 1;
    if (depth === 0) return source.slice(start, index + 1);
  }
  assert.fail(`${name} is complete`);
}

const manager = body('renderAppsManager');
const importer = body('renderCatalogImportEditor');

assert.ok(manager.includes("importCatalog.onclick = () => renderCatalogImportEditor(root)"));
assert.ok(importer.includes("chooser.accept = 'application/json,.json'"));
assert.ok(importer.includes('if (file.size > 1024 * 1024)'));
assert.ok(importer.includes('const bundle = JSON.parse(await file.text())'));
assert.ok(importer.includes("pluginOperation('apps.core', 'import_catalog', bundle)"));
assert.ok(importer.includes('Catalog bundles are limited to 1 MiB.'));
assert.ok(importer.includes("feedback.textContent = errorMessage(error, 'Catalog import was rejected.')"));
assert.ok(!importer.includes('innerHTML'));

assert.ok(appsModule.includes('pub struct CatalogImport'));
assert.ok(appsModule.includes('const MAX_CATALOG_IMPORT_ENTRIES: usize = 256'));
assert.ok(appsModule.includes('fn import_catalog(&self, bundle: CatalogImport)'));
assert.ok(appsModule.includes('self.insert_catalog_entries_if_absent(&bundle.entries, "Catalog import")?'));
assert.ok(appsModule.includes('ON CONFLICT(namespace,key) DO NOTHING'));
assert.ok(appsModule.includes('id: "import_catalog".into()'));

console.log('Reviewed app catalog import UI/API contract checks passed');
