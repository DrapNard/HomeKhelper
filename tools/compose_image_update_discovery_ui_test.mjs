#!/usr/bin/env node
// Regression checks for the catalog image update review and recovery flow.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const provider = readFileSync(new URL('../modules/docker-hub/src/lib.rs', import.meta.url), 'utf8');

function functionSource(name, nextName) {
  const start = app.indexOf(`function ${name}(`);
  const end = app.indexOf(`function ${nextName}(`, start + 1);
  assert.ok(start >= 0 && end > start, `${name} source exists`);
  return app.slice(start, app.lastIndexOf('\n', end));
}

const repositoryHelper = functionSource(
  'dockerHubRepositoryFromDigest',
  'readCatalogImageUpdateSnapshot',
);
const readRepository = vm.runInNewContext(`${repositoryHelper}; dockerHubRepositoryFromDigest`);
assert.equal(readRepository('nginx@sha256:' + 'a'.repeat(64)), 'library/nginx');
assert.equal(readRepository('docker.io/team/web@sha256:' + 'b'.repeat(64)), 'team/web');
assert.equal(
  readRepository('index.docker.io/library/redis@sha256:' + 'c'.repeat(64)),
  'library/redis',
);
assert.equal(readRepository('ghcr.io/team/web@sha256:' + 'd'.repeat(64)), null);
assert.equal(readRepository('attacker.example/team/web@sha256:' + 'e'.repeat(64)), null);
assert.equal(readRepository('nginx:latest'), null);

const snapshotMatchHelper = functionSource(
  'catalogImageUpdateSnapshotMatches',
  'renderCatalogImageUpdateEditor',
);
const stackNetworksHelper = functionSource('stackNetworkIds', 'parseStackNetworkField');
const snapshotsMatch = vm.runInNewContext(
  `${stackNetworksHelper}; ${snapshotMatchHelper}; catalogImageUpdateSnapshotMatches`,
);
const before = {
  catalogEntry: { id: 'media', package: { image: 'nginx@sha256:old' } },
  runtimeState: 'running',
  launcher: { id: 'media', url: 'https://media.test' },
  stacks: [{ id: 'stack', name: 'Media', runtime: 'docker', network: 'media', app_ids: ['media'] }],
  routes: [
    { id: 'route', app_id: 'media', hostname: 'media.test', mode: 'internal', upstream_port: 8080 },
  ],
};
const reordered = {
  ...before,
  stacks: [{ ...before.stacks[0], app_ids: ['media'] }],
  routes: [...before.routes].reverse(),
};
assert.equal(snapshotsMatch(before, reordered), true);
assert.equal(
  snapshotsMatch(before, { ...before, runtimeState: 'stopped' }),
  false,
  'must reject an app whose runtime state changed after preview',
);
assert.equal(
  snapshotsMatch(before, { ...before, routes: [{ ...before.routes[0], upstream_port: 9090 }] }),
  false,
  'must reject proxy edits made after preview',
);

const editor = functionSource(
  'renderCatalogImageUpdateEditor',
  'updateCatalogWorkloadWithRollback',
);
assert.ok(editor.includes("pluginOperation('docker-hub.store', 'tags'"));
assert.ok(editor.includes("pluginOperation('docker-hub.store', 'resolve'"));
assert.ok(editor.includes("pluginOperation(runtimePlugin, 'preflight_pull'"));
assert.ok(editor.includes("'preflight_create'"));
assert.ok(editor.includes("pluginOperation('apps.core', 'preflight_catalog'"));
assert.ok(editor.includes('catalogImageUpdatePreviewRows(entry, nextImage, snapshot)'));
assert.ok(editor.includes('catalogImageUpdateSnapshotMatches(previewSnapshot, currentSnapshot)'));
assert.ok(editor.includes('UPDATE APP ${entry.id}'));
assert.ok(editor.includes('updateCatalogWorkloadWithRollback(entry, previewEntry, runtimePlugin)'));
assert.ok(editor.includes('Inspect recovery state'));
assert.ok(editor.includes('catalogImageUpdateRecoveryMessage'));
assert.ok(!editor.includes('.innerHTML'));

const preview = functionSource(
  'catalogImageUpdatePreviewRows',
  'catalogImageUpdateRecoveryMessage',
);
for (const label of [
  'Stack membership',
  'Managed volumes retained',
  'Launcher preserved',
  'Proxy routes preserved',
]) {
  assert.ok(preview.includes(label), `preview includes ${label}`);
}

assert.ok(provider.includes('pub struct HubTag'));
assert.ok(provider.includes('async fn tags(&self, repository: &str)'));
assert.ok(provider.includes('id: "tags".into()'));
assert.ok(provider.includes('const TAGS_PAGE_SIZE: usize = 25'));
assert.ok(provider.includes('.append_pair("page_size", &TAGS_PAGE_SIZE.to_string())'));
assert.ok(provider.includes('fn tags_url(mut url: Url, repository: &str)'));
assert.ok(provider.includes('validate_tag(&tag.name)?'));

console.log('Compose image update discovery and recovery UI checks passed');
