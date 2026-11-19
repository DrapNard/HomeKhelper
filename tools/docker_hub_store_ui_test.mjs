#!/usr/bin/env node
// Guard the Docker Hub discovery flow's safety and accessible feedback contract.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const provider = readFileSync(new URL('../modules/docker-hub/src/lib.rs', import.meta.url), 'utf8');
const body = (name) => {
  const start = app.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} exists`);
  const open = app.indexOf('{', start);
  let depth = 0;
  for (let index = open; index < app.length; index += 1) {
    if (app[index] === '{') depth += 1;
    if (app[index] === '}') depth -= 1;
    if (depth === 0) return app.slice(start, index + 1);
  }
  assert.fail(`${name} is complete`);
};

const discovery = body('renderDockerHubDiscovery');
const runtimeOptionsSource = body('dockerHubRuntimeOptions');
const deployment = body('renderCatalogDeploymentEditor');
const apps = body('renderAppsManager');
const evaluateRuntimeOptions = new Function(
  'installedPluginIds',
  'runtimePluginId',
  `${runtimeOptionsSource}; return dockerHubRuntimeOptions(installedPluginIds);`,
);
assert.deepEqual(
  evaluateRuntimeOptions(new Set(['containers.podman']), (runtime) => `containers.${runtime}`),
  [['podman', 'Podman']],
);
assert.deepEqual(evaluateRuntimeOptions(new Set(), (runtime) => `containers.${runtime}`), []);
assert.ok(apps.includes("visiblePluginIds?.has('docker-hub.store')"));
assert.ok(discovery.includes("pluginOperation('docker-hub.store', 'search'"));
assert.ok(discovery.includes('media server, postgres, nginx…'));
assert.ok(discovery.includes('query.maxLength = 100'));
assert.ok(discovery.includes("pluginOperation('docker-hub.store', 'resolve'"));
assert.ok(discovery.includes('let searchRequestId = 0;'));
assert.ok(discovery.includes('const requestId = ++searchRequestId;'));
assert.ok(discovery.includes('if (requestId !== searchRequestId) return;'));
assert.ok(discovery.includes('query.disabled = true;'));
assert.ok(discovery.includes("tagInput.addEventListener('input'"));
assert.ok(discovery.includes('let resolveRequestId = 0;'));
assert.ok(discovery.includes('repository !== selectedRepository'));
assert.ok(discovery.includes('tag !== tagInput.value.trim()'));
assert.ok(discovery.includes("resolvedImage = '';"));
assert.ok(discovery.includes("pluginOperation('apps.core', 'preflight_catalog'"));
assert.ok(discovery.includes("pluginOperation('apps.core', 'upsert_catalog'"));
assert.ok(discovery.includes('dockerHubRuntimeOptions(visiblePluginIds)'));
assert.ok(discovery.includes("ui.selectField('Container runtime', 'runtime', runtimeOptions"));
assert.ok(discovery.includes("runtimeSelect.disabled = true"));
assert.ok(discovery.includes('if (!runtimeAvailable || !runtime)'));
assert.ok(discovery.includes('Install and enable Docker or Podman before adding this image'));
assert.ok(!discovery.includes("availableRuntimes.length ? availableRuntimes : ['docker', 'podman']"));
assert.ok(discovery.indexOf('preflight_catalog') < discovery.indexOf('upsert_catalog'));
assert.ok(discovery.includes('/^.+@sha256:[a-fA-F0-9]{64}$/'));
assert.ok(discovery.includes('window.confirm('));
assert.ok(discovery.includes("setAttribute('role', 'status')"));
assert.ok(
  discovery.includes('element.textContent') || discovery.includes('repository.textContent'),
);
assert.ok(!discovery.includes('.innerHTML'));
assert.ok(deployment.includes("pluginOperation('apps.core', 'preflight_workload'"));
assert.ok(deployment.indexOf('preflight_workload') < deployment.indexOf("'pull_image'"));
assert.ok(deployment.indexOf('window.confirm(') < deployment.indexOf("'pull_image'"));
assert.ok(deployment.includes('const devices = deployment.devices || [];'));
assert.ok(deployment.includes('        devices,'));
assert.ok(provider.includes('https://hub.docker.com/v2/search/repositories/'));
assert.ok(provider.includes('https://registry-1.docker.io'));
assert.ok(provider.includes('redirect(reqwest::redirect::Policy::none())'));
assert.ok(provider.includes('MAX_RESPONSE'));
assert.ok(provider.includes('SEARCH_PAGE_SIZE: usize = 25'));
assert.ok(provider.includes('.append_pair("page_size"'));
assert.ok(provider.includes('fn search_url(mut url: Url, query: &str)'));
assert.ok(provider.includes('fn search_url_is_fixed_and_limits_pagination'));
assert.ok(provider.includes('repo_name'));
assert.ok(!provider.includes('request(query)'));
assert.ok(provider.includes('FakeHub'));
console.log('Docker Hub store UI/API contract checks passed');
