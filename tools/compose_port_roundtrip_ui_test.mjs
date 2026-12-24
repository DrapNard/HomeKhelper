#!/usr/bin/env node
// Verify the installed-stack exporter preserves private and UDP Compose port declarations.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('function buildInstalledStackComposeDocument(');
const end = source.indexOf('\nfunction stackWorkloadRuntimeStatus(', start);
assert.ok(start >= 0 && end > start, 'installed Compose serializer exists');
const context = vm.createContext({});
vm.runInContext(source.slice(start, end), context);
const createInputStart = source.indexOf('function catalogWorkloadCreateInput(');
const createInputEnd = source.indexOf('\nfunction composeReconciliationEntry(', createInputStart);
assert.ok(createInputStart >= 0 && createInputEnd > createInputStart);
vm.runInContext(source.slice(createInputStart, createInputEnd), context);
const mergeStart = source.indexOf('function composeReconciliationEntry(');
const mergeEnd = source.indexOf('\nfunction composeProxyPublicationInputs(', mergeStart);
assert.ok(mergeStart >= 0 && mergeEnd > mergeStart);
vm.runInContext(source.slice(mergeStart, mergeEnd), context);

const stack = {
  id: 'dns',
  name: 'DNS',
  runtime: 'podman',
  network: 'dns-private',
  app_ids: ['dns-server'],
};
const catalog = [
  {
    id: 'dns-server',
    runtime: 'podman',
    package: {
      image: `registry.example/dns@sha256:${'a'.repeat(64)}`,
      deployment: {
        networks: [{ name: 'dns-private' }],
        ports: [
          { host_port: null, container_port: 8053, protocol: 'tcp' },
          { host_port: null, container_port: 53, protocol: 'udp' },
          { host_port: 5353, container_port: 53, protocol: 'udp' },
        ],
        volumes: [],
      },
    },
  },
];

const document = JSON.parse(context.buildInstalledStackComposeDocument(stack, catalog));
assert.deepEqual(Array.from(document.services.server.ports), ['5353:53/udp']);
assert.deepEqual(Array.from(document.services.server.expose), ['8053', '53/udp']);
const createInput = context.catalogWorkloadCreateInput(catalog[0], catalog[0].package.image);
assert.deepEqual(
  JSON.parse(JSON.stringify(createInput.ports)),
  [{ host_port: 5353, container_port: 53, protocol: 'udp' }],
  'private TCP/UDP declarations remain catalog metadata and are not accidentally host-published',
);

const previousEntry = {
  ...catalog[0],
  package: {
    ...catalog[0].package,
    deployment: {
      ...catalog[0].package.deployment,
      volumes: [
        {
          name: 'dns-state',
          mount_path: '/var/lib/dns',
          storage_root: 'fast-btrfs',
          btrfs_compression: 'zstd',
        },
      ],
    },
  },
};
const desiredEntry = {
  ...catalog[0],
  package: {
    ...catalog[0].package,
    deployment: { ...catalog[0].package.deployment, volumes: [] },
  },
};
const reconciled = context.composeReconciliationEntry(previousEntry, desiredEntry, []);
assert.deepEqual(
  JSON.parse(JSON.stringify(reconciled.package.deployment.volumes)),
  JSON.parse(JSON.stringify(previousEntry.package.deployment.volumes)),
  'omitting a managed Compose mount retains its volume and data policy',
);

const route = {
  id: 'dns-server-vpn',
  app_id: 'dns-server',
  provider_id: 'vpn.reverse-proxy.caddy',
  hostname: 'dns.example.test',
  bind_address: '100.64.0.10',
  upstream_port: 18080,
  mode: 'vpn_only',
};
context.visiblePluginIds = new Set(['vpn.reverse-proxy', 'vpn.reverse-proxy.caddy']);
context.pluginOperation = async (plugin, operation, input) => {
  assert.equal(plugin, 'vpn.reverse-proxy');
  if (operation === 'list') return [route];
  if (operation === 'preflight_replace_if_unchanged') {
    assert.deepEqual(JSON.parse(JSON.stringify(input.expected)), route);
    assert.equal(input.next.upstream_port, 19090);
    return { ready: true };
  }
  throw new Error(`Unexpected proxy operation ${operation}`);
};
const proxyStart = source.indexOf('async function planCatalogProxyRouteSync(');
const proxyEnd = source.indexOf('\nasync function applyCatalogProxyRoutePlan(', proxyStart);
assert.ok(proxyStart >= 0 && proxyEnd > proxyStart);
vm.runInContext(source.slice(proxyStart, proxyEnd), context);
const routePlan = await context.planCatalogProxyRouteSync(
  'dns-server',
  { ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }] },
  { ports: [{ host_port: 19090, container_port: 8080, protocol: 'tcp' }] },
);
assert.equal(routePlan.length, 1);
assert.equal(routePlan[0].next.upstream_port, 19090);

console.log('Compose private TCP/UDP port serializer test passed.');
