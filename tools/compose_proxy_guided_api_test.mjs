#!/usr/bin/env node
// Focused, local UI/API fixture for guided Compose proxy publication.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const publishedPorts = source.slice(
  source.indexOf('function catalogPublishedPorts('),
  source.indexOf('async function applyCatalogProxyRoutePlan('),
);
const composeHelpers = source.slice(
  source.indexOf('async function updateCatalogWorkloadWithRollback('),
  source.indexOf('function renderComposeImportEditor('),
);
const runtimeIdentityHelpers = source.slice(
  source.indexOf('function parseRuntimeJsonRecords('),
  source.indexOf('async function removeRuntimeWorkloadWithCompensation('),
);
const managerField = source.slice(
  source.indexOf('function managerTextField('),
  source.indexOf('function shareEditor('),
);

class FakeElement {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.value = '';
    this.checked = false;
    this.hidden = false;
    this.required = false;
    this.textContent = '';
  }

  append(...children) {
    this.children.push(...children);
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  querySelectorAll(selector) {
    const result = [];
    const visit = (node) => {
      if (!node || typeof node !== 'object') return;
      if (node.tagName === selector) result.push(node);
      for (const child of node.children || []) visit(child);
    };
    visit(this);
    return result;
  }
}

const document = {
  createElement: (tagName) => new FakeElement(tagName),
  createTextNode: (textContent) => ({ textContent }),
};
const providers = ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'];
const context = vm.createContext({
  URL,
  document,
  visiblePluginIds: new Set(['vpn.reverse-proxy', ...providers]),
  errorMessage: (error, fallback) => error?.message || fallback,
  pluginOperation: async () => ({}),
  runtimePluginId: (runtime) => `containers.${runtime}`,
  parseRuntimeContainerNames: (result) => {
    const output = typeof result?.output === 'string' ? result.output : '[]';
    const records = JSON.parse(output);
    return records.flatMap((record) => {
      const names = record.Names ?? record.Name ?? record.name ?? record.names;
      return Array.isArray(names) ? names : typeof names === 'string' ? names.split(',') : [];
    });
  },
});
vm.runInContext(
  `${publishedPorts}\n${composeHelpers}\n${managerField}\n${runtimeIdentityHelpers}`,
  context,
);

function chooseThroughGuidedEditor(appId, providerId, exposure) {
  const item = {
    id: appId,
    next: {
      package: {
        deployment: {
          ports: [
            { host_port: 18080, container_port: 8080, protocol: 'tcp' },
            { host_port: 19090, container_port: 9090, protocol: 'tcp' },
            { host_port: 5353, container_port: 5353, protocol: 'udp' },
          ],
        },
      },
    },
  };
  const editor = context.renderComposeProxyFields(item);
  assert.ok(editor, 'guided editor exposes proxy choices for a TCP-published Compose service');
  const inputs = editor.fieldset.querySelectorAll('input');
  const selects = editor.fieldset.querySelectorAll('select');
  inputs[0].checked = true;
  inputs[1].value = 'web.example.test';
  inputs[2].value = '100.64.0.10';
  inputs[3].value = '0.0.0.0';
  inputs[4].value = '203.0.113.10';
  selects[0].value = '19090';
  selects[1].value = providerId;
  selects[2].value = exposure;
  const configuration = editor.read();
  const itemForRoutes = { id: appId, next: item.next };
  return {
    item: itemForRoutes,
    configuration,
    publications: context.composeProxyPublicationInputs(itemForRoutes, configuration),
  };
}

function createFailureFixture(providerId, publications) {
  const appId = publications[0].app_id;
  const entry = {
    manifest_version: 1,
    id: appId,
    name: 'Guided Compose service',
    runtime: 'docker',
    description: 'Fixture service',
    package: {
      format_version: 1,
      image: `registry.example/app@sha256:${'a'.repeat(64)}`,
      deployment: {
        ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
        volumes: [],
        networks: [],
      },
    },
  };
  const unrelatedRoute = {
    id: 'unrelated-manual-route',
    app_id: 'another-app',
    provider_id: providerId,
    hostname: 'manual.example.test',
    bind_address: '100.64.0.2',
    upstream_port: 9000,
    mode: 'vpn_only',
  };
  let routes = [unrelatedRoute];
  let exposures = [];
  let apps = [];
  let catalog = [];
  let containerPresent = false;
  let providerApplyCount = 0;
  let exposureApplyCount = 0;
  const events = [];
  const operation = async (plugin, name, input) => {
    events.push({ plugin, operation: name, input });
    if (plugin === 'apps.core') {
      if (name === 'upsert') apps.push(input);
      else if (name === 'upsert_catalog') catalog.push(input);
      else if (name === 'list') return [...apps];
      else if (name === 'list_catalog') return [...catalog];
      else if (name === 'remove') apps = apps.filter((app) => app.id !== input.id);
      else if (name === 'remove_catalog')
        catalog = catalog.filter((entry) => entry.id !== input.id);
      return {};
    }
    if (plugin === 'containers.docker') {
      if (name === 'list') {
        return {
          output: JSON.stringify(
            containerPresent ? [{ ID: 'b'.repeat(64), Names: [appId], State: 'running' }] : [],
          ),
        };
      }
      if (name === 'create') {
        containerPresent = true;
        return { output: 'b'.repeat(64) };
      }
      if (name === 'remove') containerPresent = false;
      return {};
    }
    if (plugin === 'vpn.reverse-proxy') {
      if (name === 'list') return [...routes];
      if (name === 'upsert') {
        const index = routes.findIndex((route) => route.id === input.id);
        if (index < 0) routes.push(input);
        else routes[index] = input;
        return input;
      }
      if (name === 'remove') routes = routes.filter((route) => route.id !== input.id);
      return {};
    }
    if (plugin === providerId && name === 'apply') {
      providerApplyCount += 1;
      if (providerApplyCount === 1) throw new Error(`injected ${providerId} apply failure`);
      return { applied: true };
    }
    if (plugin === 'network.external-exposure') {
      if (name === 'replace_compose_state') {
        // Compose now routes external publications through the coordinator. Model its provider
        // apply failure before publishing either the route or exposure intent.
        exposureApplyCount += 1;
        await operation(providerId, 'apply', {});
      } else if (name === 'upsert') exposures.push(input);
      else if (name === 'list') return [...exposures];
      else if (name === 'list_compose_recoveries') return { pending: false };
      else if (name === 'apply') {
        exposureApplyCount += 1;
        throw new Error(`injected ${providerId} apply failure`);
      } else if (name === 'disable' || name === 'remove') {
        exposures = exposures.filter((exposure) => exposure.id !== input.id);
      }
      return {};
    }
    return {};
  };
  context.pluginOperation = operation;
  return {
    entry,
    events,
    routes: () => routes,
    apps: () => apps,
    catalog: () => catalog,
    containerPresent: () => containerPresent,
    providerApplyCount: () => providerApplyCount,
    exposureApplyCount: () => exposureApplyCount,
    exposures: () => exposures,
    unrelatedRoute,
  };
}

for (const providerId of providers) {
  for (const exposure of ['vpn', 'external', 'both']) {
    const appId = `compose-${providerId.endsWith('caddy') ? 'caddy' : 'traefik'}-${exposure}`;
    const guided = chooseThroughGuidedEditor(appId, providerId, exposure);
    assert.ok(guided.configuration.enabled);
    assert.equal(guided.publications[0].provider_id, providerId);
    assert.equal(guided.publications[0].upstream_port, 19090);
    assert.equal(
      guided.publications.length,
      exposure === 'both' ? 2 : 1,
      `${providerId} ${exposure} selection yields the expected route count`,
    );
    const actualModes = [...guided.publications.map((route) => route.mode)].sort().join(',');
    const expectedModes = Array(guided.publications.length).fill('vpn_only').join(',');
    assert.equal(actualModes, expectedModes);
    assert.equal(
      guided.item.proxyExposurePlan.length,
      exposure === 'vpn' ? 0 : 1,
      `${exposure} selection creates the expected DNS/exposure intents`,
    );

    const fixture = createFailureFixture(providerId, guided.publications);
    const workload = { id: appId, next: fixture.entry };
    await assert.rejects(
      context.createComposeWorkload(
        workload,
        'containers.docker',
        'https://web.example.test',
        guided.publications,
        guided.item.proxyExposurePlan,
      ),
      new RegExp(`injected ${providerId.replaceAll('.', '\\.')} apply failure`),
      `${providerId} ${exposure} failure should trigger workload and route rollback`,
    );
    assert.deepEqual(
      JSON.parse(JSON.stringify(fixture.routes())),
      JSON.parse(JSON.stringify([fixture.unrelatedRoute])),
    );
    assert.deepEqual(fixture.apps(), []);
    assert.deepEqual(fixture.catalog(), []);
    assert.equal(fixture.containerPresent(), false);
    assert.deepEqual(fixture.exposures(), []);
    assert.equal(fixture.exposureApplyCount(), exposure === 'vpn' ? 0 : 1);
  }
}

context.visiblePluginIds.add('network.external-exposure');
const ipv6Item = {
  id: 'compose-ipv6-web',
  next: {
    package: {
      deployment: {
        ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
      },
    },
  },
};
const ipv6Editor = context.renderComposeProxyFields(ipv6Item);
const ipv6Inputs = ipv6Editor.fieldset.querySelectorAll('input');
const ipv6Selects = ipv6Editor.fieldset.querySelectorAll('select');
ipv6Inputs[0].checked = true;
ipv6Inputs[1].value = 'web.example.test';
ipv6Inputs[2].value = 'fd00::10';
ipv6Inputs[4].value = '2606:4700::20';
ipv6Inputs[4].oninput();
ipv6Selects[0].value = '18080';
ipv6Selects[1].value = providers[0];
ipv6Selects[2].value = 'external';
ipv6Selects[2].onchange();
assert.equal(ipv6Editor.fieldset.querySelectorAll('label')[5].hidden, false);
assert.equal(ipv6Inputs[2].required, true);
ipv6Selects[2].value = 'both';
ipv6Selects[2].onchange();
const ipv6ItemForRoutes = { id: ipv6Item.id, next: ipv6Item.next };
const ipv6Publications = context.composeProxyPublicationInputs(
  ipv6ItemForRoutes,
  ipv6Editor.read(),
);
assert.equal(
  ipv6Editor.fieldset.querySelectorAll('label')[6].hidden,
  true,
  'the IPv4-only listener field is hidden for a direct IPv6 exposure',
);
assert.equal(ipv6Publications[0].bind_address, 'fd00::10');
assert.equal(ipv6Publications[1].bind_address, '2606:4700::20');
assert.deepEqual(
  JSON.parse(JSON.stringify(ipv6ItemForRoutes.proxyExposurePlan[0])),
  {
    id: 'compose-ipv6-web-external',
    publication_id: 'compose-ipv6-web-external',
    hostname: 'web.example.test',
    public_address: '2606:4700::20',
    proxy_address: '2606:4700::20',
    vpn_bind_address: 'fd00::10',
    external_port: 443,
    proxy_port: 443,
    protocol: 'tcp',
  },
  'IPv6 exposure binds the exact public address and retains a private/VPN fallback',
);
assert.throws(
  () =>
    context.composeProxyPublicationInputs(
      { id: ipv6Item.id, next: ipv6Item.next },
      { ...ipv6Editor.read(), vpnBind: '', exposure: 'external' },
    ),
  /VPN address for the IPv6 fallback/,
  'external IPv6 requires a fallback address even without a separate VPN route',
);
context.visiblePluginIds.delete('network.external-exposure');

const vpnOnlyEditor = context.renderComposeProxyFields({
  id: 'compose-without-exposure-provider',
  next: {
    package: {
      deployment: {
        ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
      },
    },
  },
});
assert.deepEqual(
  [...vpnOnlyEditor.fieldset.querySelectorAll('select')[2].children].map((option) => option.value),
  ['vpn'],
  'external choices are hidden until the external exposure provider is available',
);

const invalidPortItem = {
  id: 'compose-invalid-port',
  next: {
    package: {
      deployment: {
        ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
      },
    },
  },
};
assert.throws(
  () =>
    context.composeProxyPublicationInputs(invalidPortItem, {
      enabled: true,
      upstreamPort: 19090,
      providerId: providers[0],
      exposure: 'vpn',
      hostname: 'web.example.test',
      vpnBind: '100.64.0.10',
    }),
  /unambiguous published TCP port/,
  'a stale selected port is rejected instead of publishing the wrong service port',
);

console.log(
  'Compose proxy guided/API fixture: Caddy and Traefik VPN, external HTTPS, both, and rollback passed.',
);
