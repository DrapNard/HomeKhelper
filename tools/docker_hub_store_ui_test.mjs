#!/usr/bin/env node
// Guard the Docker Hub discovery flow's safety and accessible feedback contract.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const style = readFileSync(new URL('../web/style.css', import.meta.url), 'utf8');
const provider =
  readFileSync(new URL('../modules/docker-hub/src/lib.rs', import.meta.url), 'utf8') +
  '\n' +
  readFileSync(new URL('../modules/docker-hub/src/tests.rs', import.meta.url), 'utf8');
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

class ElementStub {
  constructor(tagName = 'div') {
    this.tagName = tagName;
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.classList = { add() {}, remove() {}, toggle() {} };
    this.hidden = false;
    this.value = '';
    this.disabled = false;
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  addEventListener(name, handler) {
    this.listeners ||= {};
    this.listeners[name] = handler;
  }

  querySelector(selector) {
    const tagName = selector.toLowerCase();
    return this.querySelectorAll(selector)[0] || null;
  }

  querySelectorAll(selector) {
    const tagName = selector.toLowerCase();
    const found = [];
    const visit = (element) => {
      for (const child of element.children) {
        if (child.tagName === tagName) found.push(child);
        visit(child);
      }
    };
    visit(this);
    return found;
  }

  checkValidity() {
    return true;
  }

  reportValidity() {}

  focus() {}
}

function createDiscoveryHarness({ installedPluginIds, denyPreflight = false }) {
  const requests = [];
  const toasts = [];
  const root = new ElementStub('main');
  const context = vm.createContext({
    document: { createElement: (tagName) => new ElementStub(tagName) },
    structuredClone,
    crypto: { randomUUID: () => 'docker-hub-test-id' },
    queueMicrotask: () => {},
    visiblePluginIds: installedPluginIds,
    runtimePluginId: (runtime) => `containers.${runtime}`,
    managerTextField: (_label, name, value) => {
      const wrapper = new ElementStub('label');
      const input = new ElementStub('input');
      input.name = name;
      input.value = value;
      wrapper.append(input);
      return wrapper;
    },
    ui: {
      button: (label) => {
        const button = new ElementStub('button');
        button.textContent = label;
        return button;
      },
      selectField: (_label, name, options, config) => {
        const wrapper = new ElementStub('label');
        const select = new ElementStub('select');
        select.name = name;
        select.value = config.value;
        select.options = options;
        wrapper.append(select);
        return wrapper;
      },
    },
    FormData: class {
      constructor(form) {
        this.form = form;
      }

      get(name) {
        return (
          this.form.querySelectorAll('select').find((item) => item.name === name)?.value || null
        );
      }
    },
    window: { confirm: () => true },
    pluginOperation: async (plugin, operation, input) => {
      requests.push([plugin, operation, input]);
      if (denyPreflight && operation === 'preflight_catalog') {
        throw Object.assign(new Error('Catalog permission denied.'), { status: 403 });
      }
      if (operation === 'search') {
        return [
          {
            repository: 'library/nginx',
            description: 'Official web server image',
            official: true,
            stars: 100,
          },
        ];
      }
      if (operation === 'resolve') {
        return { image: `library/nginx@sha256:${'a'.repeat(64)}` };
      }
      if (operation === 'tags') {
        return [
          { name: 'stable', last_updated: '2026-11-17T10:00:00Z' },
          { name: 'latest', last_updated: null },
        ];
      }
      if (operation === 'list_catalog') return [];
      if (operation === 'preflight_catalog') return { authorized: true, id: input.id };
      if (operation === 'upsert_catalog') return input;
      throw new Error(`Unexpected operation ${plugin}.${operation}`);
    },
    errorMessage: (error) => error.message,
    toast: (message) => toasts.push(message),
    renderAppsManager: async () => {},
    refresh: async () => {},
  });

  vm.runInContext(
    `${body('dockerHubRuntimeOptions')}\n${body('renderDockerHubDiscovery')}\nthis.render = renderDockerHubDiscovery;`,
    context,
  );
  const section = context.render(root);
  const [searchForm, selectedForm] = section.querySelectorAll('form');
  const input = (form, name) => form.querySelectorAll('input').find((item) => item.name === name);
  const button = (form, label) =>
    form.querySelectorAll('button').find((item) => item.textContent === label);

  return { requests, toasts, section, searchForm, selectedForm, input, button };
}

async function exerciseCatalogFlow({
  denyPreflight = false,
  runtimeInstalled = true,
  requestedRuntime = 'podman',
  searchFeatured = false,
} = {}) {
  const ids = new Set(['docker-hub.store', 'apps.core']);
  if (runtimeInstalled) {
    ids.add('containers.podman');
    if (requestedRuntime === 'docker') ids.add('containers.docker');
  }
  const harness = createDiscoveryHarness({ installedPluginIds: ids, denyPreflight });
  const { requests, toasts, section, searchForm, selectedForm, input, button } = harness;
  const query = input(searchForm, 'query');
  query.value = 'nginx';
  if (!searchFeatured) query.listeners.input();
  await searchForm.onsubmit({ preventDefault() {} });
  const choose = section.querySelectorAll('button').find((item) => item.textContent === 'View app');
  assert.ok(choose, 'search results provide a repository choice');
  choose.onclick();
  assert.equal(
    searchForm.hidden,
    true,
    'image configuration replaces the catalog results in place',
  );
  assert.equal(
    selectedForm.hidden,
    false,
    'the selected image editor stays in the catalog surface',
  );

  await button(selectedForm, 'Load available tags').onclick();
  const tagList = selectedForm.querySelectorAll('datalist')[0];
  assert.deepEqual(
    tagList.children.map((option) => option.value),
    ['stable', 'latest'],
    'selected repository exposes bounded tags as safe datalist options',
  );
  const tagInput = input(selectedForm, 'tag');
  assert.equal(tagInput.attributes.list, tagList.id);
  assert.equal(
    selectedForm
      .querySelectorAll('p')
      .find((item) => item.className?.includes('docker-hub-pin-result'))?.hidden,
    true,
    'empty digest feedback stays hidden before resolving a tag',
  );
  tagInput.value = 'stable';
  tagInput.listeners.input();
  selectedForm.querySelectorAll('select')[0].value = requestedRuntime;

  await button(selectedForm, 'Resolve immutable digest').onclick();
  const save = button(selectedForm, 'Add to catalog');
  assert.ok(save, 'selected repository exposes catalog save action');
  if (!runtimeInstalled) {
    assert.equal(
      save.disabled,
      true,
      'catalog save is disabled until Docker or Podman is installed',
    );
    return { requests, toasts, selectedForm };
  }

  assert.equal(save.disabled, false, 'resolved immutable image enables catalog save');
  await selectedForm.onsubmit({ preventDefault() {} });
  return { requests, toasts, selectedForm };
}

async function exerciseContainerDeployment({
  denyPreflight = false,
  runtime = 'podman',
  createStack = false,
  joinStack = false,
} = {}) {
  const requests = [];
  const toasts = [];
  const root = new ElementStub('main');
  const entry = {
    id: 'library-nginx',
    name: 'nginx',
    runtime,
    package: {
      format_version: 1,
      image: `library/nginx@sha256:${'a'.repeat(64)}`,
    },
  };
  const context = vm.createContext({
    document: { createElement: (tagName) => new ElementStub(tagName) },
    structuredClone,
    currentSubject: null,
    visiblePluginIds: new Set(),
    runtimePluginId: (runtime) => `containers.${runtime}`,
    runtimeOperations: new Map(),
    runtimeSupports: () => true,
    runtimeNameForDeployment: (deployment) =>
      typeof deployment?.runtime_name === 'string' ? deployment.runtime_name : null,
    runtimeTargetInput: (id, runtimeName = null) => ({
      id,
      ...(runtimeName ? { runtime_name: runtimeName } : {}),
    }),
    composeDependencyDefinitions: () => [],
    renderCatalogComposeControls: () => null,
    reconcileStackMembership: async (stack) => {
      requests.push(['apps.core', 'upsert_stack', stack]);
    },
    applyCatalogDeploymentProxy: async () => {},
    managerTextField: (_label, name, value) => {
      const wrapper = new ElementStub('label');
      const input = new ElementStub('input');
      input.name = name;
      input.value = value;
      wrapper.append(input);
      return wrapper;
    },
    applyAppsFormPrimitives() {},
    FormData: class {
      constructor(form) {
        this.values = form.values;
      }

      get(name) {
        return this.values?.[name] ?? null;
      }
    },
    window: { confirm: () => true },
    pluginOperation: async (plugin, operation, input) => {
      requests.push([plugin, operation, input]);
      if (denyPreflight && operation === 'preflight_workload') {
        throw Object.assign(new Error('Workload permission denied.'), { status: 403 });
      }
      return { ok: true };
    },
    errorMessage: (error) => error.message,
    toast: (message) => toasts.push(message),
    renderAppsManager: async () => {},
    refresh: async () => {},
  });
  vm.runInContext(
    `async ${body('preflightCatalogWorkload')}\n${body('renderCatalogDeploymentEditor')}\nthis.render = renderCatalogDeploymentEditor;`,
    context,
  );
  const stacks = joinStack
    ? [
        {
          manifest_version: 1,
          id: 'media',
          name: 'Media',
          runtime,
          app_ids: ['plex'],
          networks: ['media-private'],
          enabled: true,
        },
      ]
    : [];
  context.render(root, entry, [], [], stacks, []);
  const form = root.querySelectorAll('form')[0];
  form.values = { url: 'http://nginx.test', embed_url: '' };
  if (createStack || joinStack) {
    const stackSelect = form
      .querySelectorAll('select')
      .find((select) => select.name === 'stack_id');
    assert.ok(stackSelect, 'the deployment form contains a stack selector');
    stackSelect.value = joinStack ? 'media' : '__new__';
  }
  await form.onsubmit({ preventDefault() {} });
  return { requests, toasts, form };
}

const discovery = body('renderDockerHubDiscovery');
const selectView = body('selectView');
const runtimeOptionsSource = body('dockerHubRuntimeOptions');
const deployment = body('renderCatalogDeploymentEditor');
const workloadPreflight = body('preflightCatalogWorkload');
const apps = body('renderAppsManager');
const proxyPlan = body('catalogDeploymentProxyPlan');
assert.ok(
  deployment.includes('Stack and network') &&
    deployment.includes('Create a new stack for this app') &&
    deployment.includes('attach this app to its stack networks'),
  'catalog deployment must offer real existing/new stack membership with runtime capability checks',
);
assert.ok(
  deployment.includes('publicDnsZone') &&
    deployment.includes('Configured public DNS zone') &&
    proxyPlan.includes('inside the configured DNS zone'),
  'application exposure must use the configured DNS zone and reject hostnames outside it',
);
const evaluateRuntimeOptions = new Function(
  'installedPluginIds',
  'runtimePluginId',
  `${runtimeOptionsSource}; return dockerHubRuntimeOptions(installedPluginIds);`,
);
assert.deepEqual(
  evaluateRuntimeOptions(new Set(['containers.podman']), (runtime) => `containers.${runtime}`),
  [['podman', 'Podman']],
);
assert.deepEqual(
  evaluateRuntimeOptions(new Set(), (runtime) => `containers.${runtime}`),
  [],
);
assert.deepEqual(
  evaluateRuntimeOptions(
    new Set(['containers.docker', 'containers.podman']),
    (runtime) => `containers.${runtime}`,
  ),
  [
    ['docker', 'Docker'],
    ['podman', 'Podman'],
  ],
  'the catalog flow exposes only installed Docker and Podman adapters',
);
assert.ok(apps.includes("state.visiblePluginIds?.has('docker-hub.store')"));
assert.ok(
  selectView.includes("id === 'apps' && state.visiblePluginIds === null") &&
    selectView.includes('pluginVisibilityReady.then'),
  'opening Apps waits for the installed-plugin inventory before rendering conditional tools',
);
assert.ok(discovery.includes("pluginOperation('docker-hub.store', 'search'"));
assert.ok(discovery.includes('apps, images, or publishers…'));
assert.ok(discovery.includes("['Home automation', 'homeassistant']"));
assert.ok(discovery.includes("['Photos', 'immich']"));
assert.ok(discovery.includes('selected.hidden = false;'));
assert.ok(discovery.includes('form.hidden = true;'));
assert.ok(discovery.includes("backToResults.textContent = 'Back to catalog';"));
assert.ok(
  style.includes('.docker-hub-discovery .manager-form.docker-hub-selection {'),
  'the image editor has a specific responsive layout instead of inheriting the search form grid',
);
assert.ok(
  style.includes('.docker-hub-selection [hidden] {\n  display: none !important;'),
  'empty status messages stay hidden inside the image editor',
);
assert.ok(apps.includes("['published', 'Published services']"));
assert.ok(apps.includes("renderPluginCategoryWorkspace('apps', 'published', publishedView)"));
assert.ok(app.includes("if (workspace === 'apps' && declaredId === 'published') continue;"));
assert.ok(style.includes('.workspace-sections[hidden] {\n  display: none;\n}'));
assert.ok(discovery.includes('query.maxLength = 100'));
assert.ok(discovery.includes("pluginOperation('docker-hub.store', 'resolve'"));
assert.ok(discovery.includes("pluginOperation('docker-hub.store', 'tags'"));
assert.ok(discovery.includes("setAttribute('list', tagList.id)"));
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
assert.ok(discovery.includes('dockerHubRuntimeOptions(state.visiblePluginIds)'));
assert.ok(discovery.includes("ui.selectField('Container runtime', 'runtime', runtimeOptions"));
assert.ok(discovery.includes('runtimeSelect.disabled = true'));
assert.ok(discovery.includes('if (!runtimeAvailable || !runtime)'));
assert.ok(discovery.includes('Install and enable Docker or Podman before adding this image'));
assert.ok(
  !discovery.includes("availableRuntimes.length ? availableRuntimes : ['docker', 'podman']"),
);
assert.ok(discovery.indexOf('preflight_catalog') < discovery.indexOf('upsert_catalog'));
assert.ok(discovery.includes('/^.+@sha256:[a-fA-F0-9]{64}$/'));
assert.ok(discovery.includes('window.confirm('));
assert.ok(discovery.includes("setAttribute('role', 'status')"));
assert.ok(
  discovery.includes('element.textContent') || discovery.includes('repository.textContent'),
);
assert.ok(!discovery.includes('.innerHTML'));
assert.ok(workloadPreflight.includes("invoke('apps.core', 'preflight_workload'"));
assert.ok(
  workloadPreflight.indexOf("'preflight_pull'") < workloadPreflight.indexOf("'preflight_create'"),
);
assert.ok(
  workloadPreflight.indexOf("'preflight_create'") <
    workloadPreflight.indexOf("'preflight_network'"),
);
assert.ok(
  deployment.includes('await preflightCatalogWorkload(configuredEntry, createInput);'),
  'deployment preflight runs against the locally configured image definition',
);
assert.ok(
  deployment.indexOf('await preflightCatalogWorkload(configuredEntry, createInput);') <
    deployment.indexOf('window.confirm('),
);
assert.ok(deployment.includes('let devices = deployment.devices || [];'));
assert.match(deployment, /const createInput = \{[\s\S]*?\n\s+devices,\n\s+command:/);
assert.ok(provider.includes('https://hub.docker.com/v2/search/repositories/'));
assert.ok(provider.includes('https://registry-1.docker.io'));
assert.ok(provider.includes('redirect(reqwest::redirect::Policy::none())'));
assert.ok(provider.includes('MAX_RESPONSE'));
assert.ok(provider.includes('SEARCH_PAGE_SIZE: usize = 100'));
assert.ok(provider.includes('SEARCH_RESULT_LIMIT: usize = 25'));
assert.ok(provider.includes('fn search_relevance('));
assert.ok(provider.includes('.append_pair("page_size"'));
assert.ok(provider.includes('fn search_url(mut url: Url, query: &str)'));
assert.ok(provider.includes('fn search_url_is_fixed_and_limits_pagination'));
assert.ok(provider.includes('repo_name'));
assert.ok(!provider.includes('request(query)'));
assert.ok(provider.includes('FakeHub'));

const successfulFlow = await exerciseCatalogFlow();
assert.deepEqual(
  successfulFlow.requests.map(([plugin, operation]) => `${plugin}.${operation}`),
  [
    'docker-hub.store.search',
    'docker-hub.store.tags',
    'docker-hub.store.resolve',
    'apps.core.list_catalog',
    'apps.core.preflight_catalog',
    'apps.core.upsert_catalog',
  ],
  'catalog preflight must precede the persistent update',
);
assert.equal(successfulFlow.requests.at(-1)[2].runtime, 'podman');
assert.equal(
  successfulFlow.requests.find(([, operation]) => operation === 'resolve')[2].tag,
  'stable',
  'the selected recent tag is the exact tag resolved to an immutable digest',
);
assert.equal(
  successfulFlow.requests.at(-1)[2].package.image,
  `library/nginx@sha256:${'a'.repeat(64)}`,
);
assert.equal(successfulFlow.requests.at(-1)[2].id, 'library-nginx');
assert.deepEqual(successfulFlow.toasts, [
  'Added to My apps. Review its settings, then choose Install.',
]);

const featuredFlow = await exerciseCatalogFlow({ searchFeatured: true });
assert.deepEqual(
  featuredFlow.requests.slice(0, 8).map(([plugin, operation]) => `${plugin}.${operation}`),
  Array(8).fill('docker-hub.store.search'),
  'featured recommendations are assembled from fresh Docker Hub searches for known home-server apps',
);
assert.equal(
  featuredFlow.requests.filter(([, operation]) => operation === 'search').length,
  8,
  'featured recommendations refresh their metadata from Docker Hub on demand',
);

const deniedFlow = await exerciseCatalogFlow({ denyPreflight: true });
assert.deepEqual(
  deniedFlow.requests.map(([, operation]) => operation),
  ['search', 'tags', 'resolve', 'list_catalog', 'preflight_catalog'],
  'denied catalog ACL must prevent the persistent update',
);
assert.equal(
  deniedFlow.selectedForm
    .querySelectorAll('button')
    .find((item) => item.textContent === 'Add to catalog').disabled,
  false,
);

const noRuntimeFlow = await exerciseCatalogFlow({ runtimeInstalled: false });
assert.deepEqual(
  noRuntimeFlow.requests.map(([, operation]) => operation),
  ['search', 'tags', 'resolve'],
  'catalog mutation must not be available without an installed container runtime',
);

const dockerCatalogFlow = await exerciseCatalogFlow({ requestedRuntime: 'docker' });
assert.equal(dockerCatalogFlow.requests.at(-1)[2].runtime, 'docker');

const podmanDeployment = await exerciseContainerDeployment();
assert.deepEqual(
  podmanDeployment.requests.map(([plugin, operation]) => `${plugin}.${operation}`),
  [
    'apps.core.preflight_workload',
    'containers.podman.preflight_pull',
    'containers.podman.preflight_create',
    'containers.podman.pull_image',
    'containers.podman.create',
    'apps.core.upsert',
    'containers.podman.start',
  ],
  'Podman deployment must authorize before pulling and persist the launcher before start',
);
assert.equal(
  podmanDeployment.requests[3][2].image,
  `library/nginx@sha256:${'a'.repeat(64)}`,
  'the exact immutable image saved from Docker Hub must reach Podman',
);
const stackedDeployment = await exerciseContainerDeployment({ createStack: true });
const stackWrite = stackedDeployment.requests.find(([, operation]) => operation === 'upsert_stack');
assert.ok(stackWrite, 'installing into a new stack persists stack membership');
assert.deepEqual(Array.from(stackWrite[2].app_ids), ['library-nginx']);
assert.deepEqual(Array.from(stackWrite[2].networks), ['library-nginx-private']);
const joinedStackDeployment = await exerciseContainerDeployment({ joinStack: true });
const joinedStackWrite = joinedStackDeployment.requests.find(
  ([, operation]) => operation === 'upsert_stack',
);
assert.deepEqual(Array.from(joinedStackWrite[2].networks), ['media-private']);
assert.equal(podmanDeployment.requests[4][2].id, 'library-nginx');
assert.equal(podmanDeployment.requests[5][2].url, 'http://nginx.test');
assert.deepEqual(podmanDeployment.toasts, ['Workload deployed and started']);

const dockerDeployment = await exerciseContainerDeployment({ runtime: 'docker' });
assert.deepEqual(
  dockerDeployment.requests.map(([plugin, operation]) => `${plugin}.${operation}`),
  [
    'apps.core.preflight_workload',
    'containers.docker.preflight_pull',
    'containers.docker.preflight_create',
    'containers.docker.pull_image',
    'containers.docker.create',
    'apps.core.upsert',
    'containers.docker.start',
  ],
  'the same immutable catalog image can deploy through the selected Docker adapter',
);

const deniedDeployment = await exerciseContainerDeployment({ denyPreflight: true });
assert.deepEqual(
  deniedDeployment.requests.map(([, operation]) => operation),
  ['preflight_workload'],
  'workload ACL denial must prevent image pull, create, launcher mutation, and start',
);

let resolveReadiness;
const readiness = new Promise((resolve) => {
  resolveReadiness = resolve;
});
const appsRenderCalls = [];
const page = new ElementStub('section');
page.classList.remove = () => {};
page.replaceChildren = (...children) => {
  page.children = children;
};
const dashboard = { hidden: false };
const title = {};
const kicker = {};
const main = { classList: { toggle() {} } };
const context = vm.createContext({
  activeView: 'home',
  activeWorkspaceSection: { files: 'file', apps: 'apps', management: 'overview' },
  fileTabStates: new Map(),
  visiblePluginIds: null,
  pluginVisibilityReady: readiness,
  document: {
    createElement: (tagName) => new ElementStub(tagName),
    querySelector(selector) {
      return {
        '#page-title': title,
        '#page-kicker': kicker,
        '#main-content': main,
        '#dashboard-content': dashboard,
        '#plugin-page': page,
      }[selector];
    },
  },
  stopRemovableBackupEventStream() {},
  openWorkspaceTab() {},
  renderWorkspaceSections() {},
  renderNav() {},
  renderAppsManager: async (root) => appsRenderCalls.push(root),
  renderPluginError() {
    assert.fail('Apps workspace should not error while plugin visibility finishes loading');
  },
});
vm.runInContext(`${selectView}\nthis.selectWorkspace = selectView;`, context);
context.selectWorkspace('apps', 'Apps');
assert.equal(dashboard.hidden, true);
assert.equal(page.hidden, false);
assert.equal(appsRenderCalls.length, 0, 'Apps waits for the plugin inventory');
context.visiblePluginIds = new Set(['apps.core', 'docker-hub.store', 'containers.podman']);
resolveReadiness();
await new Promise((resolve) => setImmediate(resolve));
assert.deepEqual(appsRenderCalls, [page], 'Apps renders as soon as plugin visibility is ready');
console.log('Docker Hub store UI/API contract checks passed');
