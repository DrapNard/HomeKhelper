#!/usr/bin/env node
// Verify stack lifecycle order and the no-mutation preflight for invalid dependency metadata.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function runStackLifecycle(');
const end = source.indexOf('\nfunction buildInstalledStackComposeDocument(', start);
assert.ok(start >= 0 && end > start, 'stack lifecycle implementation exists');

function lifecycleFixture({
  action,
  states,
  dependencyIds = ['db'],
  dbDependencies = [],
  dependencyConditions = [],
  applyMutations = true,
  throwAfterMutationId = null,
}) {
  const events = [];
  const messages = [];
  const stack = {
    id: 'media',
    name: 'Media',
    runtime: 'docker',
    network: 'media-private',
    app_ids: ['web', 'db'],
  };
  const catalog = [
    {
      id: 'web',
      runtime: 'docker',
      package: {
        deployment: {
          depends_on: dependencyIds,
          dependency_conditions: dependencyConditions,
        },
      },
    },
    {
      id: 'db',
      runtime: 'docker',
      package: { deployment: { depends_on: dbDependencies } },
    },
  ];
  const runtimeStates = { ...states };
  const inventory = () => ({ names: ['web', 'db'], states: { ...runtimeStates } });
  const context = vm.createContext({
    pluginOperation: async () => {
      throw new Error('The injected fixture operation must be used.');
    },
    runtimePluginId: (runtime) => `containers.${runtime}`,
    parseRuntimeContainerNames: (result) => result.names,
    parseRuntimeContainerState: (result, id) => result.states[id],
    runtimeNameForDeployment: (deployment) =>
      typeof deployment?.runtime_name === 'string' ? deployment.runtime_name : null,
    runtimeTargetInput: (id, runtimeName = null) => ({
      id,
      ...(runtimeName ? { runtime_name: runtimeName } : {}),
    }),
    runtimeContainerIdentityForWorkload: (result, id, runtimeName = null) =>
      result.names.includes(runtimeName || id) ? { workload_id: id } : null,
    stackLifecycleStartWorkloadIds: (action, workloads) => {
      if (action === 'restart') {
        return workloads
          .filter((workload) => workload.state === 'running')
          .map((workload) => workload.id);
      }
      return action === 'start' ? workloads.map((workload) => workload.id) : [];
    },
    composeDependencyDefinitions: (deployment) => {
      const ids = deployment?.depends_on || [];
      const conditions = new Map(
        (deployment?.dependency_conditions || []).map((entry) => [entry.service, entry.condition]),
      );
      return ids.map((service) => ({
        service,
        condition: conditions.get(service) || 'service_started',
      }));
    },
    orderComposeItemsByDependencies: (items, dependenciesFor, reverse = false) => {
      const remaining = new Set(items.map((item) => item.id));
      const ordered = [];
      while (remaining.size) {
        const next = items.find(
          (item) =>
            remaining.has(item.id) &&
            dependenciesFor(item).every((dependency) => !remaining.has(dependency)),
        );
        if (!next) throw new Error('Compose workload dependencies contain a cycle.');
        remaining.delete(next.id);
        ordered.push(next);
      }
      return reverse ? ordered.reverse() : ordered;
    },
    waitForComposeDependency: async (runtime, id, condition) => {
      events.push(`ready:${id}:${condition}`);
    },
    toast: (message) => messages.push(message),
    errorMessage: (error) => error?.message || 'failed',
    stackNetworkIds: (value) => {
      const networks = Array.isArray(value?.networks)
        ? value.networks
        : typeof value?.network === 'string'
          ? [value.network]
          : [];
      return [
        ...new Set(networks.filter((network) => typeof network === 'string' && network)),
      ].sort();
    },
  });
  vm.runInContext(source.slice(start, end), context);
  const invoke = async (plugin, operation, input) => {
    events.push(`${plugin}/${operation}${input?.id ? `:${input.id}` : ''}`);
    if (plugin === 'apps.core' && operation === 'list_catalog') return catalog;
    if (plugin === 'apps.core' && operation === 'list_stacks') return [stack];
    if (plugin === 'containers.docker' && operation === 'list') return inventory();
    if (plugin === 'containers.docker' && ['start', 'stop'].includes(operation)) {
      if (applyMutations) runtimeStates[input.id] = operation === 'start' ? 'running' : 'stopped';
      if (input.id === throwAfterMutationId) {
        throw new Error('Runtime response was lost after applying the operation.');
      }
      return null;
    }
    return null;
  };
  const trigger = { disabled: false };
  return {
    events,
    messages,
    invoke,
    stack,
    trigger,
    run: () => context.runStackLifecycle({}, stack, action, trigger, invoke),
  };
}

const startFixture = lifecycleFixture({
  action: 'start',
  states: { web: 'stopped', db: 'stopped' },
  dependencyConditions: [{ service: 'db', condition: 'service_healthy' }],
});
await startFixture.run();
assert.deepEqual(
  startFixture.events.filter((event) => /^containers\.docker\/(start|stop|restart)/.test(event)),
  ['containers.docker/start:db', 'containers.docker/start:web'],
);
assert.ok(startFixture.events.includes('ready:db:service_healthy'));
assert.match(startFixture.messages[0], /start completed for 2 workloads/);
assert.equal(startFixture.trigger.disabled, false);
assert.ok(
  startFixture.events.includes('containers.docker/list'),
  'success is verified by reading back runtime state',
);

const stopFixture = lifecycleFixture({
  action: 'stop',
  states: { web: 'running', db: 'running' },
});
await stopFixture.run();
assert.deepEqual(
  stopFixture.events.filter((event) => /^containers\.docker\/(start|stop|restart)/.test(event)),
  ['containers.docker/stop:web', 'containers.docker/stop:db'],
);

const restartFixture = lifecycleFixture({
  action: 'restart',
  states: { web: 'running', db: 'running' },
  dependencyConditions: [{ service: 'db', condition: 'service_healthy' }],
});
await restartFixture.run();
assert.deepEqual(
  restartFixture.events.filter((event) => /^containers\.docker\/(start|stop|restart)/.test(event)),
  [
    'containers.docker/stop:web',
    'containers.docker/stop:db',
    'containers.docker/start:db',
    'containers.docker/start:web',
  ],
);
assert.ok(
  restartFixture.events.indexOf('ready:db:service_healthy') >
    restartFixture.events.indexOf('containers.docker/start:db'),
);

const invalidFixture = lifecycleFixture({
  action: 'start',
  states: { web: 'stopped', db: 'stopped' },
  dependencyIds: ['missing'],
});
await invalidFixture.run();
assert.equal(
  invalidFixture.events.some((event) => /containers\.docker\/(start|stop|restart)/.test(event)),
  false,
  'invalid dependency membership is rejected before the first runtime mutation',
);
assert.match(invalidFixture.messages[0], /outside this stack/);

const cycleFixture = lifecycleFixture({
  action: 'restart',
  states: { web: 'running', db: 'running' },
  dbDependencies: ['web'],
});
await cycleFixture.run();
assert.equal(
  cycleFixture.events.some((event) => /^containers\.docker\/(start|stop|restart)/.test(event)),
  false,
  'dependency cycles are rejected before the first stop/start request',
);
assert.match(cycleFixture.messages[0], /cycle/);

const noConvergenceFixture = lifecycleFixture({
  action: 'start',
  states: { web: 'stopped', db: 'stopped' },
  applyMutations: false,
});
await noConvergenceFixture.run();
assert.match(noConvergenceFixture.messages[0], /is stopped after start; expected running/);
assert.match(noConvergenceFixture.messages[0], /Live runtime state: db: stopped/);

const lostResponseFixture = lifecycleFixture({
  action: 'start',
  states: { web: 'stopped', db: 'stopped' },
  throwAfterMutationId: 'web',
});
await lostResponseFixture.run();
assert.match(lostResponseFixture.messages[0], /response was lost/);
assert.match(lostResponseFixture.messages[0], /Live runtime state: db: running, web: running/);
assert.equal(lostResponseFixture.trigger.disabled, false);

console.log('Stack lifecycle ordering, readback verification, and failure reporting passed.');
