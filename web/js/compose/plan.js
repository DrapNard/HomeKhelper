// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  parseRuntimeContainerNames,
  parseRuntimeContainerState,
  parseRuntimeJsonRecords,
  parseRuntimeNetworkNamesStrict,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeTargetInput,
} from '../apps/runtime.js';
import {
  composeDependencyDefinitions,
  orderComposeItemsByDependencies,
  parseRuntimeInspection,
} from '../apps/stack-lifecycle.js';
import { stackMatches, stackNetworkIds } from '../apps/stack-membership.js';
import {
  catalogWorkloadCreateInput,
  planAppProxyRouteRemoval,
  planCatalogProxyRouteSync,
} from '../catalog/proxy.js';
import { prepareSharedStackVolumeMigrations } from '../catalog/volume-migration.js';
import {
  composeProxyPublicationInputs,
  composeReconciliationEntry,
  managedVolumeCopyReceiptsForIntent,
  managedVolumeCopyRollbackInput,
} from './launcher.js';
import { composeExposureSnapshot, composeProxyRouteSnapshot } from './workload.js';
import { state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export function planComposeWorkloadChanges(
  entries,
  runtime,
  catalog,
  apps,
  inventory,
  stacks,
  prefix,
  networkInventory,
) {
  if (!['docker', 'podman'].includes(runtime)) {
    throw new Error('Compose workload reconciliation currently supports Docker and Podman.');
  }
  if (!Array.isArray(entries) || !entries.length) {
    throw new Error('Compose reconciliation returned no service definitions.');
  }
  const recordNames = (record) => {
    const raw = record?.Names ?? record?.Name ?? record?.name ?? record?.names;
    const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
    return values
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''));
  };
  const ids = new Set();
  const actions = [];
  const catalogById = new Map(catalog.map((entry) => [entry.id, entry]));
  const appsById = new Map();
  for (const app of apps) {
    if (appsById.has(app.id))
      throw new Error(`Application inventory contains duplicate ${app.id}.`);
    appsById.set(app.id, app);
  }
  const records = parseRuntimeJsonRecords(inventory, 'container');
  const stack = stacks.find((candidate) => candidate.id === prefix) || null;
  if (stack && stack.runtime !== runtime) {
    throw new Error(
      `Stack ${prefix} uses ${stack.runtime}; it cannot be reconciled with ${runtime}.`,
    );
  }
  for (const desired of entries) {
    if (desired.runtime !== runtime || ids.has(desired.id)) {
      throw new Error(
        `Compose service ${desired.id} has an ambiguous runtime or duplicate identifier.`,
      );
    }
    ids.add(desired.id);
    const previous = catalogById.get(desired.id) || null;
    const runtimeName =
      runtimeNameForDeployment(previous?.package?.deployment) ||
      runtimeNameForDeployment(desired.package?.deployment);
    const runtimeTargetName = runtimeName || desired.id;
    const matchingRecords = records.filter((record) =>
      recordNames(record).includes(runtimeTargetName),
    );
    if (matchingRecords.length > 1) {
      throw new Error(`Runtime inventory contains multiple workloads named ${desired.id}.`);
    }
    const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, desired.id, runtimeName);
    if (Boolean(runtimeIdentity) !== (matchingRecords.length === 1)) {
      throw new Error(`Runtime identity for ${desired.id} is ambiguous; plan again.`);
    }
    const app = appsById.get(desired.id) || null;
    if (previous && previous.runtime !== runtime) {
      throw new Error(
        `Catalog entry ${desired.id} belongs to ${previous.runtime}, not ${runtime}.`,
      );
    }
    if (app && !previous) {
      throw new Error(`${desired.id} has a launcher but no catalog workload definition.`);
    }
    if (app && !previous.package) {
      throw new Error(`${desired.id} is installed without a pinned catalog package.`);
    }
    if (!app && matchingRecords.length) {
      throw new Error(
        `${desired.id} exists in the runtime without a launcher; refusing to replace an ambiguous workload.`,
      );
    }
    if (app && matchingRecords.length && previous?.package?.deployment) {
      const capabilities = previous.package.deployment;
      if (capabilities.privileged_access?.length || capabilities.requested_capabilities?.length) {
        throw new Error(`${desired.id} has unsupported host access or capability settings.`);
      }
      parseRuntimeContainerState(inventory, runtimeTargetName);
    }
    const next = composeReconciliationEntry(previous, desired, stacks);
    if (stack && !next.package.deployment.networks.length) {
      const fallbackNetwork = stackNetworkIds(stack)[0];
      if (fallbackNetwork) {
        next.package.deployment.networks.push({ name: fallbackNetwork, exposure: 'internal' });
      }
    }
    const catalogChanged = !previous || JSON.stringify(previous) !== JSON.stringify(next);
    const packageChanged =
      !previous || JSON.stringify(previous.package) !== JSON.stringify(next.package);
    const runtimePresent = matchingRecords.length === 1;
    const action =
      !app || !runtimePresent
        ? 'create'
        : packageChanged
          ? 'update'
          : catalogChanged
            ? 'catalog'
            : 'unchanged';
    actions.push({
      id: desired.id,
      runtimeName,
      nextRuntimeName: runtimeNameForDeployment(next.package?.deployment),
      action,
      app,
      runtimePresent,
      previous,
      next,
      packageChanged,
      runtimeState: runtimePresent
        ? parseRuntimeContainerState(inventory, runtimeTargetName)
        : null,
      expectedRuntimeId: runtimeIdentity?.expected_runtime_id || null,
      launcherUrl: '',
    });
  }
  for (const item of actions) {
    const dependencies = composeDependencyDefinitions(item.next.package?.deployment);
    const missing = dependencies
      .map((dependency) => dependency.service)
      .filter((dependencyId) => !ids.has(dependencyId));
    if (missing.length) {
      throw new Error(
        `${item.id} depends on ${missing.join(', ')}, which is absent from this Compose project.`,
      );
    }
    for (const { service: dependencyId, condition } of dependencies) {
      const dependency = actions.find((candidate) => candidate.id === dependencyId);
      const consumerWillBeRunning = item.action === 'create' || item.runtimeState === 'running';
      if (
        dependency &&
        ['update', 'catalog', 'unchanged'].includes(dependency.action) &&
        dependency.runtimeState === 'stopped' &&
        consumerWillBeRunning
      ) {
        throw new Error(
          `${item.id} depends on ${dependencyId}, which will remain stopped; start the dependency or stop the consumer before applying this Compose plan.`,
        );
      }
      // New/replaced dependencies are started in topological order during reconciliation. A
      // catalog-only or unchanged dependency is not started as a side effect, so fail before
      // mutating anything when its current runtime state cannot satisfy service_started.
      if (
        dependency &&
        condition === 'service_started' &&
        ['catalog', 'unchanged'].includes(dependency.action) &&
        dependency.runtimeState !== 'running'
      ) {
        throw new Error(
          `${item.id} requires ${dependencyId} to be running (Compose service_started); start that workload and plan again.`,
        );
      }
    }
  }
  const orderedActions = orderComposeItemsByDependencies(actions, (item) =>
    composeDependencyDefinitions(item.next.package?.deployment).map(
      (dependency) => dependency.service,
    ),
  );
  const nextStack = stack
    ? {
        ...stack,
        app_ids: [...new Set([...stack.app_ids, ...entries.map((entry) => entry.id)])],
      }
    : composeStackManifest(prefix, runtime, entries);
  const removalIds = new Set([
    ...catalog
      .filter((entry) => entry.runtime === runtime && entry.id.startsWith(`${prefix}-`))
      .map((entry) => entry.id),
    ...(stack?.app_ids || []),
  ]);
  for (const id of ids) removalIds.delete(id);
  const removalCandidates = orderComposeItemsByDependencies(
    [...removalIds]
      .sort((left, right) => left.localeCompare(right))
      .map((id) => {
        const previous = catalogById.get(id);
        const app = appsById.get(id) || null;
        const runtimeName = runtimeNameForDeployment(previous?.package?.deployment);
        const runtimeTargetName = runtimeName || id;
        const recordsForId = records.filter((record) =>
          recordNames(record).includes(runtimeTargetName),
        );
        const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, id, runtimeName);
        if (!previous || previous.runtime !== runtime) {
          throw new Error(
            `Stack or Compose prefix contains ${id} without a matching ${runtime} catalog entry.`,
          );
        }
        if (recordsForId.length > 1) {
          throw new Error(`Runtime inventory contains multiple workloads named ${id}.`);
        }
        if (recordsForId.length && !previous.package) {
          throw new Error(`${id} has a runtime workload but no pinned package for safe recovery.`);
        }
        if (Boolean(runtimeIdentity) !== (recordsForId.length === 1)) {
          throw new Error(`Runtime identity for ${id} is ambiguous; plan again.`);
        }
        const memberships = stacks.filter((candidate) => candidate.app_ids.includes(id));
        if (!app && memberships.length) {
          throw new Error(
            `${id} has a stack membership without a launcher; repair its metadata first.`,
          );
        }
        if (memberships.some((candidate) => candidate.runtime !== runtime)) {
          throw new Error(`${id} belongs to a stack with a different runtime.`);
        }
        const networkNames = (previous.package?.deployment?.networks || []).map(
          (network) => network.name,
        );
        const currentNetworkNames = parseRuntimeNetworkNamesStrict(networkInventory);
        if (
          recordsForId.length &&
          networkNames.some((network) => !currentNetworkNames.includes(network))
        ) {
          throw new Error(
            `${id} is attached to a declared network that is missing from the runtime.`,
          );
        }
        return {
          id,
          runtimeName,
          previous,
          app,
          runtimePresent: recordsForId.length === 1,
          expectedRuntimeId: runtimeIdentity?.expected_runtime_id || null,
          orphan: !app || recordsForId.length === 0,
          state: recordsForId.length
            ? parseRuntimeContainerState(inventory, runtimeTargetName)
            : null,
          memberships,
        };
      }),
    (item) =>
      composeDependencyDefinitions(item.previous.package?.deployment).map(
        (dependency) => dependency.service,
      ),
    true,
  );
  return {
    runtime,
    prefix,
    actions: orderedActions,
    previousStack: stack,
    nextStack,
    preservedStackMembers: (stack?.app_ids || []).filter((id) => !ids.has(id)),
    removalCandidates,
    catalogSnapshot: catalog,
    appsSnapshot: apps,
    stacksSnapshot: stacks,
    inventorySnapshot: inventory,
    networkSnapshot: parseRuntimeNetworkNamesStrict(networkInventory),
  };
}

export async function preflightComposeReconciliation(
  plan,
  selectedRemovals,
  proxyConfigurations = new Map(),
  onProgress = () => {},
  requestTimeoutMs = 30_000,
) {
  const preflightOperation = async (pluginId, operation, input) => {
    const label = `${pluginId} ${operation}`;
    const controller = new AbortController();
    let timeout;
    onProgress(`Checking ${label}…`);
    try {
      const result = await Promise.race([
        pluginOperation(pluginId, operation, input, {
          signal: controller.signal,
          onRequestProgress: (message) => onProgress(`${label}: ${message}…`),
        }),
        new Promise((_, reject) => {
          timeout = setTimeout(() => {
            controller.abort();
            reject(
              new Error(
                `Compose preflight timed out while waiting for ${label}. No workload changes were made; run Preview changes again before retrying.`,
              ),
            );
          }, requestTimeoutMs);
        }),
      ]);
      onProgress(`Checked ${label}.`);
      return result;
    } finally {
      clearTimeout(timeout);
    }
  };
  const runtimePlugin = runtimePluginId(plan.runtime);
  const sharedMigrations = prepareSharedStackVolumeMigrations(plan);
  const proxyStateAppIds = new Set([
    ...plan.actions.map((item) => item.id),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .map((item) => item.id),
  ]);
  let proxyStateSnapshot = null;
  if (state.visiblePluginIds?.has('vpn.reverse-proxy') && proxyStateAppIds.size) {
    const routes = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(routes)) {
      throw new Error('Reverse proxy returned an invalid route list before preflight.');
    }
    const appRoutes = routes
      .filter((route) => proxyStateAppIds.has(route?.app_id))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    const routeIds = new Set(appRoutes.map((route) => route.id).filter(Boolean));
    let exposures = [];
    const trackExposures =
      state.visiblePluginIds.has('network.external-exposure') && routeIds.size > 0;
    if (trackExposures) {
      exposures = await preflightOperation('network.external-exposure', 'list', {});
      if (!Array.isArray(exposures)) {
        throw new Error('External exposure returned an invalid list before preflight.');
      }
      exposures = exposures
        .filter((exposure) => routeIds.has(exposure?.publication_id))
        .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    }
    proxyStateSnapshot = {
      appIds: proxyStateAppIds,
      routes: appRoutes,
      exposures,
      trackExposures,
    };
  }
  const [currentCatalog, currentApps, currentStacks, currentInventory, currentNetworks] =
    await Promise.all([
      preflightOperation('apps.core', 'list_catalog', {}),
      preflightOperation('apps.core', 'list', {}),
      preflightOperation('apps.core', 'list_stacks', {}),
      preflightOperation(runtimePlugin, 'list', {}),
      preflightOperation(runtimePlugin, 'list_networks', {}),
    ]);
  if (
    JSON.stringify(currentCatalog) !== JSON.stringify(plan.catalogSnapshot) ||
    JSON.stringify(currentApps) !== JSON.stringify(plan.appsSnapshot) ||
    JSON.stringify(currentStacks) !== JSON.stringify(plan.stacksSnapshot)
  ) {
    throw new Error(
      'Catalog, launcher, or stack state changed after preview. Plan it again before applying.',
    );
  }
  const networkNames = new Set();
  for (const item of plan.actions) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(currentInventory, item.id, item.runtimeName),
    );
    if (present !== item.runtimePresent) {
      throw new Error(
        `Runtime presence for ${item.id} changed after preview (planned ${item.runtimePresent ? 'present' : 'absent'}, currently ${present ? 'present' : 'absent'}). Plan again before applying.`,
      );
    }
    if (present && item.runtimeState) {
      const currentState = parseRuntimeContainerState(
        currentInventory,
        item.runtimeName || item.id,
      );
      if (currentState !== item.runtimeState) {
        throw new Error(
          `Running state for ${item.id} changed after preview (planned ${item.runtimeState}, currently ${currentState}). Plan again before applying.`,
        );
      }
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(currentInventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for ${item.id} changed after preview. Plan again before applying.`,
      );
    }
  }
  for (const candidate of plan.removalCandidates) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(currentInventory, candidate.id, candidate.runtimeName),
    );
    if (present !== candidate.runtimePresent) {
      throw new Error(
        `Runtime presence for removal candidate ${candidate.id} changed after preview (planned ${candidate.runtimePresent ? 'present' : 'absent'}, currently ${present ? 'present' : 'absent'}). Plan again before applying.`,
      );
    }
    if (present) {
      const currentState = parseRuntimeContainerState(
        currentInventory,
        candidate.runtimeName || candidate.id,
      );
      if (currentState !== candidate.state) {
        throw new Error(
          `Running state for removal candidate ${candidate.id} changed after preview (planned ${candidate.state}, currently ${currentState}). Plan again before applying.`,
        );
      }
      if (
        runtimeContainerIdentityForWorkload(currentInventory, candidate.id, candidate.runtimeName)
          ?.expected_runtime_id !== candidate.expectedRuntimeId
      ) {
        throw new Error(
          `Runtime identity for removal candidate ${candidate.id} changed after preview. Plan again before applying.`,
        );
      }
    }
  }
  const newProxyConfigurations = plan.actions
    .map((item) => ({ item, configuration: proxyConfigurations.get(item.id) }))
    .filter(({ configuration }) => configuration?.enabled);
  if (newProxyConfigurations.length) {
    if (!state.visiblePluginIds?.has('vpn.reverse-proxy')) {
      throw new Error(
        'Install and enable the reverse-proxy core before publishing a Compose service.',
      );
    }
    const publications = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(publications))
      throw new Error('Reverse proxy returned an invalid publication list.');
    const publicationIds = new Set(
      publications.map((publication) => publication?.id).filter(Boolean),
    );
    for (const { item, configuration } of newProxyConfigurations) {
      if (publications.some((publication) => publication?.app_id === item.id)) {
        throw new Error(
          `${item.id} already has reverse-proxy routes. Edit or remove those routes before adding a new Compose publication.`,
        );
      }
      item.proxyCreatePlan = composeProxyPublicationInputs(item, configuration);
      for (const publication of item.proxyCreatePlan) {
        if (publicationIds.has(publication.id)) {
          throw new Error(
            `Proxy publication ${publication.id} already exists. Edit or remove it before applying this Compose plan.`,
          );
        }
        publicationIds.add(publication.id);
        await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', publication);
        await preflightOperation(publication.provider_id, 'preflight_apply', {});
      }
      for (const exposure of item.proxyExposurePlan || []) {
        await preflightOperation('network.external-exposure', 'preflight_upsert', exposure);
        const publication = item.proxyCreatePlan.find(
          (candidate) => candidate.id === exposure.publication_id,
        );
        if (!publication) throw new Error('External exposure is missing its proxy route plan.');
        await preflightOperation('network.external-exposure', 'preflight_apply', {
          exposure,
          publication: { ...publication, mode: 'external_tls' },
        });
      }
    }
  }
  for (const candidate of plan.removalCandidates.filter((item) => selectedRemovals.has(item.id))) {
    await preflightOperation('apps.core', 'preflight_catalog', { id: candidate.id });
    await preflightOperation('apps.core', 'preflight_workload', { id: candidate.id });
    if (candidate.runtimePresent) {
      await preflightOperation(runtimePlugin, 'preflight_create', {
        id: candidate.id,
        image: candidate.previous.package.image,
        ...catalogWorkloadCreateInput(candidate.previous, candidate.previous.package.image),
        secret_environment: candidate.previous.package.deployment?.secret_environment || [],
      });
      await preflightOperation(runtimePlugin, 'preflight_pull', {
        image: candidate.previous.package.image,
      });
      for (const network of candidate.previous.package.deployment?.networks || []) {
        networkNames.add(network.name);
      }
    }
    candidate.proxyPlan = await planAppProxyRouteRemoval(candidate.id, preflightOperation);
    for (const route of candidate.proxyPlan) {
      await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', route.previous);
      await preflightOperation(route.providerId, 'preflight_apply', {});
      if (route.exposure) {
        await preflightOperation('network.external-exposure', 'preflight_apply', {
          id: route.exposure.id,
        });
      }
    }
    for (const stack of candidate.memberships) {
      await preflightOperation('apps.core', 'preflight_stack', { id: stack.id });
    }
  }
  const freshNetworkNames = parseRuntimeNetworkNamesStrict(currentNetworks);
  if (JSON.stringify(freshNetworkNames) !== JSON.stringify(plan.networkSnapshot)) {
    throw new Error('Runtime network state changed after preview. Plan again before applying.');
  }
  await preflightOperation(runtimePlugin, 'preflight_list', {});
  for (const item of plan.actions) {
    if (item.action === 'unchanged') continue;
    await preflightOperation('apps.core', 'preflight_catalog', { id: item.id });
    if (item.action === 'create' || item.nextApp) {
      await preflightOperation('apps.core', 'preflight_workload', { id: item.id });
    }
    if (item.action === 'update' || item.action === 'create') {
      const createInput = catalogWorkloadCreateInput(item.next, item.next.package.image);
      createInput.secret_environment = item.next.package.deployment?.secret_environment || [];
      await preflightOperation(runtimePlugin, 'preflight_create', createInput);
      if (item.action === 'create' || item.previous.package.image !== item.next.package.image) {
        await preflightOperation(runtimePlugin, 'preflight_pull', {
          image: item.next.package.image,
        });
      }
      for (const network of item.next.package.deployment?.networks || []) {
        networkNames.add(network.name);
      }
      if (item.action === 'update') {
        const oldVolumes = item.previous.package?.deployment?.volumes || [];
        const nextByName = new Map(
          (item.next.package?.deployment?.volumes || []).map((volume) => [volume.name, volume]),
        );
        for (const volume of oldVolumes) {
          const next = nextByName.get(volume.name);
          if (next && (volume.storage_root || 'default') !== (next.storage_root || 'default')) {
            if (volume.shared_scope || next.shared_scope) continue;
            if (!state.visiblePluginIds?.has('storage.core')) {
              throw new Error(
                'Install and enable storage.core before migrating a Compose workload volume.',
              );
            }
            await preflightOperation('storage.core', 'preflight_managed_volume_copy', {
              runtime: plan.runtime,
              container: item.id,
              volume: volume.name,
              source_root: volume.storage_root || 'default',
              target_root: next.storage_root || 'default',
              compression: next.btrfs_compression || undefined,
              confirmation: `COPY MANAGED VOLUME ${item.id}/${volume.name} FROM ${volume.storage_root || 'default'} TO ${next.storage_root || 'default'}`,
            });
          }
        }
      }
    }
    if ((item.action === 'update' || item.action === 'create') && item.previous?.package) {
      const proxyPlan = await planCatalogProxyRouteSync(
        item.id,
        item.previous.package.deployment || {},
        item.next.package?.deployment || {},
        preflightOperation,
      );
      item.proxyPlan = proxyPlan;
      for (const route of proxyPlan) {
        await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', route.next);
        await preflightOperation(route.providerId, 'preflight_apply', {});
      }
    }
  }
  const existingNetworks = freshNetworkNames;
  const missingNetworks = [...networkNames].filter((name) => !existingNetworks.includes(name));
  for (const id of missingNetworks) {
    await preflightOperation(runtimePlugin, 'preflight_network', { id });
  }
  for (const migration of sharedMigrations) {
    if (!state.visiblePluginIds?.has('storage.core')) {
      throw new Error('Install and enable storage.core before moving a shared Compose volume.');
    }
    await preflightOperation('storage.core', 'preflight_managed_volume_copy', {
      runtime: plan.runtime,
      container: migration.stack_id,
      shared_scope: migration.shared_scope,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${migration.stack_id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root} SHARED SCOPE ${migration.shared_scope}`,
    });
  }
  if (
    plan.nextStack &&
    (JSON.stringify(plan.previousStack) !== JSON.stringify(plan.nextStack) ||
      plan.removalCandidates.some(
        (item) =>
          selectedRemovals.has(item.id) &&
          item.memberships.some((stack) => stack.id === plan.nextStack.id),
      ))
  ) {
    await preflightOperation('apps.core', 'preflight_stack', { id: plan.nextStack.id });
  }

  // Preflight operations can take long enough for another administrator or an external runtime
  // client to change the plan's inputs. Re-read the authoritative inventories after all checks,
  // immediately before reconcileComposeWorkloads starts mutating anything.
  const [verifiedCatalog, verifiedApps, verifiedStacks, verifiedInventory, verifiedNetworks] =
    await Promise.all([
      preflightOperation('apps.core', 'list_catalog', {}),
      preflightOperation('apps.core', 'list', {}),
      preflightOperation('apps.core', 'list_stacks', {}),
      preflightOperation(runtimePlugin, 'list', {}),
      preflightOperation(runtimePlugin, 'list_networks', {}),
    ]);
  if (
    JSON.stringify(verifiedCatalog) !== JSON.stringify(plan.catalogSnapshot) ||
    JSON.stringify(verifiedApps) !== JSON.stringify(plan.appsSnapshot) ||
    JSON.stringify(verifiedStacks) !== JSON.stringify(plan.stacksSnapshot)
  ) {
    throw new Error(
      'Catalog, launcher, or stack state changed during preflight. Plan it again before applying.',
    );
  }
  for (const item of plan.actions) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(verifiedInventory, item.id, item.runtimeName),
    );
    if (present !== item.runtimePresent) {
      throw new Error(
        `Runtime state for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      item.runtimeState &&
      parseRuntimeContainerState(verifiedInventory, item.runtimeName || item.id) !==
        item.runtimeState
    ) {
      throw new Error(
        `Running state for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(verifiedInventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
  }
  for (const candidate of plan.removalCandidates) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(verifiedInventory, candidate.id, candidate.runtimeName),
    );
    if (present !== candidate.runtimePresent) {
      throw new Error(
        `Runtime state for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      parseRuntimeContainerState(verifiedInventory, candidate.runtimeName || candidate.id) !==
        candidate.state
    ) {
      throw new Error(
        `Running state for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(verifiedInventory, candidate.id, candidate.runtimeName)
        ?.expected_runtime_id !== candidate.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
  }
  if (
    JSON.stringify(parseRuntimeNetworkNamesStrict(verifiedNetworks)) !==
    JSON.stringify(plan.networkSnapshot)
  ) {
    throw new Error('Runtime network state changed during preflight. Plan again before applying.');
  }

  // Proxy state is independent from the app catalog and can change while runtime
  // preflights run. Recheck every route/exposure this reconciliation will mutate so a
  // stale Compose preview cannot overwrite another administrator's newer configuration.
  const expectedProxyRoutes = [
    ...plan.actions.flatMap((item) => [
      ...(item.proxyPlan || []).map((route) => ({
        id: route.previous.id,
        expected: route.previous,
      })),
      ...(item.proxyCreatePlan || []).map((route) => ({ id: route.id, expected: null })),
    ]),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .flatMap((item) =>
        (item.proxyPlan || []).map((route) => ({
          id: route.previous.id,
          expected: route.previous,
        })),
      ),
  ];
  let verifiedProxyRoutes = null;
  if (proxyStateSnapshot) {
    verifiedProxyRoutes = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(verifiedProxyRoutes)) {
      throw new Error(
        'Reverse proxy returned an invalid route list during preflight verification.',
      );
    }
    const currentAppRoutes = verifiedProxyRoutes
      .filter((route) => proxyStateSnapshot.appIds.has(route?.app_id))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    const previousById = new Map(proxyStateSnapshot.routes.map((route) => [route.id, route]));
    const currentById = new Map(currentAppRoutes.map((route) => [route.id, route]));
    for (const id of new Set([...previousById.keys(), ...currentById.keys()])) {
      if (
        JSON.stringify(previousById.get(id) ?? null) !== JSON.stringify(currentById.get(id) ?? null)
      ) {
        throw new Error(
          `Reverse-proxy route ${id} changed during preflight. Plan again before applying.`,
        );
      }
    }
    if (currentAppRoutes.length !== proxyStateSnapshot.routes.length) {
      throw new Error(
        'Reverse-proxy route set changed during preflight. Plan again before applying.',
      );
    }
  }
  if (expectedProxyRoutes.length) {
    const routes =
      verifiedProxyRoutes || (await preflightOperation('vpn.reverse-proxy', 'list', {}));
    if (!Array.isArray(routes)) {
      throw new Error(
        'Reverse proxy returned an invalid route list during preflight verification.',
      );
    }
    for (const route of expectedProxyRoutes) {
      const current = routes.find((candidate) => candidate?.id === route.id) || null;
      if (JSON.stringify(current) !== JSON.stringify(route.expected)) {
        throw new Error(
          `Reverse-proxy route ${route.id} changed during preflight. Plan again before applying.`,
        );
      }
    }
  }
  const expectedExposures = [
    ...plan.actions.flatMap((item) =>
      (item.proxyExposurePlan || []).map((exposure) => ({ id: exposure.id, expected: null })),
    ),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .flatMap((item) =>
        (item.proxyPlan || [])
          .filter((route) => route.exposure)
          .map((route) => ({ id: route.exposure.id, expected: route.exposure })),
      ),
  ];
  if (expectedExposures.length || proxyStateSnapshot?.trackExposures) {
    const exposures = await preflightOperation('network.external-exposure', 'list', {});
    if (!Array.isArray(exposures)) {
      throw new Error('External exposure returned an invalid list during preflight verification.');
    }
    for (const exposure of expectedExposures) {
      const current = exposures.find((candidate) => candidate?.id === exposure.id) || null;
      if (JSON.stringify(current) !== JSON.stringify(exposure.expected)) {
        throw new Error(
          `External exposure ${exposure.id} changed during preflight. Plan again before applying.`,
        );
      }
    }
    if (proxyStateSnapshot?.trackExposures) {
      const routeIds = new Set(proxyStateSnapshot.routes.map((route) => route.id));
      const current = exposures
        .filter((exposure) => routeIds.has(exposure?.publication_id))
        .sort((left, right) => String(left.id).localeCompare(String(right.id)));
      const previousById = new Map(
        proxyStateSnapshot.exposures.map((exposure) => [exposure.id, exposure]),
      );
      const currentById = new Map(current.map((exposure) => [exposure.id, exposure]));
      for (const id of new Set([...previousById.keys(), ...currentById.keys()])) {
        if (
          JSON.stringify(previousById.get(id) ?? null) !==
          JSON.stringify(currentById.get(id) ?? null)
        ) {
          throw new Error(
            `External exposure ${id} changed during preflight. Plan again before applying.`,
          );
        }
      }
      if (current.length !== proxyStateSnapshot.exposures.length) {
        throw new Error(
          'External exposure set changed during preflight. Plan again before applying.',
        );
      }
    }
  }
  onProgress('Compose preflight complete.');
  return { existingNetworks, missingNetworks, sharedMigrations, proxyStateSnapshot };
}

export async function verifyComposeReconciliationApplied(
  plan,
  invoke = pluginOperation,
  selectedRemovals = new Set(),
  options = {},
) {
  const runtimePlugin = runtimePluginId(plan.runtime);
  const [catalog, apps, stacks, inventory, networkInventory] = await Promise.all([
    invoke('apps.core', 'list_catalog', {}),
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_stacks', {}),
    invoke(runtimePlugin, 'list', {}),
    invoke(runtimePlugin, 'list_networks', {}),
  ]);
  if (!Array.isArray(catalog) || !Array.isArray(apps) || !Array.isArray(stacks)) {
    throw new Error(
      'Compose post-check returned an invalid catalog, launcher, or stack inventory.',
    );
  }
  const networkNames = new Set(parseRuntimeNetworkNamesStrict(networkInventory));
  const removalCandidates = Array.isArray(plan.removalCandidates) ? plan.removalCandidates : [];
  const successfulCompletionDependencies = new Set(
    plan.actions.flatMap((action) =>
      composeDependencyDefinitions(action.next.package?.deployment)
        .filter((dependency) => dependency.condition === 'service_completed_successfully')
        .map((dependency) => dependency.service),
    ),
  );
  for (const item of plan.actions) {
    const currentCatalog = catalog.find((entry) => entry?.id === item.id);
    if (JSON.stringify(currentCatalog) !== JSON.stringify(item.next)) {
      throw new Error(`Compose post-check found an unexpected catalog definition for ${item.id}.`);
    }
    const currentApp = apps.find((app) => app?.id === item.id);
    if (!currentApp) {
      throw new Error(`Compose post-check could not find the launcher for ${item.id}.`);
    }
    if (item.nextApp && currentApp.url !== item.nextApp.url) {
      throw new Error(`Compose post-check found an unexpected launcher URL for ${item.id}.`);
    }
    const runtimeName = item.nextRuntimeName || item.runtimeName;
    const runtimeIdentity = runtimeName
      ? runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)
      : null;
    const workloadPresent = runtimeName
      ? Boolean(runtimeIdentity)
      : parseRuntimeContainerNames(inventory).includes(item.id);
    if (!workloadPresent) {
      throw new Error(`Compose post-check could not find runtime workload ${item.id}.`);
    }
    const expectedRuntimeId = item.appliedRuntimeId || item.createdRuntimeId;
    if (expectedRuntimeId) {
      const observedRuntimeId = runtimeName
        ? runtimeIdentity?.expected_runtime_id
        : runtimeContainerIdentityForWorkload(inventory, item.id)?.expected_runtime_id;
      if (observedRuntimeId !== expectedRuntimeId) {
        throw new Error(`Compose post-check found a replaced runtime workload for ${item.id}.`);
      }
    }
    const expectedState =
      options.allowStoppedMigrationMembers &&
      (item.sharedMigrationMember || item.coordinatedPrivateMigration)
        ? 'stopped'
        : item.action === 'create'
          ? 'running'
          : item.runtimeState;
    const heldStoppedForMigration =
      options.allowStoppedMigrationMembers &&
      (item.sharedMigrationMember || item.coordinatedPrivateMigration);
    if (successfulCompletionDependencies.has(item.id) && !heldStoppedForMigration) {
      const inspection = parseRuntimeInspection(
        await invoke(runtimePlugin, 'inspect', runtimeTargetInput(item.id, runtimeName)),
        runtimeName || item.id,
      );
      if (inspection.state !== 'exited' || inspection.exit_code !== 0) {
        throw new Error(
          `Compose post-check found ${item.id} without successful one-shot completion (state ${inspection.state}, exit code ${inspection.exit_code}).`,
        );
      }
    } else if (
      expectedState &&
      parseRuntimeContainerState(inventory, runtimeName || item.id) !== expectedState
    ) {
      throw new Error(`Compose post-check found ${item.id} in an unexpected lifecycle state.`);
    }
    for (const network of item.next.package?.deployment?.networks || []) {
      if (!networkNames.has(network.name)) {
        throw new Error(`Compose post-check could not find runtime network ${network.name}.`);
      }
    }
  }
  const expectedStack = composeStackAfterSelectedRemovals(plan.nextStack, selectedRemovals);
  if (expectedStack && !stacks.some((stack) => stackMatches(stack, expectedStack))) {
    throw new Error(`Compose post-check could not verify stack ${expectedStack.id}.`);
  }
  for (const candidate of removalCandidates.filter((item) => selectedRemovals.has(item.id))) {
    if (catalog.some((entry) => entry?.id === candidate.id)) {
      throw new Error(`Compose post-check found removed catalog workload ${candidate.id}.`);
    }
    if (apps.some((app) => app?.id === candidate.id)) {
      throw new Error(`Compose post-check found removed launcher ${candidate.id}.`);
    }
    const stillPresent = candidate.runtimeName
      ? runtimeContainerIdentityForWorkload(inventory, candidate.id, candidate.runtimeName)
      : parseRuntimeContainerNames(inventory).includes(candidate.id);
    if (stillPresent) {
      throw new Error(`Compose post-check found removed runtime workload ${candidate.id}.`);
    }
  }
  const routePlans = plan.actions
    .flatMap((item) => [
      ...(item.proxyPlan || []).map((route) => ({
        id: route.next?.id || route.previous?.id,
        next: route.next,
      })),
      ...(item.proxyCreatePlan || []).map((publication) => ({
        id: publication.id,
        next: item.proxyExposurePlan?.some((exposure) => exposure.publication_id === publication.id)
          ? { ...publication, mode: 'external_tls' }
          : publication,
      })),
    ])
    .concat(
      removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || []).map((route) => ({
            id: route.previous?.id || route.next?.id,
            next: null,
          })),
        ),
    );
  const exposurePlans = plan.actions
    .flatMap((item) =>
      (item.proxyExposurePlan || []).map((exposure) => ({
        id: exposure.id,
        next: exposure,
      })),
    )
    .concat(
      removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || [])
            .filter((route) => route.exposure)
            .map((route) => ({ id: route.exposure.id, next: null })),
        ),
    );
  if (routePlans.length) {
    const routes = await invoke('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(routes))
      throw new Error('Compose post-check found an invalid proxy inventory.');
    for (const route of routePlans) {
      const current = routes.find((candidate) => candidate?.id === route.id);
      if (
        route.next &&
        JSON.stringify(composeProxyRouteSnapshot(current)) !==
          JSON.stringify(composeProxyRouteSnapshot(route.next))
      ) {
        throw new Error(`Compose post-check found an unexpected proxy route for ${route.id}.`);
      }
      if (!route.next && current) {
        throw new Error(
          `Compose post-check found removed proxy route ${route.id} still installed.`,
        );
      }
    }
  }
  if (exposurePlans.length) {
    const exposures = await invoke('network.external-exposure', 'list', {});
    if (!Array.isArray(exposures)) {
      throw new Error('Compose post-check found an invalid external exposure inventory.');
    }
    for (const exposure of exposurePlans) {
      const current = exposures.find((candidate) => candidate?.id === exposure.id);
      if (
        exposure.next &&
        JSON.stringify(composeExposureSnapshot(current)) !==
          JSON.stringify(composeExposureSnapshot(exposure.next))
      ) {
        throw new Error(
          `Compose post-check found an unexpected external exposure for ${exposure.id}.`,
        );
      }
      if (!exposure.next && current) {
        throw new Error(
          `Compose post-check found removed external exposure ${exposure.id} still installed.`,
        );
      }
    }
  }
  return { catalog, apps, stacks, inventory, networkNames: [...networkNames] };
}

export async function upsertComposeCatalogAndConfirm(entry, invoke = pluginOperation) {
  try {
    return await invoke('apps.core', 'upsert_catalog', entry);
  } catch (error) {
    let catalog;
    try {
      catalog = await invoke('apps.core', 'list_catalog', {});
    } catch (inspectError) {
      throw new Error(
        `${errorMessage(error, 'Catalog update failed.')}; its result could not be verified: ${errorMessage(inspectError, 'catalog inspection failed')}.`,
      );
    }
    const current =
      Array.isArray(catalog) && catalog.find((candidate) => candidate?.id === entry.id);
    if (current && JSON.stringify(current) === JSON.stringify(entry)) return current;
    throw error;
  }
}

export function composeStackAfterSelectedRemovals(stack, selectedRemovals) {
  if (!stack || !selectedRemovals.size) return stack;
  return {
    ...stack,
    app_ids: stack.app_ids.filter((id) => !selectedRemovals.has(id)),
  };
}

export function composeStackManifest(prefix, runtime, entries) {
  if (!Array.isArray(entries) || entries.length === 0) return null;
  const networks = [
    ...new Set(
      entries.flatMap((entry) =>
        (entry.package?.deployment?.networks || [])
          .map((network) => network?.name)
          .filter((name) => typeof name === 'string' && name.length > 0),
      ),
    ),
  ].sort((left, right) => left.localeCompare(right));
  if (!networks.length) return null;
  return {
    manifest_version: 1,
    id: prefix,
    name: prefix,
    runtime,
    app_ids: [...new Set(entries.map((entry) => entry.id))],
    networks,
    enabled: true,
  };
}

export async function compensateComposeStackWrite(plan, operation = pluginOperation) {
  if (!plan.nextStack) return;
  const currentStacks = await operation('apps.core', 'list_stacks', {});
  if (!Array.isArray(currentStacks)) {
    throw new Error('Stack inventory is malformed during Compose rollback.');
  }
  const currentStack = currentStacks.find((item) => item?.id === plan.nextStack.id);
  if (plan.previousStack) {
    if (stackMatches(currentStack, plan.previousStack)) return;
    if (!stackMatches(currentStack, plan.nextStack)) {
      throw new Error('Stack metadata changed concurrently and was left untouched.');
    }
    await operation('apps.core', 'upsert_stack', plan.previousStack);
    return;
  }
  if (!currentStack) return;
  if (!stackMatches(currentStack, plan.nextStack)) {
    throw new Error('New stack metadata changed concurrently and was left untouched.');
  }
  try {
    await operation('apps.core', 'remove_stack', { id: plan.nextStack.id });
  } catch (error) {
    const afterRollback = await operation('apps.core', 'list_stacks', {});
    if (
      !Array.isArray(afterRollback) ||
      afterRollback.some((item) => item?.id === plan.nextStack.id)
    ) {
      throw error;
    }
  }
}

export async function stageComposePrivateVolumeMigrations(
  plan,
  migrations,
  runtimePlugin,
  transaction,
  onMigrationProgress,
  alreadyStopped = new Map(),
  onJournalCheckpoint = async () => {},
) {
  if (!migrations.length) return;
  const inventory = await pluginOperation(runtimePlugin, 'list', {});
  const runtimeNames = parseRuntimeContainerNames(inventory);
  const items = new Map(plan.actions.map((item) => [item.id, item]));
  const copies = migrations.map((migration) => {
    const item = items.get(migration.id);
    if (!item || item.action !== 'update' || !migration.name) {
      throw new Error(`Private volume migration for ${migration.id} is not attached to an update.`);
    }
    return {
      runtime: plan.runtime,
      container: migration.id,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${migration.id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root}`,
      item,
    };
  });
  for (const copy of copies) {
    const item = copy.item;
    if (!runtimeNames.includes(item.runtimeName || item.id)) {
      throw new Error(
        `Private Compose volume ${item.id}/${copy.volume} cannot migrate without its runtime workload.`,
      );
    }
    if (!item.expectedRuntimeId || !item.runtimeState) {
      throw new Error(`Runtime identity for ${item.id} is unavailable; refusing stack migration.`);
    }
    if (
      runtimeContainerIdentityForWorkload(inventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(`Runtime identity for ${item.id} changed before storage migration.`);
    }
    await pluginOperation('storage.core', 'preflight_managed_volume_copy', {
      runtime: copy.runtime,
      container: copy.container,
      volume: copy.volume,
      source_root: copy.source_root,
      target_root: copy.target_root,
      compression: copy.compression,
      confirmation: copy.confirmation,
    });
    item.coordinatedPrivateMigration = true;
  }
  for (const copy of copies) {
    const item = copy.item;
    if (!transaction.backups.has(item.id)) {
      transaction.backups.set(item.id, {
        item,
        backupId: `hk-rb-${crypto.randomUUID().replaceAll('-', '').slice(0, 24)}`,
        runtimeName: item.runtimeName || null,
        runtimeId: item.expectedRuntimeId,
        wasRunning: item.runtimeState === 'running',
        renamed: false,
      });
    }
  }

  // Quiesce the entire set before renaming any identity or copying any data.
  for (const [id, backup] of transaction.backups) {
    if (!backup.wasRunning || alreadyStopped.has(id)) continue;
    await onJournalCheckpoint('staging');
    await pluginOperation(runtimePlugin, 'stop', {
      ...runtimeTargetInput(id, backup.runtimeName),
      expected_runtime_id: backup.runtimeId,
      expected_runtime_state: 'running',
    });
    backup.stopped = true;
    await onJournalCheckpoint('staging');
  }
  for (const [id, backup] of transaction.backups) {
    await onJournalCheckpoint('staging');
    await pluginOperation(runtimePlugin, 'rename', {
      ...runtimeTargetInput(id, backup.runtimeName),
      new_id: backup.backupId,
      expected_runtime_id: backup.runtimeId,
      expected_runtime_state: 'stopped',
    });
    backup.renamed = true;
    await onJournalCheckpoint('staging');
  }
  for (const [index, copy] of copies.entries()) {
    const backup = transaction.backups.get(copy.container);
    const copyInput = {
      ...copy,
      stopped_container: backup.backupId,
      confirmation: `${copy.confirmation} WITH STOPPED CONTAINER ${backup.backupId}`,
    };
    delete copyInput.item;
    onMigrationProgress(
      `Copying ${copy.container}/${copy.volume} (${index + 1}/${copies.length}) while every affected Compose workload is stopped…`,
    );
    transaction.copyAttempted.push(copyInput);
    await onJournalCheckpoint('staging');
    try {
      const result = await pluginOperation('storage.core', 'copy_managed_volume', copyInput);
      transaction.receipts.push(managedVolumeCopyRollbackInput(copyInput, result));
      await onJournalCheckpoint('staging');
    } catch (error) {
      let receiptLookupError = null;
      const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
        container: copyInput.container,
      }).catch((lookupError) => {
        receiptLookupError = lookupError;
        return [];
      });
      const receipt = managedVolumeCopyReceiptsForIntent(receipts, copyInput)[0] || null;
      if (receipt) {
        transaction.receipts.push(managedVolumeCopyRollbackInput(copyInput, receipt));
      } else {
        const ambiguity = `Managed-volume copy ${copyInput.container}/${copyInput.volume} has an ambiguous result; no matching receipt was confirmed${receiptLookupError ? ` because receipt lookup failed: ${errorMessage(receiptLookupError, 'storage receipt lookup failed')}` : ''}. Keep the source intact and inspect storage.core copy receipts before retrying.`;
        transaction.ambiguousCopies ||= [];
        transaction.ambiguousCopies.push({ ...copyInput, ambiguity });
        throw new Error(`${errorMessage(error, 'Managed-volume copy failed.')}. ${ambiguity}`);
      }
      throw error;
    }
  }
}

export async function rollbackComposePrivateVolumeMigrations(transaction, runtimePlugin) {
  const errors = [];
  for (const copy of transaction.ambiguousCopies || []) {
    errors.push(copy.ambiguity);
  }
  const recoveryTargets = new Map();
  for (const copy of transaction.copyAttempted) {
    recoveryTargets.set(`${copy.container}\0${copy.source_root}\0${copy.target_root}`, copy);
  }
  for (const copy of [...recoveryTargets.values()].reverse()) {
    try {
      await pluginOperation('storage.core', 'recover_managed_volume_copies', {
        runtime: copy.runtime,
        container: copy.container,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: `RECOVER MANAGED VOLUME COPIES ${copy.container} FROM ${copy.source_root} TO ${copy.target_root}`,
      });
    } catch (error) {
      errors.push(
        `${copy.container}/${copy.volume} staging: ${errorMessage(error, 'copy staging cleanup failed')}`,
      );
    }
  }
  for (const receipt of [...transaction.receipts].reverse()) {
    try {
      await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
    } catch (error) {
      errors.push(
        `private volume ${receipt.container}/${receipt.volume}: ${errorMessage(error, 'copy rollback failed')}`,
      );
    }
  }
  for (const [id, backup] of [...transaction.backups].reverse()) {
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const names = parseRuntimeContainerNames(inventory);
      if (names.includes(backup.backupId)) {
        const identity = runtimeContainerIdentityForWorkload(inventory, id, backup.backupId);
        if (identity?.expected_runtime_id !== backup.runtimeId) {
          throw new Error(`Rollback identity for ${id} changed; leaving it untouched.`);
        }
        await pluginOperation(runtimePlugin, 'rename', {
          ...runtimeTargetInput(id, backup.backupId),
          new_id: backup.runtimeName || id,
          expected_runtime_id: backup.runtimeId,
          expected_runtime_state: 'stopped',
        });
      }
      let restored = await pluginOperation(runtimePlugin, 'list', {});
      let restoredIdentity = runtimeContainerIdentityForWorkload(restored, id, backup.runtimeName);
      if (restoredIdentity?.expected_runtime_id !== backup.runtimeId) {
        throw new Error(`Restored workload identity for ${id} could not be verified.`);
      }
      let restoredState = parseRuntimeContainerState(restored, backup.runtimeName || id);
      if (backup.wasRunning) {
        if (restoredState === 'stopped') {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(id, backup.runtimeName),
            expected_runtime_id: backup.runtimeId,
            expected_runtime_state: 'stopped',
          });
        }
        restored = await pluginOperation(runtimePlugin, 'list', {});
        restoredIdentity = runtimeContainerIdentityForWorkload(restored, id, backup.runtimeName);
        if (
          restoredIdentity?.expected_runtime_id !== backup.runtimeId ||
          parseRuntimeContainerState(restored, backup.runtimeName || id) !== 'running'
        ) {
          throw new Error(`Restored running workload identity for ${id} could not be verified.`);
        }
      } else if (restoredState !== 'stopped') {
        throw new Error(`Restored stopped workload state for ${id} could not be verified.`);
      }
      // Clear the saved rename flag only after the original runtime identity and expected
      // running/stopped state have been observed in a fresh inventory.
      backup.renamed = false;
    } catch (error) {
      errors.push(`${id} original workload: ${errorMessage(error, 'restore failed')}`);
    }
  }
  return errors;
}
