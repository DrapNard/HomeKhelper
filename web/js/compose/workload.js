// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  parseRuntimeContainerNames,
  parseRuntimeContainerState,
  pluginOperation,
  removeRuntimeWorkloadWithCompensation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimeTargetInput,
} from '../apps/runtime.js';
import {
  applyCatalogProxyRoutePlan,
  createCatalogWorkload,
  removeAppProxyRoutePlan,
  restoreAppProxyRoutePlan,
} from '../catalog/proxy.js';
import { validateComposeLauncherUrl } from './launcher.js';
import { state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export async function removeComposeProxyPublications(publications, exposures = []) {
  if (!publications.length && !exposures.length) return;
  const errors = [];
  const removedExposureIds = new Set();
  for (const exposure of [...exposures].reverse()) {
    try {
      const current = await pluginOperation('network.external-exposure', 'list', {});
      if (!Array.isArray(current)) throw new Error('invalid external exposure list');
      if (!current.some((item) => item?.id === exposure.id)) {
        removedExposureIds.add(exposure.id);
        continue;
      }
      await pluginOperation('network.external-exposure', 'disable', { id: exposure.id });
      await pluginOperation('network.external-exposure', 'remove', { id: exposure.id });
      removedExposureIds.add(exposure.id);
    } catch (error) {
      errors.push(`exposure ${exposure.id}: ${errorMessage(error, 'disable or cleanup failed')}`);
    }
  }
  const safePublications = publications.filter(
    (publication) =>
      !exposures.some((exposure) => exposure.publication_id === publication.id) ||
      removedExposureIds.has(publication.id),
  );
  const providers = new Set(safePublications.map((publication) => publication.provider_id));
  for (const publication of [...safePublications].reverse()) {
    try {
      await pluginOperation('vpn.reverse-proxy', 'remove', { id: publication.id });
    } catch (error) {
      try {
        const current = await pluginOperation('vpn.reverse-proxy', 'list', {});
        if (!Array.isArray(current) || current.some((route) => route?.id === publication.id)) {
          throw error;
        }
      } catch (confirmationError) {
        errors.push(
          `route ${publication.id}: ${errorMessage(confirmationError, 'could not confirm removal')}`,
        );
      }
    }
  }
  for (const providerId of providers) {
    try {
      await pluginOperation(providerId, 'apply', {});
    } catch (error) {
      errors.push(`${providerId}: ${errorMessage(error, 'provider reload failed')}`);
    }
  }
  if (errors.length) throw new Error(errors.join('; '));
}

export function composeProxyRouteSnapshot(route) {
  return {
    id: route?.id,
    app_id: route?.app_id,
    provider_id: route?.provider_id ?? null,
    hostname: route?.hostname,
    bind_address: route?.bind_address,
    upstream_port: route?.upstream_port,
    mode: route?.mode,
  };
}

export function composeExposureSnapshot(exposure) {
  return {
    id: exposure?.id,
    publication_id: exposure?.publication_id,
    hostname: exposure?.hostname,
    public_address: exposure?.public_address,
    proxy_address: exposure?.proxy_address,
    vpn_bind_address: exposure?.vpn_bind_address ?? null,
    external_port: exposure?.external_port,
    proxy_port: exposure?.proxy_port,
    protocol: exposure?.protocol,
  };
}

export function composeProxySnapshot(items, project) {
  return items.map(project).sort((left, right) => left.id.localeCompare(right.id));
}

export async function reconcileLostComposeProxyResponse(publications, exposures, appId) {
  try {
    const [routes, allExposures, recovery] = await Promise.all([
      pluginOperation('vpn.reverse-proxy', 'list', {}),
      pluginOperation('network.external-exposure', 'list', {}),
      pluginOperation('network.external-exposure', 'list_compose_recoveries', {}),
    ]);
    if (recovery?.pending) {
      const error = new Error(
        'Compose proxy state is awaiting provider recovery; inspect the external exposure recovery before retrying.',
      );
      error.composeProxyReconciliationUncertain = true;
      throw error;
    }
    const appRoutes = Array.isArray(routes)
      ? routes.filter((route) => route?.app_id === appId)
      : null;
    const publicationIds = new Set(publications.map((publication) => publication.id));
    const appExposures = Array.isArray(allExposures)
      ? allExposures.filter((exposure) => publicationIds.has(exposure?.publication_id))
      : null;
    const routesMatch =
      appRoutes &&
      JSON.stringify(composeProxySnapshot(appRoutes, composeProxyRouteSnapshot)) ===
        JSON.stringify(composeProxySnapshot(publications, composeProxyRouteSnapshot));
    const exposuresMatch =
      appExposures &&
      JSON.stringify(composeProxySnapshot(appExposures, composeExposureSnapshot)) ===
        JSON.stringify(composeProxySnapshot(exposures, composeExposureSnapshot));
    return routesMatch && exposuresMatch;
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    const uncertain = new Error(
      `Could not confirm whether the Compose proxy request completed: ${errorMessage(error, 'reconciliation query failed')}. Inspect the proxy and external exposure state before retrying.`,
    );
    uncertain.composeProxyReconciliationUncertain = true;
    throw uncertain;
  }
}

export async function applyComposeProxyPlan(publications = [], exposures = []) {
  if (!publications.length && !exposures.length) return;
  const attemptedPublications = [];
  const attemptedExposures = [];
  // When the coordinator is installed, route-only Compose publications also use its
  // compare-and-swap transaction and recovery journal. Direct writes remain a compatibility
  // path only for systems that have not installed network.external-exposure.
  const coordinated =
    exposures.length > 0 ||
    (publications.length > 0 &&
      typeof state.visiblePluginIds !== 'undefined' &&
      state.visiblePluginIds?.has('network.external-exposure'));
  const appId = publications[0]?.app_id;
  if (coordinated && (!appId || publications.some((publication) => publication.app_id !== appId))) {
    throw new Error('A Compose proxy reconciliation must target exactly one application.');
  }
  try {
    if (coordinated) {
      try {
        await pluginOperation('network.external-exposure', 'replace_compose_state', {
          app_id: appId,
          expected_publications: [],
          publications,
          expected_exposures: [],
          exposures,
        });
      } catch (error) {
        if (await reconcileLostComposeProxyResponse(publications, exposures, appId)) return;
        throw error;
      }
      return;
    } else {
      for (const publication of publications) {
        attemptedPublications.push(publication);
        await pluginOperation('vpn.reverse-proxy', 'upsert', publication);
      }
    }
    for (const exposure of exposures) {
      if (!coordinated) {
        attemptedExposures.push(exposure);
        await pluginOperation('network.external-exposure', 'upsert', exposure);
      }
      await pluginOperation('network.external-exposure', 'apply', { id: exposure.id });
    }
    const exposureProviderIds = new Set(
      exposures
        .map(
          (exposure) =>
            publications.find((publication) => publication.id === exposure.publication_id)
              ?.provider_id,
        )
        .filter(Boolean),
    );
    for (const providerId of new Set(publications.map((item) => item.provider_id))) {
      if (!exposureProviderIds.has(providerId)) await pluginOperation(providerId, 'apply', {});
    }
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    if (coordinated) throw error;
    try {
      await removeComposeProxyPublications(attemptedPublications, attemptedExposures);
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Could not apply Compose proxy routes.')} Route rollback was incomplete: ${errorMessage(rollbackError, 'inspect proxy publications before retrying')}.`,
      );
    }
    throw error;
  }
}

export async function createComposeWorkload(
  item,
  runtimePlugin,
  launcherUrl,
  proxyPublications = [],
  proxyExposureIntents = [],
) {
  delete item.createdRuntimeId;
  launcherUrl = item.app?.url || validateComposeLauncherUrl(launcherUrl, item.id);
  const appEntry = item.app || {
    id: item.id,
    name: item.next.name,
    url: launcherUrl,
    embed_url: null,
    icon: null,
    enabled: true,
  };
  await pluginOperation(runtimePlugin, 'pull_image', { image: item.next.package.image });
  try {
    const runtimeIdentity = await createCatalogWorkload(
      runtimePlugin,
      item.next,
      item.next.package.image,
      false,
      {
        captureRuntimeIdentity: true,
        onRuntimeIdentity: (identity) => {
          item.createdRuntimeId = identity.expected_runtime_id;
        },
      },
    );
    if (!runtimeIdentity?.expected_runtime_id) {
      throw new Error(`Runtime identity for created workload ${item.id} is unavailable.`);
    }
    await pluginOperation('apps.core', 'upsert', appEntry);
    await pluginOperation('apps.core', 'upsert_catalog', item.next);
    await pluginOperation(runtimePlugin, 'start', {
      ...runtimeTargetInput(item.id, item.nextRuntimeName),
      expected_runtime_id: runtimeIdentity.expected_runtime_id,
      expected_runtime_state: 'stopped',
    });
    await applyComposeProxyPlan(proxyPublications, proxyExposureIntents);
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    const rollbackErrors = [];
    try {
      await rollbackComposeCreateWorkload(item, runtimePlugin);
    } catch (rollbackError) {
      rollbackErrors.push(errorMessage(rollbackError, 'workload restoration failed'));
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not create Compose workload.')} Cleanup failed: ${rollbackErrors.join('; ')}.`,
      );
    }
    throw error;
  }
}

export async function rollbackComposeCreateWorkload(item, runtimePlugin) {
  const errors = [];
  if (item.proxyPlanApplied) {
    try {
      await applyCatalogProxyRoutePlan(
        item.proxyPlan.map((route) => ({
          ...route,
          previous: route.next,
          next: route.previous,
        })),
      );
    } catch (error) {
      errors.push(`proxy update: ${errorMessage(error, 'previous route restoration failed')}`);
    }
  }
  try {
    await removeComposeProxyPublications(item.proxyCreatePlan || [], item.proxyExposurePlan || []);
  } catch (error) {
    errors.push(`proxy: ${errorMessage(error, 'new route cleanup failed')}`);
  }
  try {
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const runtimeName = item.nextRuntimeName || item.runtimeName;
    if (runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)) {
      const candidate = runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName);
      if (!item.createdRuntimeId || !candidate) {
        throw new Error(
          `Could not establish the identity created for ${item.id}; leaving the runtime instance untouched.`,
        );
      }
      if (candidate.expected_runtime_id !== item.createdRuntimeId) {
        throw new Error(
          `Runtime identity for ${item.id} changed during rollback; leaving the replacement untouched.`,
        );
      }
      const state = parseRuntimeContainerState(inventory, runtimeName || item.id);
      if (state === 'running') {
        await pluginOperation(runtimePlugin, 'stop', {
          ...runtimeTargetInput(item.id, runtimeName),
          expected_runtime_id: item.createdRuntimeId,
          expected_runtime_state: 'running',
        });
      }
      await pluginOperation(runtimePlugin, 'remove', {
        ...runtimeTargetInput(item.id, runtimeName),
        expected_runtime_id: item.createdRuntimeId,
        expected_runtime_state: 'stopped',
      });
    }
  } catch (error) {
    errors.push(`runtime: ${errorMessage(error, 'candidate cleanup failed')}`);
  }
  try {
    const apps = await pluginOperation('apps.core', 'list', {});
    const current = Array.isArray(apps) && apps.find((app) => app?.id === item.id);
    if (item.app) {
      await pluginOperation('apps.core', 'upsert', item.app);
    } else if (current) {
      await pluginOperation('apps.core', 'remove', { id: item.id });
    }
  } catch (error) {
    errors.push(`launcher: ${errorMessage(error, 'launcher restoration failed')}`);
  }
  try {
    const catalog = await pluginOperation('apps.core', 'list_catalog', {});
    const current = Array.isArray(catalog) && catalog.find((entry) => entry?.id === item.id);
    if (item.previous) {
      await pluginOperation('apps.core', 'upsert_catalog', item.previous);
    } else if (current) {
      await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
    }
  } catch (error) {
    errors.push(`catalog: ${errorMessage(error, 'catalog restoration failed')}`);
  }
  if (errors.length) throw new Error(errors.join('; '));
}

export async function retireComposeWorkload(item, runtimePlugin) {
  const proxyPlan = item.proxyPlan || [];
  const removedRoutes = [];
  let runtimeRemoved = false;
  let metadataRetired = false;
  let catalogRemoved = false;
  try {
    // Remove proxy routes before stopping the workload. The route helper reapplies each
    // configured provider and compensates its own partial failures.
    if (proxyPlan.length) {
      // A provider can commit a route removal and then lose its response. Stage the complete
      // plan before dispatch so the outer transaction can retry restoration if the helper's
      // own compensation also fails.
      removedRoutes.push(...proxyPlan);
      await removeAppProxyRoutePlan(proxyPlan);
    }
    if (item.runtimePresent) {
      const removal = await removeRuntimeWorkloadWithCompensation(
        runtimePlugin,
        item.id,
        pluginOperation,
        item.expectedRuntimeId,
        item.state,
      );
      runtimeRemoved = removal.removed;
    }
    if (item.app || item.memberships.length) {
      try {
        await pluginOperation('apps.core', 'retire_workload', { id: item.id });
      } catch (error) {
        const [apps, stacks] = await Promise.all([
          pluginOperation('apps.core', 'list', {}),
          pluginOperation('apps.core', 'list_stacks', {}),
        ]);
        if (!composeRetirementMetadataIsAbsent(apps, stacks, item.id)) throw error;
      }
      metadataRetired = true;
    }
    try {
      await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
    } catch (error) {
      const catalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (!Array.isArray(catalog) || catalog.some((entry) => entry.id === item.id)) throw error;
    }
    catalogRemoved = true;
  } catch (error) {
    const rollbackErrors = [];
    try {
      const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (catalogRemoved || !currentCatalog.some((entry) => entry.id === item.id)) {
        await pluginOperation('apps.core', 'upsert_catalog', item.previous);
      }
    } catch (rollbackError) {
      rollbackErrors.push(`catalog: ${errorMessage(rollbackError, 'restore failed')}`);
    }
    if (runtimeRemoved) {
      try {
        const restoredIdentity = await createCatalogWorkload(
          runtimePlugin,
          item.previous,
          item.previous.package.image,
          false,
          { captureRuntimeIdentity: true },
        );
        if (item.state === 'running') {
          await pluginOperation(runtimePlugin, 'start', {
            id: item.id,
            expected_runtime_id: restoredIdentity.expected_runtime_id,
            expected_runtime_state: 'stopped',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(`runtime ${item.id}: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    } else if (item.runtimePresent && item.state === 'running') {
      try {
        const inventory = await pluginOperation(runtimePlugin, 'list', {});
        if (
          parseRuntimeContainerNames(inventory).includes(item.id) &&
          parseRuntimeContainerState(inventory, item.id) !== 'running'
        ) {
          await pluginOperation(runtimePlugin, 'start', {
            id: item.id,
            expected_runtime_id: item.expectedRuntimeId,
            expected_runtime_state: 'stopped',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(`runtime ${item.id}: ${errorMessage(rollbackError, 'restart failed')}`);
      }
    }
    if (metadataRetired) {
      try {
        if (item.app) await pluginOperation('apps.core', 'upsert', item.app);
        for (const stack of item.memberships) {
          await pluginOperation('apps.core', 'upsert_stack', stack);
        }
      } catch (rollbackError) {
        rollbackErrors.push(`launcher or stack: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    }
    if (removedRoutes.length) {
      try {
        await restoreAppProxyRoutePlan(removedRoutes);
      } catch (rollbackError) {
        rollbackErrors.push(`proxy routes: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not remove Compose workload.')} Rollback was incomplete: ${rollbackErrors.join('; ')}.`,
      );
    }
    throw error;
  }
}

export function composeRetirementMetadataIsAbsent(apps, stacks, workloadId) {
  return (
    Array.isArray(apps) &&
    !apps.some((app) => app?.id === workloadId) &&
    Array.isArray(stacks) &&
    !stacks.some((stack) => Array.isArray(stack?.app_ids) && stack.app_ids.includes(workloadId))
  );
}

export async function restoreComposeWorkload(item, runtimePlugin) {
  const errors = [];
  try {
    await pluginOperation('apps.core', 'upsert_catalog', item.previous);
  } catch (error) {
    errors.push(`catalog: ${errorMessage(error, 'restore failed')}`);
  }
  if (item.runtimePresent) {
    try {
      const restoredIdentity = await createCatalogWorkload(
        runtimePlugin,
        item.previous,
        item.previous.package.image,
        false,
        { captureRuntimeIdentity: true },
      );
      if (item.state === 'running') {
        await pluginOperation(runtimePlugin, 'start', {
          ...runtimeTargetInput(
            item.id,
            runtimeNameForDeployment(item.previous.package?.deployment),
          ),
          expected_runtime_id: restoredIdentity.expected_runtime_id,
          expected_runtime_state: 'stopped',
        });
      }
    } catch (error) {
      errors.push(`runtime ${item.id}: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (item.app || item.memberships.length) {
    try {
      if (item.app) await pluginOperation('apps.core', 'upsert', item.app);
      for (const stack of item.memberships) {
        await pluginOperation('apps.core', 'upsert_stack', stack);
      }
    } catch (error) {
      errors.push(`launcher or stack: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (item.proxyPlan?.length) {
    try {
      await restoreAppProxyRoutePlan(item.proxyPlan || []);
    } catch (error) {
      errors.push(`proxy routes: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (errors.length) throw new Error(errors.join('; '));
}

export async function removeComposeWorkload(item, runtimePlugin) {
  try {
    await removeComposeProxyPublications(item.proxyCreatePlan || [], item.proxyExposurePlan || []);
  } catch (error) {
    throw new Error(
      `Workload cleanup was stopped because its proxy or DNS exposure could not be disabled safely: ${errorMessage(error, 'cleanup failed')}.`,
    );
  }
  const inventory = await pluginOperation(runtimePlugin, 'list', {});
  const runtimeName =
    item.runtimeName || runtimeNameForDeployment(item.previous?.package?.deployment);
  if (runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)) {
    const target = runtimeTargetInput(item.id, runtimeName);
    await pluginOperation(runtimePlugin, 'stop', target).catch(() => {});
    await pluginOperation(runtimePlugin, 'remove', target);
  }
  const apps = await pluginOperation('apps.core', 'list', {});
  if (Array.isArray(apps) && apps.some((app) => app?.id === item.id)) {
    await pluginOperation('apps.core', 'remove', { id: item.id });
  }
  const catalog = await pluginOperation('apps.core', 'list_catalog', {});
  const current = Array.isArray(catalog) && catalog.find((entry) => entry?.id === item.id);
  if (current) {
    if (item.previous) await pluginOperation('apps.core', 'upsert_catalog', item.previous);
    else await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
  }
}

export function installedStackComposeChangeSummary(item) {
  const previous = item.previous?.package?.deployment || {};
  const next = item.next?.package?.deployment || {};
  const changes = [];
  if (item.previous?.description !== item.next?.description) {
    changes.push(
      `Description: ${item.previous?.description || 'none'} → ${item.next?.description || 'none'}`,
    );
  }
  if (item.previous?.package?.image !== item.next?.package?.image) {
    changes.push(
      `Image: ${item.previous?.package?.image || 'none'} → ${item.next?.package?.image || 'none'}`,
    );
  }
  const previousNetworks = [
    ...new Set((previous.networks || []).map((network) => network.name)),
  ].sort();
  const nextNetworks = [...new Set((next.networks || []).map((network) => network.name))].sort();
  if (JSON.stringify(previousNetworks) !== JSON.stringify(nextNetworks)) {
    changes.push(
      `Networks: ${previousNetworks.join(', ') || 'none'} → ${nextNetworks.join(', ') || 'none'}`,
    );
  }
  const previousPorts = previous.ports || [];
  const nextPorts = next.ports || [];
  if (JSON.stringify(previousPorts) !== JSON.stringify(nextPorts)) {
    changes.push(`Ports: ${JSON.stringify(previousPorts)} → ${JSON.stringify(nextPorts)}`);
  }
  const previousVolumes = previous.volumes || [];
  const nextVolumes = next.volumes || [];
  if (JSON.stringify(previousVolumes) !== JSON.stringify(nextVolumes)) {
    const oldByName = new Map(previousVolumes.map((volume) => [volume.name, volume]));
    for (const volume of nextVolumes) {
      const oldVolume = oldByName.get(volume.name);
      if (!oldVolume) {
        changes.push(`New managed volume: ${volume.name} at ${volume.mount_path}`);
        continue;
      }
      if ((oldVolume.storage_root || 'default') !== (volume.storage_root || 'default')) {
        changes.push(
          `Copy ${volume.name}: ${oldVolume.storage_root || 'default'} → ${volume.storage_root || 'default'}`,
        );
      }
      if (JSON.stringify(oldVolume) !== JSON.stringify(volume)) {
        changes.push(`Managed volume settings: ${volume.name}`);
      }
      oldByName.delete(volume.name);
    }
    if (oldByName.size) {
      changes.push(`Retained omitted volumes: ${[...oldByName.keys()].join(', ')}`);
    }
  }
  if (
    JSON.stringify(previous.secret_environment || []) !==
    JSON.stringify(next.secret_environment || [])
  ) {
    changes.push('SecretStore environment references changed');
  }
  if (JSON.stringify(previous.devices || []) !== JSON.stringify(next.devices || [])) {
    changes.push(
      `Requested host devices: ${JSON.stringify(previous.devices || [])} → ${JSON.stringify(next.devices || [])}`,
    );
  }
  if (item.proxyPlan?.length) {
    for (const route of item.proxyPlan) {
      if (JSON.stringify(route.previous) !== JSON.stringify(route.next)) {
        changes.push(
          `Proxy route ${route.id}: ${route.previous?.upstream_port ?? 'removed'} → ${route.next?.upstream_port ?? 'removed'}`,
        );
      }
    }
  }
  return changes.length ? changes : ['No workload changes.'];
}
