// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimeTargetInputForEntry,
} from '../apps/runtime.js';
import { state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export async function planCatalogProxyRouteSync(
  appId,
  previousDeployment,
  nextDeployment,
  invoke = pluginOperation,
) {
  if (!state.visiblePluginIds?.has('vpn.reverse-proxy')) return [];
  const previousPorts = catalogPublishedPorts(previousDeployment);
  const nextPorts = catalogPublishedPorts(nextDeployment);
  const publications = await invoke('vpn.reverse-proxy', 'list', {});
  if (!Array.isArray(publications)) {
    throw new Error('Reverse proxy returned an invalid publication list.');
  }
  const appPublications = publications.filter((publication) => publication?.app_id === appId);
  if (!appPublications.length) return [];

  const installedProviders = ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].filter(
    (providerId) => state.visiblePluginIds.has(providerId),
  );
  const routePlans = await Promise.all(
    appPublications.map(async (previous) => {
      const previousMatches = previousPorts.filter(
        (port) => port.host_port === previous.upstream_port,
      );
      // Preserve a deliberately configured upstream that is not one of this workload's
      // published ports. The proxy may point at a sidecar or another managed service.
      if (!previousMatches.length) return null;
      if (previousMatches.length !== 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} targets a host port published more than once. Edit the route or workload to remove the ambiguity before applying this workload.`,
        );
      }
      const [previousPort] = previousMatches;

      const unchangedPortMatches = nextPorts.filter(
        (port) => port.host_port === previous.upstream_port,
      );
      if (unchangedPortMatches.length > 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} would target a host port published more than once. Edit the workload to remove the ambiguity before applying it.`,
        );
      }
      let [nextPort] = unchangedPortMatches;
      if (!nextPort) {
        const correspondingPorts = nextPorts.filter(
          (port) =>
            port.container_port === previousPort.container_port &&
            port.protocol === previousPort.protocol,
        );
        if (correspondingPorts.length !== 1) {
          throw new Error(
            `Reverse proxy route ${previous.id} targets a published port that was removed or made ambiguous. Keep that port or edit the route before applying this workload.`,
          );
        }
        [nextPort] = correspondingPorts;
      }
      if (!nextPort.host_port) {
        throw new Error(
          `Reverse proxy route ${previous.id} needs a published host port. No workload changes were made.`,
        );
      }
      if (nextPort.host_port === previous.upstream_port) return null;

      let providerId = previous.provider_id;
      if (typeof providerId !== 'string' || !providerId) {
        if (installedProviders.length !== 1) {
          throw new Error(
            `Reverse proxy route ${previous.id} has no recorded provider. Keep one provider installed or assign the route to a provider before changing this workload.`,
          );
        }
        [providerId] = installedProviders;
      }
      if (!state.visiblePluginIds.has(providerId)) {
        throw new Error(
          `The reverse proxy provider for route ${previous.id} is not installed and visible. No workload changes were made.`,
        );
      }
      const next = {
        ...previous,
        provider_id: providerId,
        upstream_port: nextPort.host_port,
      };
      if (JSON.stringify(previous) === JSON.stringify(next)) return null;
      await invoke('vpn.reverse-proxy', 'preflight_replace_if_unchanged', {
        expected: previous,
        next,
      });
      return { previous, next, providerId };
    }),
  );
  return routePlans.filter(Boolean);
}

export function catalogPublishedPorts(deployment) {
  return (deployment.ports || [])
    .filter(
      (port) =>
        Number.isInteger(port?.host_port) &&
        port.host_port > 0 &&
        port.host_port <= 65535 &&
        Number.isInteger(port?.container_port) &&
        port.container_port > 0 &&
        port.container_port <= 65535,
    )
    .map((port) => ({
      host_port: port.host_port,
      container_port: port.container_port,
      protocol: port.protocol === 'udp' ? 'udp' : 'tcp',
    }));
}

export async function applyCatalogProxyRoutePlan(plan) {
  const changed = [];
  const appliedProviders = new Set();
  try {
    for (const item of plan) {
      // Stage the compare-and-swap before the write: it is idempotent if the response is lost,
      // and rollback cannot overwrite a route another administrator changed afterward.
      changed.push(item);
      await pluginOperation('vpn.reverse-proxy', 'replace_if_unchanged', {
        expected: item.previous,
        next: item.next,
      });
      appliedProviders.add(item.providerId);
      // Stage before dispatch: a failed/lost reload may still have partially applied the new
      // route, so the compensation path must reload the restored previous route as well.
      await pluginOperation(item.providerId, 'apply', {});
    }
  } catch (error) {
    const rollbackErrors = [];
    for (const item of changed.reverse()) {
      try {
        await pluginOperation('vpn.reverse-proxy', 'replace_if_unchanged', {
          expected: item.next,
          next: item.previous,
        });
        appliedProviders.add(item.providerId);
      } catch (rollbackError) {
        rollbackErrors.push(errorMessage(rollbackError, `could not restore ${item.previous.id}`));
      }
    }
    for (const providerId of appliedProviders) {
      try {
        await pluginOperation(providerId, 'apply', {});
      } catch (rollbackError) {
        rollbackErrors.push(errorMessage(rollbackError, `could not restore ${providerId}`));
      }
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not update the reverse proxy route.')} Route rollback failed: ${rollbackErrors.join('; ')}. Inspect proxy publications before retrying.`,
      );
    }
    throw error;
  }
}

export async function planAppProxyRouteRemoval(appId, invoke = pluginOperation) {
  if (!state.visiblePluginIds?.has('vpn.reverse-proxy')) return [];
  const [publications, exposures] = await Promise.all([
    invoke('vpn.reverse-proxy', 'list', {}),
    state.visiblePluginIds.has('network.external-exposure')
      ? invoke('network.external-exposure', 'list', {})
      : Promise.resolve([]),
  ]);
  if (!Array.isArray(publications)) {
    throw new Error('Reverse proxy returned an invalid publication list.');
  }
  if (!Array.isArray(exposures)) {
    throw new Error('External exposure provider returned an invalid exposure list.');
  }
  const appPublications = publications.filter((publication) => publication?.app_id === appId);
  const installedProviders = ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].filter(
    (providerId) => state.visiblePluginIds.has(providerId),
  );
  return appPublications.map((previous) => {
    let providerId = previous.provider_id;
    if (typeof providerId !== 'string' || !providerId) {
      if (installedProviders.length !== 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} has no recorded provider. Keep one provider installed or assign the route before removing this workload.`,
        );
      }
      [providerId] = installedProviders;
    }
    if (!state.visiblePluginIds.has(providerId)) {
      throw new Error(
        `The reverse proxy provider for route ${previous.id} is not installed and visible. No workload changes were made.`,
      );
    }
    return {
      previous,
      providerId,
      exposure: exposures.find((exposure) => exposure.publication_id === previous.id) || null,
    };
  });
}

export async function removeAppProxyRoutePlan(plan) {
  const attempted = [];
  const providers = new Set(plan.map((item) => item.providerId));
  try {
    for (const item of plan) {
      // Stage before the request because a lost response may follow a committed deletion.
      attempted.push(item);
      if (item.exposure) {
        await pluginOperation('network.external-exposure', 'disable', { id: item.exposure.id });
        await pluginOperation('network.external-exposure', 'remove', { id: item.exposure.id });
      }
      await pluginOperation('vpn.reverse-proxy', 'remove', { id: item.previous.id });
    }
    for (const providerId of providers) {
      await pluginOperation(providerId, 'apply', {});
    }
  } catch (error) {
    try {
      await restoreAppProxyRoutePlan(attempted);
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Could not remove app reverse-proxy routes.')} Route rollback failed: ${errorMessage(rollbackError, 'inspect the app routes before retrying')}.`,
      );
    }
    throw error;
  }
}

export async function restoreAppProxyRoutePlan(plan) {
  const errors = [];
  const providers = new Set();
  for (const item of [...plan].reverse()) {
    providers.add(item.providerId);
    try {
      if (item.exposure) {
        await pluginOperation('vpn.reverse-proxy', 'upsert', {
          ...item.previous,
          mode: 'vpn_only',
        });
        await pluginOperation('network.external-exposure', 'upsert', item.exposure);
        await pluginOperation('network.external-exposure', 'apply', { id: item.exposure.id });
      } else {
        await pluginOperation('vpn.reverse-proxy', 'upsert', item.previous);
      }
    } catch (error) {
      errors.push(errorMessage(error, `could not restore ${item.previous.id}`));
    }
  }
  for (const providerId of providers) {
    try {
      if (!plan.some((item) => item.exposure && item.providerId === providerId)) {
        await pluginOperation(providerId, 'apply', {});
      }
    } catch (error) {
      errors.push(errorMessage(error, `could not reapply ${providerId}`));
    }
  }
  if (errors.length) {
    throw new Error(errors.join('; '));
  }
}

export async function createCatalogWorkload(
  runtimePlugin,
  entry,
  image,
  shouldStart = true,
  options = {},
) {
  const createInput = catalogWorkloadCreateInput(entry, image);
  const createResult = await pluginOperation(runtimePlugin, 'create', createInput);
  let runtimeIdentity = null;
  if (options.captureRuntimeIdentity) {
    const createdRuntimeId =
      typeof createResult?.output === 'string' ? createResult.output.trim() : '';
    if (!/^[a-f\d]{64}$/i.test(createdRuntimeId)) {
      throw new Error(
        `Runtime did not return a full identity for created workload ${entry.id}; leaving any runtime instance untouched.`,
      );
    }
    runtimeIdentity = { expected_runtime_id: createdRuntimeId.toLowerCase() };
    options.onRuntimeIdentity?.(runtimeIdentity);
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const inventoryIdentity = runtimeContainerIdentityForWorkload(
      inventory,
      entry.id,
      runtimeNameForDeployment(entry.package?.deployment),
    );
    if (!inventoryIdentity) {
      throw new Error(`Created workload ${entry.id} is missing from the runtime inventory.`);
    }
    if (inventoryIdentity.expected_runtime_id !== runtimeIdentity.expected_runtime_id) {
      throw new Error(
        `Runtime identity for newly created workload ${entry.id} changed before it could be attached; leaving the replacement untouched.`,
      );
    }
  }
  const networks = entry.package?.deployment?.networks || [];
  if (entry.runtime !== 'apple_container') {
    for (const network of networks.slice(1)) {
      await pluginOperation(runtimePlugin, 'connect_network', {
        ...runtimeTargetInputForEntry(entry),
        network: network.name,
        ...(runtimeIdentity ? { expected_runtime_id: runtimeIdentity.expected_runtime_id } : {}),
      });
    }
  }
  if (shouldStart) {
    await pluginOperation(runtimePlugin, 'start', {
      ...runtimeTargetInputForEntry(entry),
      ...(runtimeIdentity
        ? {
            expected_runtime_id: runtimeIdentity.expected_runtime_id,
            expected_runtime_state: 'stopped',
          }
        : {}),
    });
  }
  return runtimeIdentity;
}

export function catalogWorkloadCreateInput(entry, image) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const createInput = {
    id: entry.id,
    ...(runtimeNameForDeployment(deployment)
      ? { runtime_name: runtimeNameForDeployment(deployment) }
      : {}),
    image,
    ports: (deployment.ports || [])
      .filter((port) => port.host_port)
      .map((port) => ({
        host_port: port.host_port,
        container_port: port.container_port,
        protocol: port.protocol,
      })),
    volumes: deployment.volumes || [],
    devices: (deployment.devices || []).map((device) => ({
      host_path: device.host_path,
      read_only: device.read_only !== false,
    })),
  };
  createInput.secret_environment = deployment.secret_environment || [];
  createInput.command = deployment.command || [];
  if (entry.runtime === 'apple_container') {
    createInput.networks = networks.map((network) => network.name);
  } else {
    createInput.network = networks[0]?.name || undefined;
  }
  return createInput;
}
