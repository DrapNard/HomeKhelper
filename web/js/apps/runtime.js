// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { hostFilesystemElevationActive, requestContainerDeviceGrant } from '../admin/security.js';
import { json } from '../core/api.js';
import { hostAccessTokenKey, key, state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export async function pluginOperation(pluginId, operation, input, options = {}) {
  const headers = { 'content-type': 'application/json' };
  const requiresDeviceGrant =
    ['containers.docker', 'containers.podman'].includes(pluginId) &&
    operation === 'create' &&
    Array.isArray(input?.devices) &&
    input.devices.length > 0;
  const requiresElevation =
    ['files.host', 'storage.format'].includes(pluginId) ||
    (pluginId === 'system.core' &&
      [
        'packages.install',
        'packages.remove',
        'packages.install_names',
        'packages.remove_names',
      ].includes(operation)) ||
    (['containers.docker', 'containers.podman'].includes(pluginId) &&
      [
        'purge_managed_volumes',
        'set_managed_volume_compression',
        'recompress_managed_volume',
      ].includes(operation)) ||
    (pluginId === 'storage.raid' && ['create_array', 'assemble_array'].includes(operation)) ||
    (pluginId === 'storage.core' &&
      [
        'copy_managed_volume',
        'rollback_managed_volume_copy',
        'retire_managed_volume',
        'recover_managed_volume_copies',
        'cleanup_backup_snapshot_lease',
      ].includes(operation)) ||
    (pluginId === 'storage.luks' && operation !== 'status') ||
    (pluginId === 'storage.apfs' && input?.id !== undefined) ||
    (pluginId === 'containers.apple' &&
      Array.isArray(input?.volumes) &&
      input.volumes.some((volume) => volume.apfs != null)) ||
    (pluginId === 'network.external-exposure' &&
      [
        'apply_nat',
        'apply_firewall',
        'rollback_firewall',
        'apply',
        'preflight_apply',
        'disable',
      ].includes(operation));
  if (requiresElevation) {
    await confirmAdministratorElevation();
    headers['x-homekhelper-host-access-token'] = sessionStorage.getItem(hostAccessTokenKey);
  }
  if (requiresDeviceGrant) {
    headers['x-homekhelper-container-device-grant'] =
      options.deviceGrant || (await requestContainerDeviceGrant(input.id, input.devices));
  }
  const requestOptions = {
    method: 'POST',
    headers,
    body: JSON.stringify(input),
    ...(options.signal ? { signal: options.signal } : {}),
  };
  return json(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/operations/${encodeURIComponent(operation)}`,
    requestOptions,
    options.onRequestProgress,
  );
}

export async function confirmAdministratorElevation() {
  if (hostFilesystemElevationActive()) return;
  if (!state.currentSubject?.roles?.includes('administrator')) {
    throw new Error('This operation requires administrator confirmation.');
  }
  const dialog = document.querySelector('#host-access-dialog');
  await new Promise((resolve, reject) => {
    dialog.addEventListener(
      'close',
      () => {
        if (hostFilesystemElevationActive()) resolve();
        else reject(new Error('Administrator confirmation was cancelled.'));
      },
      { once: true },
    );
    if (!dialog.open) {
      document.querySelector('#host-access-error').hidden = true;
      document.querySelector('#host-access-form').reset();
      dialog.showModal();
    }
  });
}

export function runtimePluginId(runtime) {
  return runtime === 'apple_container' ? 'containers.apple' : `containers.${runtime}`;
}

export function unsupportedContainerDeviceRequest(deployment, runtime) {
  const devices = deployment?.devices || [];
  const access = deployment?.privileged_access || [];
  if (!devices.length && !access.includes('managed_device_access')) return [];
  if (
    !['docker', 'podman'].includes(runtime) ||
    !devices.length ||
    access.some((item) => item !== 'managed_device_access')
  ) {
    return ['container device access is not representable by this runtime definition'];
  }
  return [];
}

// Docker and Podman emit one JSON object per line with Go-template JSON formatting, while Apple
// Container returns a JSON list. Normalize only the portable display name and deliberately ignore
// provider-specific inspection fields.
export function parseRuntimeNetworkNames(result) {
  const output = typeof result?.output === 'string' ? result.output : '';
  if (!output.trim()) return [];
  let records;
  try {
    records = JSON.parse(output);
  } catch {
    records = output
      .split('\n')
      .filter(Boolean)
      .flatMap((line) => {
        try {
          return [JSON.parse(line)];
        } catch {
          return [];
        }
      });
  }
  const values = Array.isArray(records) ? records : [records];
  return [
    ...new Set(
      values
        .map((network) => network?.name || network?.Name)
        .filter((name) => typeof name === 'string' && name.length > 0 && name.length <= 128),
    ),
  ].sort((left, right) => left.localeCompare(right));
}

export function parseRuntimeJsonRecords(result, kind) {
  const output = typeof result?.output === 'string' ? result.output.trim() : '';
  if (!output) return [];
  let records;
  try {
    records = JSON.parse(output);
  } catch {
    records = output.split('\n').map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        throw new Error(`Runtime returned malformed ${kind} inventory.`);
      }
    });
  }
  if (!Array.isArray(records)) records = [records];
  if (records.some((record) => !record || typeof record !== 'object' || Array.isArray(record))) {
    throw new Error(`Runtime returned malformed ${kind} inventory.`);
  }
  return records;
}

export function parseRuntimeContainerNames(result) {
  const names = [];
  for (const record of parseRuntimeJsonRecords(result, 'container')) {
    const raw = record.Names ?? record.Name ?? record.name ?? record.names;
    const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
    const normalized = values
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''))
      .filter((name) => name.length > 0 && name.length <= 128);
    if (normalized.length === 0) {
      throw new Error('Runtime returned a container without a usable name.');
    }
    names.push(...normalized);
  }
  return [...new Set(names)];
}

export function parseRuntimeContainerIdentityRecords(result) {
  const records = parseRuntimeJsonRecords(result, 'container');
  const identities = records.map((record) => {
    const rawNames = record.Names ?? record.Name ?? record.name ?? record.names;
    const values = Array.isArray(rawNames)
      ? rawNames
      : typeof rawNames === 'string'
        ? rawNames.split(',')
        : [];
    const names = [
      ...new Set(
        values
          .filter((name) => typeof name === 'string')
          .map((name) => name.trim().replace(/^\/+/, ''))
          .filter((name) => name.length > 0 && name.length <= 128),
      ),
    ];
    if (names.length === 0) {
      throw new Error('Runtime returned a container without a usable name.');
    }

    const idValues = [record.ID, record.Id, record.id]
      .filter((value) => value !== undefined && value !== null)
      .map((value) => (typeof value === 'string' ? value.trim() : ''));
    if (
      idValues.length === 0 ||
      idValues.some((value) => !/^[a-f\d]{64}$/i.test(value)) ||
      new Set(idValues.map((value) => value.toLowerCase())).size !== 1
    ) {
      throw new Error('Runtime returned a container without one unambiguous full runtime ID.');
    }

    const runtimeState = parseRuntimeContainerState({ output: JSON.stringify(record) }, names[0]);
    return {
      names,
      workload_id: parseRuntimeWorkloadIdLabel(record),
      expected_runtime_id: idValues[0].toLowerCase(),
      runtimeState,
    };
  });

  const runtimeIds = identities.map((record) => record.expected_runtime_id);
  if (new Set(runtimeIds).size !== runtimeIds.length) {
    throw new Error('Runtime returned duplicate container identities.');
  }
  return identities;
}

export function parseRuntimeWorkloadIdLabel(record) {
  const key = 'io.homekhelper.workload-id';
  const labels = record?.Labels ?? record?.labels;
  if (labels === undefined || labels === null) return null;
  if (typeof labels === 'object' && !Array.isArray(labels)) {
    const value = labels[key];
    if (value === undefined || value === null) return null;
    if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
      throw new Error('Runtime returned an invalid HomeKhelper workload identity label.');
    }
    return value;
  }
  if (typeof labels === 'string') {
    const matches = labels
      .split(',')
      .map((label) => label.trim().split(/=(.*)/s, 2))
      .filter(([name]) => name === key);
    if (matches.length > 1) {
      throw new Error('Runtime returned a duplicate HomeKhelper workload identity label.');
    }
    if (matches.length === 0) return null;
    const value = matches[0][1];
    if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
      throw new Error('Runtime returned an invalid HomeKhelper workload identity label.');
    }
    return value;
  }
  throw new Error('Runtime returned workload labels in an unsupported shape.');
}

export function runtimeNameForDeployment(deployment) {
  const name = deployment?.runtime_name;
  return typeof name === 'string' && name.trim() ? name.trim() : null;
}

export function runtimeTargetInput(workloadId, runtimeName = null) {
  return {
    id: workloadId,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  };
}

export function runtimeTargetInputForEntry(entry) {
  return runtimeTargetInput(entry?.id, runtimeNameForDeployment(entry?.package?.deployment));
}

export function runtimeContainerIdentityForWorkload(result, workloadId, runtimeName = null) {
  const targetName = runtimeName || workloadId;
  const matches = parseRuntimeContainerIdentityRecords(result).filter(
    (container) =>
      container.names.includes(targetName) &&
      (targetName === workloadId || container.workload_id === workloadId),
  );
  if (matches.length > 1) {
    throw new Error(`Runtime inventory contains multiple identities for ${workloadId}.`);
  }
  return matches[0] || null;
}

export function parseRuntimeContainerState(result, targetName) {
  const matches = [];
  for (const record of parseRuntimeJsonRecords(result, 'container')) {
    const rawNames = record.Names ?? record.Name ?? record.name ?? record.names;
    const names = (
      Array.isArray(rawNames) ? rawNames : typeof rawNames === 'string' ? rawNames.split(',') : []
    )
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''));
    if (!names.includes(targetName)) continue;

    const state = record.State ?? record.state;
    const status = record.Status ?? record.status;
    const raw = typeof state === 'string' ? state : typeof status === 'string' ? status : '';
    const normalized = raw.trim().toLowerCase();
    if (['running', 'up', 'started'].includes(normalized) || normalized.startsWith('up ')) {
      matches.push('running');
    } else if (
      ['created', 'exited', 'stopped', 'dead'].includes(normalized) ||
      /^(exited|stopped|created|dead)\b/.test(normalized)
    ) {
      matches.push('stopped');
    } else {
      throw new Error(`Runtime state for ${targetName} is not safely understood.`);
    }
  }
  if (matches.length !== 1) {
    throw new Error(`Expected exactly one runtime record for ${targetName}.`);
  }
  return matches[0];
}

export async function removeRuntimeWorkloadWithCompensation(
  runtimePlugin,
  workloadId,
  invoke = pluginOperation,
  expectedRuntimeId = null,
  expectedRuntimeState = null,
  runtimeName = null,
) {
  const targetName = runtimeName || workloadId;
  const initialInventory = await invoke(runtimePlugin, 'list', {});
  const initialIdentity = runtimeContainerIdentityForWorkload(
    initialInventory,
    workloadId,
    runtimeName,
  );
  if (!initialIdentity) {
    return { presentBefore: false, removed: false, wasRunning: false };
  }

  if (expectedRuntimeId && initialIdentity?.expected_runtime_id !== expectedRuntimeId) {
    throw new Error(
      `Runtime identity for ${workloadId} changed after preview. Plan again before removing it.`,
    );
  }
  const initialState = parseRuntimeContainerState(initialInventory, targetName);
  if (expectedRuntimeState && initialState !== expectedRuntimeState) {
    throw new Error(
      `Runtime state for ${workloadId} changed after preview. Plan again before removing it.`,
    );
  }
  const runtimeId = expectedRuntimeId || initialIdentity?.expected_runtime_id || null;
  const identityInput = {
    ...runtimeTargetInput(workloadId, runtimeName),
    ...(runtimeId ? { expected_runtime_id: runtimeId } : {}),
  };

  const wasRunning = initialState === 'running';
  if (wasRunning) {
    try {
      await invoke(runtimePlugin, 'stop', {
        ...identityInput,
        ...(runtimeId ? { expected_runtime_state: 'running' } : {}),
      });
    } catch (stopError) {
      let afterStop;
      try {
        afterStop = await invoke(runtimePlugin, 'list', {});
      } catch (inspectError) {
        throw new Error(
          `${errorMessage(stopError, 'Could not stop the workload.')}; its state could not be verified: ${errorMessage(inspectError, 'runtime inventory failed')}.`,
        );
      }
      if (!runtimeContainerIdentityForWorkload(afterStop, workloadId, runtimeName)) {
        return { presentBefore: true, removed: true, wasRunning, responseLost: true };
      }
      if (
        runtimeId &&
        runtimeContainerIdentityForWorkload(afterStop, workloadId, runtimeName)
          ?.expected_runtime_id !== runtimeId
      ) {
        throw new Error(
          `Runtime identity for ${workloadId} changed while stopping; leaving it untouched.`,
        );
      }
      if (parseRuntimeContainerState(afterStop, targetName) === 'running') throw stopError;
    }
  }

  try {
    await invoke(runtimePlugin, 'remove', {
      ...identityInput,
      ...(runtimeId ? { expected_runtime_state: wasRunning ? 'stopped' : initialState } : {}),
    });
  } catch (removeError) {
    const failure = removeError instanceof Error ? removeError : new Error(String(removeError));
    let afterRemove;
    try {
      afterRemove = await invoke(runtimePlugin, 'list', {});
    } catch (inspectError) {
      throw new Error(
        `${errorMessage(removeError, 'Could not remove the workload.')}; removal state could not be verified: ${errorMessage(inspectError, 'runtime inventory failed')}.`,
      );
    }
    if (!runtimeContainerIdentityForWorkload(afterRemove, workloadId, runtimeName)) {
      return { presentBefore: true, removed: true, wasRunning, responseLost: true };
    }
    if (
      runtimeId &&
      runtimeContainerIdentityForWorkload(afterRemove, workloadId, runtimeName)
        ?.expected_runtime_id !== runtimeId
    ) {
      throw new Error(
        `Runtime identity for ${workloadId} changed during removal; leaving it untouched.`,
      );
    }
    if (wasRunning && parseRuntimeContainerState(afterRemove, targetName) === 'stopped') {
      try {
        await invoke(runtimePlugin, 'start', runtimeTargetInput(workloadId, runtimeName));
        failure.workloadRestored = true;
      } catch (restartError) {
        throw new Error(
          `${errorMessage(failure, 'Could not remove the workload.')}; restart compensation also failed: ${errorMessage(restartError, 'runtime restart failed')}.`,
        );
      }
    }
    failure.workloadStopped = wasRunning;
    throw failure;
  }
  return { presentBefore: true, removed: true, wasRunning };
}

export function parseRuntimeNetworkNamesStrict(result) {
  const names = [];
  for (const record of parseRuntimeJsonRecords(result, 'network')) {
    const name = record.Name ?? record.name;
    if (typeof name !== 'string' || name.trim().length === 0 || name.trim().length > 128) {
      throw new Error('Runtime returned a network without a usable name.');
    }
    names.push(name.trim());
  }
  return [...new Set(names)];
}

export function planStackDecommission(
  appIds,
  networks,
  containerInventory,
  networkInventory,
  retainedNetworks = new Set(),
) {
  if (
    !Array.isArray(networks) ||
    networks.length === 0 ||
    networks.some((network) => typeof network !== 'string' || !network)
  ) {
    throw new Error('Stack network metadata is missing or invalid.');
  }
  const plannedIds = new Set();
  const containersToRemove = [];
  const containersAlreadyAbsent = [];
  for (const id of appIds) {
    const matches = containerInventory.filter((container) => container.names.includes(id));
    if (matches.length > 1) {
      throw new Error(`Expected exactly one runtime identity for ${id}.`);
    }
    if (matches.length === 0) {
      containersAlreadyAbsent.push(id);
      continue;
    }
    const [container] = matches;
    if (
      !/^[a-f\d]{64}$/i.test(container.expected_runtime_id) ||
      !['running', 'stopped'].includes(container.runtimeState) ||
      plannedIds.has(container.expected_runtime_id)
    ) {
      throw new Error(`Runtime identity for ${id} is missing, duplicated, or invalid.`);
    }
    plannedIds.add(container.expected_runtime_id);
    containersToRemove.push({
      id,
      expected_runtime_id: container.expected_runtime_id,
      runtimeState: container.runtimeState,
    });
  }
  return {
    containersToRemove,
    containersAlreadyAbsent,
    networksToRemove: [...new Set(networks)].filter(
      (network) => networkInventory.has(network) && !retainedNetworks.has(network),
    ),
  };
}

export async function preflightStackDecommission(
  stack,
  catalog,
  plan,
  purgePlan,
  invoke = pluginOperation,
) {
  const runtimePlugin = runtimePluginId(stack.runtime);
  const workloadIds = new Set([
    ...plan.containersToRemove.map((workload) => workload.id),
    ...purgePlan.map((workload) => workload.id),
  ]);

  // These are read-only authorization and schema checks. Complete every one before the caller
  // stops a container, removes a network, purges data, or edits persistent metadata.
  for (const id of plan.networksToRemove) {
    await invoke(runtimePlugin, 'preflight_network', { id });
  }
  for (const id of workloadIds) {
    const entry = catalog.find((candidate) => candidate?.id === id);
    const image = entry?.package?.image;
    if (typeof image !== 'string' || !image) {
      throw new Error(`Cannot safely preflight ${id}: its immutable catalog image is unavailable.`);
    }
    // preflight_create uses the same containers.manage capability and container resource as
    // stop/remove/purge, without contacting the container runtime or changing the workload.
    await invoke(runtimePlugin, 'preflight_create', { id, image });
  }
  for (const id of stack.app_ids) {
    await invoke('apps.core', 'preflight_workload', { id });
    await invoke('apps.core', 'preflight_catalog', { id });
  }
  await invoke('apps.core', 'preflight_stack', { id: stack.id });
}

export function planStackManagedVolumePurge(appIds, runtime, catalog, stackId = null) {
  if (!['docker', 'podman'].includes(runtime)) return [];
  const seen = new Set();
  const workloads = [];
  const shared = new Map();
  for (const id of appIds) {
    if (typeof id !== 'string' || !id || seen.has(id)) {
      throw new Error('Stack contains a missing or duplicate workload ID.');
    }
    seen.add(id);
    const entry = catalog.find((candidate) => candidate.id === id);
    if (!entry || entry.runtime !== runtime) {
      throw new Error(`Workload ${id} is missing or uses a different runtime.`);
    }
    const volumes = entry.package?.deployment?.volumes ?? [];
    if (!Array.isArray(volumes)) {
      throw new Error(`Managed volume declarations for ${id} are invalid.`);
    }
    const declaredVolumes = volumes.map((volume) => {
      if (
        !volume ||
        typeof volume.name !== 'string' ||
        typeof volume.mount_path !== 'string' ||
        (volume.storage_root != null && typeof volume.storage_root !== 'string') ||
        volume.apfs != null
      ) {
        throw new Error(`Managed volume declarations for ${id} are incomplete.`);
      }
      const declared = {
        name: volume.name,
        mount_path: volume.mount_path,
      };
      if (volume.storage_root) declared.storage_root = volume.storage_root;
      if (volume.shared_scope != null) {
        if (
          typeof volume.shared_scope !== 'string' ||
          !stackId ||
          volume.shared_scope !== stackId
        ) {
          throw new Error(
            `Shared volume ${volume.name} can only be purged through its complete owning stack.`,
          );
        }
        declared.shared_scope = volume.shared_scope;
        const key = `${volume.storage_root || 'default'}\0${volume.shared_scope}\0${volume.name}`;
        const existing = shared.get(key);
        if (existing) {
          const stableOptions = (value) =>
            JSON.stringify({
              storage_root: value.storage_root ?? null,
              btrfs_compression: value.btrfs_compression ?? null,
              owner_uid: value.owner_uid ?? null,
              owner_gid: value.owner_gid ?? null,
            });
          if (stableOptions(existing.source) !== stableOptions(volume)) {
            throw new Error(`Shared volume ${volume.name} has conflicting storage policies.`);
          }
          existing.members.add(id);
        } else {
          shared.set(key, { source: volume, members: new Set([id]) });
          workloads.push({ id, volumes: [declared], stack_id: stackId });
        }
        return null;
      }
      return declared;
    });
    const ownedVolumes = declaredVolumes.filter(Boolean);
    if (ownedVolumes.length) workloads.push({ id, volumes: ownedVolumes });
  }
  if (shared.size) {
    const stackMembers = new Set(appIds);
    for (const [key, reference] of shared) {
      const [root, scope, name] = key.split('\0');
      const externalReferences = catalog.flatMap((entry) =>
        (entry.package?.deployment?.volumes || [])
          .filter(
            (volume) =>
              volume?.shared_scope === scope &&
              volume?.name === name &&
              (volume.storage_root || 'default') === root,
          )
          .map(() => entry.id),
      );
      if (
        externalReferences.some((id) => !stackMembers.has(id)) ||
        [...reference.members].some((id) => !stackMembers.has(id))
      ) {
        throw new Error(`Shared volume ${name} is referenced outside stack ${scope}.`);
      }
    }
  }
  return workloads;
}

export function runtimePluginAvailable(runtime) {
  return state.visiblePluginIds?.has(runtimePluginId(runtime)) ?? false;
}

export async function loadRuntimeOperationSets() {
  // Do not gate runtime discovery on the cached plugin inventory. Apps can be opened before
  // bootstrap refresh has populated `visiblePluginIds`; the API remains the authority and
  // applies `plugin.view` to every request below.
  const runtimes = ['docker', 'podman', 'apple_container'];
  const results = await Promise.all(
    runtimes.map(async (runtime) => {
      try {
        const operations = await json(
          `/api/v1/plugins/${encodeURIComponent(runtimePluginId(runtime))}/operations`,
        );
        return [runtime, new Set(operations.map((operation) => operation.id))];
      } catch (error) {
        // Missing or hidden optional providers expose no operations. The API enforces
        // `plugin.view`, so querying a known optional ID does not bypass plugin visibility.
        if (error.status === 403 || error.status === 404) return [runtime, new Set()];
        throw error;
      }
    }),
  );
  return new Map(results);
}

export function runtimeSupports(runtimeOperations, runtime, ...operations) {
  const available = runtimeOperations.get(runtime);
  return Boolean(available) && operations.every((operation) => available.has(operation));
}

export function canEditInstalledComposeStack(runtimeOperations, runtime) {
  return (
    ['docker', 'podman'].includes(runtime) &&
    runtimeSupports(runtimeOperations, runtime, 'list', 'list_networks')
  );
}

export function runtimeSupportsStack(runtimeOperations, runtime) {
  return (
    runtimeSupports(runtimeOperations, runtime, 'ensure_network', 'start', 'stop', 'restart') &&
    (runtime === 'apple_container' ||
      runtimeSupports(runtimeOperations, runtime, 'connect_network'))
  );
}

export const COMPOSE_RECONCILIATION_RUNTIME_OPERATIONS = Object.freeze([
  'list',
  'list_networks',
  'ensure_network',
  'remove_network',
  'pull_image',
  'preflight_pull',
  'preflight_create',
  'create',
  'connect_network',
  'start',
  'stop',
  'restart',
  'rename',
  'remove',
]);

export function runtimeSupportsComposeReconciliation(runtimeOperations, runtime) {
  return (
    ['docker', 'podman'].includes(runtime) &&
    runtimeSupports(runtimeOperations, runtime, ...COMPOSE_RECONCILIATION_RUNTIME_OPERATIONS)
  );
}
