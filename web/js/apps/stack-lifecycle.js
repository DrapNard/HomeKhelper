// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderAppsManager } from './manager.js';
import {
  parseRuntimeContainerNames,
  parseRuntimeContainerState,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeTargetInput,
} from './runtime.js';
import { stackNetworkIds } from './stack-membership.js';
import { errorMessage, toast } from '../shell/router.js';

export function managedVolumeRetirementReceiptMatches(copy, entryId, volume) {
  const destinationRoot = volume.storage_root || 'default';
  return (
    copy?.container === entryId &&
    copy?.volume === volume.name &&
    copy?.destination_verified === true &&
    copy?.source_present === true &&
    copy?.target_root === destinationRoot &&
    copy?.source_root !== copy?.target_root &&
    typeof copy?.target_subvolume_uuid === 'string' &&
    copy.target_subvolume_uuid.length > 0
  );
}

export async function renderManagedVolumeRetirementWorkspace(root, entry) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in';
  const title = document.createElement('h2');
  title.textContent = `Review migrated storage · ${entry.name}`;
  const explanation = document.createElement('p');
  explanation.textContent =
    'The old volume remains until you verify its exact destination and confirm retirement. A copy receipt alone never removes data.';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to applications';
  back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  editor.append(title, explanation, back);
  root.append(editor);

  const declaredVolumes = entry.package?.deployment?.volumes || [];
  if (!declaredVolumes.length) {
    const empty = document.createElement('p');
    empty.textContent = 'This application has no managed volumes.';
    editor.append(empty);
    return;
  }
  const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
    container: entry.id,
  });
  for (const volume of declaredVolumes) {
    const receipt = receipts.find((copy) =>
      managedVolumeRetirementReceiptMatches(copy, entry.id, volume),
    );
    const row = document.createElement('article');
    row.className = 'ui-card';
    const heading = document.createElement('h3');
    heading.textContent = volume.name;
    const status = document.createElement('p');
    if (!receipt) {
      status.textContent =
        'No verified migration receipt matches this app volume and its current destination.';
      row.append(heading, status);
      editor.append(row);
      continue;
    }
    status.textContent = `Verified destination: ${receipt.target_root} · source: ${receipt.source_root} · UUID: ${receipt.target_subvolume_uuid}`;
    const action = document.createElement('button');
    action.type = 'button';
    action.className = 'ui-button ui-button--danger';
    action.textContent = 'Retire old source…';
    action.onclick = async () => {
      action.disabled = true;
      try {
        const phrase = `RETIRE OLD MANAGED VOLUME ${entry.id}/${volume.name} FROM ${receipt.source_root} AFTER COPY TO ${receipt.target_root} UUID ${receipt.target_subvolume_uuid}`;
        const typed = window.prompt(
          `This permanently removes only the old source subvolume. Type the full phrase to continue:\n\n${phrase}`,
        );
        if (typed !== phrase) {
          toast('Retirement cancelled. The source volume is unchanged.');
          action.disabled = false;
          return;
        }
        if (
          !window.confirm(
            `Retire ${receipt.source_root}/${entry.id}/${volume.name}? The verified destination on ${receipt.target_root} will be retained.`,
          )
        ) {
          action.disabled = false;
          return;
        }
        await pluginOperation('storage.core', 'retire_managed_volume', {
          runtime: entry.runtime,
          container: entry.id,
          volume: volume.name,
          source_root: receipt.source_root,
          target_root: receipt.target_root,
          target_subvolume_uuid: receipt.target_subvolume_uuid,
          confirmation: phrase,
        });
        toast(`Old source for ${volume.name} retired. Destination retained.`);
        await renderManagedVolumeRetirementWorkspace(root, entry);
      } catch (error) {
        toast(errorMessage(error, 'Could not retire this source volume.'));
        action.disabled = false;
      }
    };
    row.append(heading, status, action);
    editor.append(row);
  }
}

export async function runStackLifecycle(
  root,
  stack,
  action,
  trigger,
  invoke = pluginOperation,
  waitForDependency = waitForComposeDependency,
) {
  trigger.disabled = true;
  const runtimePlugin = runtimePluginId(stack.runtime);
  const changed = new Set();
  const attempted = new Set();
  let ordered = [];
  try {
    if (!['start', 'stop', 'restart'].includes(action)) {
      throw new Error('Unsupported stack lifecycle action.');
    }
    const [catalog, inventory, stacks] = await Promise.all([
      invoke('apps.core', 'list_catalog', {}),
      invoke(runtimePlugin, 'list', {}),
      invoke('apps.core', 'list_stacks', {}),
    ]);
    if (!Array.isArray(catalog) || !Array.isArray(stacks)) {
      throw new Error('Catalog or stack inventory is malformed.');
    }
    const currentStack = stacks.find((candidate) => candidate?.id === stack.id);
    if (
      !currentStack ||
      currentStack.runtime !== stack.runtime ||
      JSON.stringify(stackNetworkIds(currentStack)) !== JSON.stringify(stackNetworkIds(stack)) ||
      JSON.stringify([...currentStack.app_ids].sort()) !== JSON.stringify([...stack.app_ids].sort())
    ) {
      throw new Error('Stack membership changed. Reopen the stack before changing its workloads.');
    }
    const stackIds = new Set(stack.app_ids);
    const workloads = stack.app_ids.map((id) => {
      const matches = catalog.filter((entry) => entry?.id === id);
      if (
        matches.length !== 1 ||
        matches[0].runtime !== stack.runtime ||
        !matches[0].package?.deployment
      ) {
        throw new Error(`Workload ${id} has no unique catalog deployment for this runtime.`);
      }
      const deployment = matches[0].package.deployment;
      const dependencies = composeDependencyDefinitions(deployment);
      const outsideStack = dependencies.find(({ service }) => !stackIds.has(service));
      if (outsideStack) {
        throw new Error(`${id} depends on ${outsideStack.service}, which is outside this stack.`);
      }
      return { id, runtime_name: runtimeNameForDeployment(deployment), dependencies, state: null };
    });
    ordered = orderComposeItemsByDependencies(workloads, (item) =>
      item.dependencies.map(({ service }) => service),
    );
    for (const workload of ordered) {
      const identity = runtimeContainerIdentityForWorkload(
        inventory,
        workload.id,
        workload.runtime_name,
      );
      if (!identity) {
        throw new Error(
          `Workload ${workload.id} is missing from the runtime. Repair it from Compose before changing the stack.`,
        );
      }
      workload.state = parseRuntimeContainerState(inventory, workload.runtime_name || workload.id);
    }
    const workloadsToStart = new Set(stackLifecycleStartWorkloadIds(action, ordered));

    const startInDependencyOrder = async () => {
      for (const workload of ordered) {
        if (!workloadsToStart.has(workload.id)) continue;
        if (workload.state === 'running') continue;
        for (const dependency of workload.dependencies) {
          const dependencyWorkload = ordered.find((item) => item.id === dependency.service);
          await waitForDependency(
            runtimePlugin,
            dependency.service,
            dependency.condition,
            undefined,
            dependencyWorkload?.runtime_name,
          );
        }
        attempted.add(workload.id);
        await invoke(
          runtimePlugin,
          'start',
          runtimeTargetInput(workload.id, workload.runtime_name),
        );
        changed.add(workload.id);
      }
    };

    if (action === 'stop') {
      for (const workload of ordered.slice().reverse()) {
        if (workload.state !== 'running') continue;
        attempted.add(workload.id);
        await invoke(runtimePlugin, 'stop', runtimeTargetInput(workload.id, workload.runtime_name));
        changed.add(workload.id);
      }
    } else if (action === 'start') {
      await startInDependencyOrder();
    } else {
      for (const workload of ordered.slice().reverse()) {
        if (workload.state !== 'running') continue;
        attempted.add(workload.id);
        await invoke(runtimePlugin, 'stop', runtimeTargetInput(workload.id, workload.runtime_name));
        changed.add(workload.id);
      }
      // The stop pass is complete before any service starts again, then readiness gates each
      // dependent so a restart does not race a database/cache that is still recovering.
      for (const workload of ordered) {
        if (workloadsToStart.has(workload.id)) workload.state = 'stopped';
      }
      await startInDependencyOrder();
    }
    const finalInventory = await invoke(runtimePlugin, 'list', {});
    for (const workload of ordered) {
      const expected = workloadsToStart.has(workload.id) ? 'running' : 'stopped';
      const actual = runtimeContainerIdentityForWorkload(
        finalInventory,
        workload.id,
        workload.runtime_name,
      )
        ? parseRuntimeContainerState(finalInventory, workload.runtime_name || workload.id)
        : 'missing';
      if (actual !== expected) {
        throw new Error(
          `${stack.name}: ${workload.id} is ${actual} after ${action}; expected ${expected}. Check the live stack before retrying.`,
        );
      }
    }
    toast(
      changed.size
        ? `${stack.name}: ${action} completed for ${changed.size} workload${changed.size === 1 ? '' : 's'}`
        : `${stack.name}: all workloads were already ${workloadsToStart.size ? 'running' : 'stopped'}`,
    );
  } catch (error) {
    const progress = changed.size
      ? ` Workloads changed before failure: ${[...changed].join(', ')}. Inspect the live stack state before retrying.`
      : '';
    let observation = '';
    if (attempted.size) {
      try {
        const liveInventory = await invoke(runtimePlugin, 'list', {});
        const liveStates = [...attempted].map((id) => {
          const workload = ordered.find((item) => item.id === id);
          const runtimeName = workload?.runtime_name || null;
          const exists = runtimeContainerIdentityForWorkload(liveInventory, id, runtimeName);
          return `${id}: ${exists ? parseRuntimeContainerState(liveInventory, runtimeName || id) : 'missing'}`;
        });
        observation = ` Live runtime state: ${liveStates.join(', ')}.`;
      } catch {
        observation = ' The runtime state could not be re-read; inspect it before retrying.';
      }
    }
    toast(
      `${errorMessage(error, `${stack.name}: could not ${action} all workloads.`)}${progress}${observation}`,
    );
  } finally {
    trigger.disabled = false;
  }
}

export function stackLifecycleStartWorkloadIds(action, workloads) {
  if (action === 'restart') {
    return workloads
      .filter((workload) => workload.state === 'running')
      .map((workload) => workload.id);
  }
  if (action === 'start') return workloads.map((workload) => workload.id);
  return [];
}

export function buildInstalledStackComposeDocument(stack, catalog) {
  if (!['docker', 'podman'].includes(stack.runtime)) {
    throw new Error('Compose definition editing currently supports Docker and Podman stacks.');
  }
  const prefix = `${stack.id}-`;
  const entries = new Map(catalog.map((entry) => [entry.id, entry]));
  const services = {};
  const networks = {};
  const volumes = {};
  const volumeOwners = new Map();
  for (const id of stack.app_ids) {
    if (!id.startsWith(prefix)) {
      throw new Error(
        `Stack member ${id} does not follow the ${stack.id}-service naming scheme, so it cannot be round-tripped safely as Compose.`,
      );
    }
    const serviceName = id.slice(prefix.length);
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(serviceName) || services[serviceName]) {
      throw new Error(`Stack member ${id} has an invalid or duplicate Compose service name.`);
    }
    const entry = entries.get(id);
    const image = entry?.package?.image;
    if (
      !entry ||
      entry.runtime !== stack.runtime ||
      typeof image !== 'string' ||
      !/^.+@sha256:[a-fA-F0-9]{64}$/.test(image)
    ) {
      throw new Error(`Stack member ${id} has no safe, digest-pinned catalog definition.`);
    }
    const deployment = entry.package.deployment || {};
    const service = { image };
    if (Array.isArray(deployment.command) && deployment.command.length) {
      service.command = deployment.command;
    }
    const serviceNetworks = new Set(
      (deployment.networks || []).map((network) => network?.name).filter(Boolean),
    );
    if (!serviceNetworks.size && stackNetworkIds(stack)[0]) {
      serviceNetworks.add(stackNetworkIds(stack)[0]);
    }
    for (const network of deployment.networks || []) {
      if (typeof network?.name !== 'string') {
        throw new Error(`Network metadata for ${id} is invalid.`);
      }
      serviceNetworks.add(network.name);
    }
    const composeNetworks = [];
    for (const network of serviceNetworks) {
      if (!network.startsWith(prefix)) {
        throw new Error(
          `Network ${network} is outside the ${stack.id}- namespace; edit its membership in the stack settings before using the Compose editor.`,
        );
      }
      const composeName = network.slice(prefix.length);
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(composeName)) {
        throw new Error(`Network ${network} has no safe Compose name.`);
      }
      composeNetworks.push(composeName);
      networks[composeName] = {};
    }
    service.networks = composeNetworks;
    const dependencies = composeDependencyDefinitions(deployment);
    if (dependencies.length) {
      const rendered = dependencies.map(({ service: dependencyId, condition }) => {
        if (!dependencyId.startsWith(prefix)) {
          throw new Error(
            `Dependency ${dependencyId} for ${id} is outside the ${stack.id} Compose stack.`,
          );
        }
        const dependencyName = dependencyId.slice(prefix.length);
        if (!services[dependencyName] && !stack.app_ids.includes(dependencyId)) {
          throw new Error(`Dependency ${dependencyId} is not a member of stack ${stack.id}.`);
        }
        return { service: dependencyName, condition };
      });
      if (rendered.every((dependency) => dependency.condition === 'service_started')) {
        service.depends_on = rendered.map((dependency) => dependency.service);
      } else {
        service.depends_on = Object.fromEntries(
          rendered.map(({ service: dependency, condition }) => [dependency, { condition }]),
        );
      }
    }
    service.ports = [];
    service.expose = [];
    for (const port of deployment.ports || []) {
      if (
        (port.host_port != null &&
          (!Number.isInteger(port.host_port) || port.host_port < 1 || port.host_port > 65535)) ||
        !Number.isInteger(port.container_port) ||
        port.container_port < 1 ||
        port.container_port > 65535 ||
        !['tcp', 'udp'].includes(port.protocol)
      ) {
        throw new Error(
          `Port metadata for ${id} cannot be represented by the safe Compose subset.`,
        );
      }
      const protocol = port.protocol === 'udp' ? '/udp' : '';
      if (port.host_port == null) {
        service.expose.push(`${port.container_port}${protocol}`);
      } else {
        service.ports.push(`${port.host_port}:${port.container_port}${protocol}`);
      }
    }
    service.volumes = [];
    for (const volume of deployment.volumes || []) {
      const volumeOwner = volumeOwners.get(volume.name);
      const sharedScope = volume.shared_scope || null;
      const volumeOptions = {
        sharedScope,
        storageRoot: volume.storage_root || 'default',
        btrfsCompression: volume.btrfs_compression || null,
        ownerUid: volume.owner_uid ?? null,
        ownerGid: volume.owner_gid ?? null,
        apfs: volume.apfs ?? null,
      };
      if (!volumeOwner) {
        volumeOwners.set(volume.name, {
          id,
          sharedScope,
          options: volumeOptions,
        });
      } else if (
        !volume.shared_scope ||
        volume.shared_scope !== stack.id ||
        volumeOwner.sharedScope !== sharedScope ||
        JSON.stringify(volumeOwner.options) !== JSON.stringify(volumeOptions)
      ) {
        throw new Error(
          `Volume ${volume.name} has inconsistent shared-volume identity or creation options.`,
        );
      }
      service.volumes.push(`${volume.name}:${volume.mount_path}${volume.read_only ? ':ro' : ''}`);
      const options = {};
      if (volume.storage_root) options.storage_root = volume.storage_root;
      if (volume.btrfs_compression) options.btrfs_compression = volume.btrfs_compression;
      if (volume.owner_uid != null) options.owner_uid = volume.owner_uid;
      if (volume.owner_gid != null) options.owner_gid = volume.owner_gid;
      if (volume.apfs) options.apfs = volume.apfs;
      if (volume.shared_scope) {
        if (volume.shared_scope !== stack.id) {
          throw new Error(`Volume ${volume.name} belongs to a different Compose stack.`);
        }
        options.shared_scope = volume.shared_scope;
      }
      volumes[volume.name] = Object.keys(options).length ? { 'x-homekhelper': options } : {};
    }
    const secrets = {};
    for (const secret of deployment.secret_environment || []) {
      secrets[secret.environment] = secret.secret_ref;
    }
    const serviceOptions = {};
    if (typeof entry.description === 'string') {
      serviceOptions.description = entry.description;
    }
    if (Object.keys(secrets).length) serviceOptions.secret_environment = secrets;
    if (deployment.devices?.length) {
      serviceOptions.devices = deployment.devices.map((device) => ({
        host_path: device.host_path,
        read_only: device.read_only !== false,
      }));
    }
    if (Object.keys(serviceOptions).length) service['x-homekhelper'] = serviceOptions;
    services[serviceName] = service;
  }
  if (!Object.keys(services).length)
    throw new Error('This stack has no installed Compose workloads.');
  return JSON.stringify(
    {
      services,
      ...(Object.keys(networks).length ? { networks } : {}),
      ...(Object.keys(volumes).length ? { volumes } : {}),
    },
    null,
    2,
  );
}

export function orderComposeItemsByDependencies(items, dependenciesFor, reverse = false) {
  const byId = new Map(items.map((item) => [item.id, item]));
  if (byId.size !== items.length) throw new Error('Compose workload identifiers are duplicated.');
  const remaining = new Set(byId.keys());
  const ordered = [];
  while (remaining.size) {
    const next = items.find((item) => {
      if (!remaining.has(item.id)) return false;
      return dependenciesFor(item).every((id) => !remaining.has(id));
    });
    if (!next) throw new Error('Compose workload dependencies contain a cycle.');
    remaining.delete(next.id);
    ordered.push(next);
  }
  return reverse ? ordered.reverse() : ordered;
}

export function composeDependencyDefinitions(deployment) {
  const serviceIds = deployment?.depends_on || [];
  const configured = deployment?.dependency_conditions || [];
  if (!Array.isArray(serviceIds) || !Array.isArray(configured)) {
    throw new Error('Compose dependency metadata is invalid.');
  }
  const conditions = new Map();
  for (const item of configured) {
    if (
      !item ||
      typeof item.service !== 'string' ||
      !['service_started', 'service_healthy', 'service_completed_successfully'].includes(
        item.condition,
      ) ||
      conditions.has(item.service)
    ) {
      throw new Error('Compose dependency condition metadata is invalid.');
    }
    conditions.set(item.service, item.condition);
  }
  const seen = new Set();
  return serviceIds.map((service) => {
    if (typeof service !== 'string' || seen.has(service)) {
      throw new Error('Compose dependency identifiers are invalid.');
    }
    seen.add(service);
    return { service, condition: conditions.get(service) || 'service_started' };
  });
}

export function composeShouldWaitForDependencies(item) {
  return item.action === 'create' || item.runtimeState !== 'stopped';
}

export function parseRuntimeInspection(result, workloadId) {
  const output = typeof result?.output === 'string' ? result.output : '';
  let record;
  try {
    record = JSON.parse(output);
  } catch {
    throw new Error(`Runtime inspection for ${workloadId} returned malformed JSON.`);
  }
  if (
    !record ||
    Array.isArray(record) ||
    !['created', 'running', 'paused', 'restarting', 'exited', 'dead', 'removing'].includes(
      record.state,
    ) ||
    !Number.isInteger(record.exit_code) ||
    record.exit_code < 0 ||
    record.exit_code > 255 ||
    typeof record.has_healthcheck !== 'boolean' ||
    !(
      record.health_status === null ||
      ['starting', 'healthy', 'unhealthy'].includes(record.health_status)
    ) ||
    (record.has_healthcheck && record.health_status === null) ||
    (!record.has_healthcheck && record.health_status !== null)
  ) {
    throw new Error(`Runtime inspection for ${workloadId} returned invalid readiness fields.`);
  }
  return record;
}

export async function waitForComposeDependency(
  runtimePlugin,
  workloadId,
  condition,
  timeoutOverrideMs,
  runtimeName = null,
) {
  const defaultTimeoutMs = condition === 'service_completed_successfully' ? 300_000 : 120_000;
  const timeoutMs = timeoutOverrideMs ?? defaultTimeoutMs;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > defaultTimeoutMs) {
    throw new Error('Compose dependency wait timeout is outside its allowed bound.');
  }
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(
        `${workloadId} did not satisfy ${condition} before the bounded wait expired.`,
      );
    }
    let timeoutHandle;
    const inspectRequest = pluginOperation(
      runtimePlugin,
      'inspect',
      runtimeTargetInput(workloadId, runtimeName),
    );
    const inspectionResult = await Promise.race([
      inspectRequest,
      new Promise((_, reject) => {
        timeoutHandle = setTimeout(
          () => reject(new Error(`Inspecting ${workloadId} exceeded its readiness wait budget.`)),
          remainingMs,
        );
      }),
    ]).finally(() => clearTimeout(timeoutHandle));
    const inspection = parseRuntimeInspection(inspectionResult, workloadId);
    if (condition === 'service_started' && inspection.state === 'running') return;
    if (condition === 'service_healthy') {
      if (!inspection.has_healthcheck) {
        throw new Error(
          `${workloadId} has no configured healthcheck; service_healthy cannot be satisfied.`,
        );
      }
      if (inspection.state === 'exited' || inspection.state === 'dead') {
        throw new Error(`${workloadId} stopped before becoming healthy.`);
      }
      if (inspection.health_status === 'healthy' && inspection.state === 'running') return;
      if (inspection.health_status === 'unhealthy') {
        throw new Error(`${workloadId} is unhealthy; service_healthy cannot be satisfied.`);
      }
    }
    if (condition === 'service_completed_successfully') {
      if (inspection.state === 'exited') {
        if (inspection.exit_code === 0) return;
        throw new Error(`${workloadId} completed with exit code ${inspection.exit_code}.`);
      }
      if (inspection.state === 'dead' || inspection.state === 'removing') {
        throw new Error(`${workloadId} entered ${inspection.state} before successful completion.`);
      }
    }
    if (
      condition === 'service_started' &&
      ['exited', 'dead', 'removing'].includes(inspection.state)
    ) {
      throw new Error(`${workloadId} entered ${inspection.state} before it started.`);
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `${workloadId} did not satisfy ${condition} before the bounded wait expired.`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, Math.min(1000, deadline - Date.now())));
  }
}

export function stackWorkloadRuntimeStatus(inventory, workloadId, runtimeName = null) {
  if (runtimeName) {
    if (!runtimeContainerIdentityForWorkload(inventory, workloadId, runtimeName)) return 'missing';
  } else if (!parseRuntimeContainerNames(inventory).includes(workloadId)) {
    return 'missing';
  }
  return parseRuntimeContainerState(inventory, runtimeName || workloadId);
}

export function composeFailureInspectionRows(actions, snapshot) {
  if (!Array.isArray(actions)) return [];
  const recordState = (result, records) => {
    if (!result?.available || !Array.isArray(result.value)) return 'unknown';
    return result.value.some((record) => record?.id === records) ? 'present' : 'missing';
  };
  return actions.map((action) => {
    let runtime = 'unknown';
    if (snapshot.runtime?.available) {
      try {
        runtime = stackWorkloadRuntimeStatus(snapshot.runtime.value, action.id);
      } catch {
        runtime = 'unknown';
      }
    }
    let membership = 'unknown';
    if (snapshot.stacks?.available && Array.isArray(snapshot.stacks.value)) {
      const installedStack = snapshot.stacks.value.find(
        (candidate) => candidate?.id === (action.stackId || snapshot.stackId),
      );
      membership = installedStack
        ? installedStack.app_ids?.includes(action.id)
          ? 'member'
          : 'not a member'
        : 'stack missing';
    }
    return {
      id: action.id,
      runtime,
      catalog: recordState(snapshot.catalog, action.id),
      launcher: recordState(snapshot.apps, action.id),
      membership,
    };
  });
}
