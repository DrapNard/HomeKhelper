// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderContainerLogs } from './container-logs.js';
import { renderAppsManager } from './manager.js';
import {
  parseRuntimeContainerIdentityRecords,
  parseRuntimeNetworkNamesStrict,
  planStackDecommission,
  planStackManagedVolumePurge,
  pluginOperation,
  preflightStackDecommission,
  removeRuntimeWorkloadWithCompensation,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeSupports,
  runtimeTargetInput,
} from './runtime.js';
import { stackWorkloadRuntimeStatus } from './stack-lifecycle.js';
import { managerTextField, stackNetworkIds } from './stack-membership.js';
import {
  planAppProxyRouteRemoval,
  removeAppProxyRoutePlan,
  restoreAppProxyRoutePlan,
} from '../catalog/proxy.js';
import { renderInstalledStackComposeEditor } from '../compose/editors.js';
import { composeRetirementMetadataIsAbsent } from '../compose/workload.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

// Stack metadata is intentionally separate from runtime state. This page makes that boundary
// explicit: it provides the operational lifecycle and a deliberately confirmed decommission
// flow, but it never turns a metadata "Remove stack" click into an implicit data deletion.
export async function renderStackManagementEditor(root, stack, catalog, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Manage ${stack.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Manage the runtime workloads behind this stack. Container data is retained unless it is separately and explicitly purged.';
  const runtimePlugin = runtimePluginId(stack.runtime);
  const packageById = new Map(catalog.map((entry) => [entry.id, entry.package]));
  let runtimeStatuses = new Map();
  let inventoryError = null;
  try {
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    runtimeStatuses = new Map(
      stack.app_ids.map((id) => [
        id,
        stackWorkloadRuntimeStatus(
          inventory,
          id,
          runtimeNameForDeployment(packageById.get(id)?.deployment),
        ),
      ]),
    );
  } catch (error) {
    inventoryError = error;
  }
  if (inventoryError) {
    const unavailable = ui.alert(
      `Runtime status is unavailable. Lifecycle and removal actions are disabled until inventory can be read. ${errorMessage(inventoryError, 'The runtime inventory request failed.')}`,
      { variant: 'warning', icon: 'warning' },
    );
    const retryInventory = ui.button('Refresh status', { variant: 'secondary' });
    retryInventory.onclick = () =>
      renderStackManagementEditor(root, stack, catalog, runtimeOperations).catch((error) =>
        renderPluginError(root, error),
      );
    editor.append(unavailable, retryInventory);
  }
  const workloads = document.createElement('div');
  workloads.className = 'manager-stack-workloads';
  for (const id of stack.app_ids) {
    const runtimeName = runtimeNameForDeployment(packageById.get(id)?.deployment);
    const item = document.createElement('div');
    item.className = 'ui-card manager-stack-workload';
    const name = document.createElement('strong');
    name.textContent = id;
    const runtimeStatus = runtimeStatuses.get(id) || 'unknown';
    const status = document.createElement('span');
    status.className = `ui-badge manager-stack-status manager-stack-status--${runtimeStatus}`;
    status.textContent =
      runtimeStatus === 'running'
        ? 'Running'
        : runtimeStatus === 'stopped'
          ? 'Stopped'
          : runtimeStatus === 'missing'
            ? 'Missing'
            : 'Unknown';
    const heading = document.createElement('div');
    heading.className = 'manager-stack-workload-heading';
    heading.append(name, status);
    const image = document.createElement('span');
    image.className = 'hint';
    image.textContent = packageById.get(id)?.image || 'Catalog package unavailable';
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    for (const [action, label] of [
      ['start', 'Start'],
      ['stop', 'Stop'],
      ['restart', 'Restart'],
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ui-button ui-button--ghost';
      button.textContent = label;
      const stateAllowsAction =
        (action === 'start' && runtimeStatus === 'stopped') ||
        (['stop', 'restart'].includes(action) && runtimeStatus === 'running');
      button.disabled =
        inventoryError !== null ||
        !stateAllowsAction ||
        !runtimeSupports(runtimeOperations, stack.runtime, action);
      button.title = button.disabled
        ? inventoryError
          ? 'Refresh runtime status before managing this workload.'
          : runtimeStatus === 'missing'
            ? 'This workload is absent from the runtime. Use Repair from Compose to recreate it.'
            : runtimeStatus === 'unknown'
              ? 'The runtime state could not be safely identified.'
              : `This action is unavailable while the workload is ${runtimeStatus}.`
        : '';
      button.onclick = async () => {
        button.disabled = true;
        try {
          await pluginOperation(runtimePlugin, action, runtimeTargetInput(id, runtimeName));
          toast(`${id}: ${action} completed`);
        } catch (error) {
          toast(errorMessage(error, `${id}: could not ${action}.`));
        }
        await renderStackManagementEditor(root, stack, catalog, runtimeOperations).catch((error) =>
          renderPluginError(root, error),
        );
      };
      controls.append(button);
    }
    const logs = document.createElement('button');
    logs.type = 'button';
    logs.className = 'ui-button ui-button--ghost';
    logs.textContent = 'Logs';
    logs.disabled =
      inventoryError !== null ||
      runtimeStatus === 'missing' ||
      runtimeStatus === 'unknown' ||
      !runtimeSupports(runtimeOperations, stack.runtime, 'logs');
    logs.onclick = () => renderContainerLogs(root, stack, catalog, runtimeOperations, id);
    const removeWorkload = document.createElement('button');
    removeWorkload.type = 'button';
    removeWorkload.className = 'ui-button ui-button--danger';
    removeWorkload.textContent = 'Remove app';
    removeWorkload.disabled =
      !runtimeSupports(runtimeOperations, stack.runtime, 'list', 'stop', 'remove') ||
      inventoryError !== null ||
      runtimeStatus === 'missing' ||
      runtimeStatus === 'unknown';
    removeWorkload.title = removeWorkload.disabled
      ? 'The installed runtime cannot safely remove this workload.'
      : 'Remove this workload and update its stack metadata. Managed data is a separate choice.';
    removeWorkload.onclick = () =>
      renderStackWorkloadRemovalEditor(root, stack, id, catalog, runtimeOperations);
    controls.append(logs, removeWorkload);
    if (
      runtimeStatus === 'missing' &&
      !inventoryError &&
      packageById.get(id) &&
      ['docker', 'podman'].includes(stack.runtime)
    ) {
      const repair = document.createElement('button');
      repair.type = 'button';
      repair.className = 'ui-button ui-button--primary';
      repair.textContent = 'Repair from Compose';
      repair.title =
        'Review and confirm recreating this missing workload from the saved definition.';
      repair.onclick = () =>
        renderInstalledStackComposeEditor(root, stack, catalog, runtimeOperations);
      controls.append(repair);
    }
    item.append(heading, image, controls);
    workloads.append(item);
  }
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to applications';
  back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const decommission = document.createElement('details');
  decommission.className = 'manager-danger-zone';
  const summary = document.createElement('summary');
  summary.textContent = 'Decommission stack';
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--danger';
  const networkIds = stackNetworkIds(stack);
  const networksConfirmation = `REMOVE NETWORKS ${networkIds.join(' ')}`;
  warning.textContent = `This stops and removes the containers, stack networks (${networkIds.join(', ')}), stack metadata, and launchers. Networks still used by another HomeKhelper stack are retained. Managed data is retained unless you separately enable its permanent purge below.`;
  const acknowledge = document.createElement('label');
  acknowledge.className = 'field-label checkbox-field';
  const acknowledgement = document.createElement('input');
  acknowledgement.type = 'checkbox';
  acknowledgement.name = 'acknowledge';
  acknowledge.append(
    acknowledgement,
    document.createTextNode(' I understand that workloads and stack metadata will be removed.'),
  );
  const confirmation = managerTextField('Confirmation', 'confirmation', '', {
    required: true,
    placeholder: `REMOVE STACK ${stack.id}`,
    autocomplete: 'off',
  });
  const networkConfirmation = managerTextField('Network confirmation', 'network-confirmation', '', {
    required: true,
    placeholder: networksConfirmation,
    autocomplete: 'off',
  });
  let purgePlan = [];
  let purgePlanError = null;
  try {
    purgePlan = planStackManagedVolumePurge(stack.app_ids, stack.runtime, catalog, stack.id);
  } catch (error) {
    purgePlanError = error;
  }
  const purgeManagedData = document.createElement('label');
  purgeManagedData.className = 'field-label checkbox-field';
  const purgeManagedDataInput = document.createElement('input');
  purgeManagedDataInput.type = 'checkbox';
  purgeManagedDataInput.name = 'purge-managed-data';
  purgeManagedDataInput.disabled =
    Boolean(purgePlanError) ||
    !['docker', 'podman'].includes(stack.runtime) ||
    purgePlan.length === 0 ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes');
  let purgeManagedDataMessage =
    ' Permanently purge each workload’s declared managed volumes after stopping it.';
  if (purgePlanError) {
    purgeManagedDataMessage =
      ' Volume declarations could not be verified; data purge is unavailable.';
  } else if (
    !['docker', 'podman'].includes(stack.runtime) ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes')
  ) {
    purgeManagedDataMessage = ' This runtime cannot safely purge managed volumes.';
  } else if (purgePlan.length === 0) {
    purgeManagedDataMessage = ' No declared managed volumes are available to purge.';
  }
  purgeManagedData.append(purgeManagedDataInput, document.createTextNode(purgeManagedDataMessage));
  const volumeReview = document.createElement('p');
  volumeReview.className = 'hint';
  volumeReview.textContent = purgePlanError
    ? 'Declared volume targets could not be verified.'
    : purgePlan.length
      ? `Declared data targets: ${purgePlan.map((workload) => `${workload.id}: ${workload.volumes.map((volume) => volume.name).join(', ')}`).join(' · ')}. Leave the purge option unchecked to retain this data.`
      : 'This stack has no declared managed volumes.';
  const purgeConfirmation = managerTextField('Data purge confirmation', 'purge-confirmation', '', {
    required: false,
    placeholder: `PURGE STACK DATA ${stack.id}`,
    autocomplete: 'off',
  });
  purgeConfirmation.hidden = true;
  purgeManagedDataInput.addEventListener('change', () => {
    purgeConfirmation.hidden = !purgeManagedDataInput.checked;
    const input = purgeConfirmation.querySelector('input');
    if (input) input.required = purgeManagedDataInput.checked;
  });
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  let reconciliationPlan = null;
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'ui-button ui-button--danger';
  remove.textContent = 'Remove workloads and stack';
  remove.disabled = !runtimeSupports(
    runtimeOperations,
    stack.runtime,
    'list',
    'list_networks',
    'preflight_create',
    'preflight_network',
    'stop',
    'remove',
    'remove_network',
  );
  remove.title = remove.disabled
    ? 'The runtime must support inventory, authorization preflight, lifecycle, and network operations before decommission is available.'
    : '';
  remove.onclick = async () => {
    feedback.hidden = true;
    if (
      !acknowledgement.checked ||
      confirmation.querySelector('input')?.value !== `REMOVE STACK ${stack.id}` ||
      networkConfirmation.querySelector('input')?.value !== networksConfirmation ||
      (purgeManagedDataInput.checked &&
        purgeConfirmation.querySelector('input')?.value !== `PURGE STACK DATA ${stack.id}`)
    ) {
      feedback.textContent = purgeManagedDataInput.checked
        ? `Confirm with REMOVE STACK ${stack.id}, ${networksConfirmation}, and PURGE STACK DATA ${stack.id}.`
        : `Confirm with REMOVE STACK ${stack.id} and ${networksConfirmation}, then acknowledge the removal.`;
      feedback.hidden = false;
      return;
    }
    remove.disabled = true;
    const completed = [];
    const purged = [];
    let purgedManagedVolumes = [];
    try {
      // Read both inventories before mutating anything. A retry after a partial failure can then
      // safely skip workloads/networks already removed; malformed or denied inventory fails
      // before the first destructive operation.
      const [containerResult, networkResult, stacks] = await Promise.all([
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
      ]);
      if (!Array.isArray(stacks)) throw new Error('Stack inventory is malformed.');
      const containerInventory = parseRuntimeContainerIdentityRecords(containerResult);
      const networkInventory = new Set(parseRuntimeNetworkNamesStrict(networkResult));
      const retainedNetworks = new Set(
        stacks.filter((item) => item?.id !== stack.id).flatMap((item) => stackNetworkIds(item)),
      );
      const plan = planStackDecommission(
        stack.app_ids,
        networkIds,
        containerInventory,
        networkInventory,
        retainedNetworks,
      );
      await preflightStackDecommission(stack, catalog, plan, purgePlan);

      // Preflights may span several API calls. Confirm the targets have not changed before the
      // first stop/remove request so the typed confirmation still describes the live stack.
      const [freshContainers, freshNetworks, freshStacks, freshCatalog] = await Promise.all([
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation('apps.core', 'list_catalog', {}),
      ]);
      const freshPlan = planStackDecommission(
        stack.app_ids,
        networkIds,
        parseRuntimeContainerIdentityRecords(freshContainers),
        new Set(parseRuntimeNetworkNamesStrict(freshNetworks)),
        new Set(
          freshStacks
            .filter((item) => item?.id !== stack.id)
            .flatMap((item) => stackNetworkIds(item)),
        ),
      );
      const freshStack = Array.isArray(freshStacks)
        ? freshStacks.find((candidate) => candidate?.id === stack.id)
        : null;
      const catalogEntriesForStack = (entries) =>
        stack.app_ids
          .map((id) => entries.find((entry) => entry?.id === id) || null)
          .map((entry) => JSON.stringify(entry));
      if (
        JSON.stringify(freshPlan) !== JSON.stringify(plan) ||
        JSON.stringify(freshStack) !== JSON.stringify(stack) ||
        !Array.isArray(freshCatalog) ||
        JSON.stringify(catalogEntriesForStack(freshCatalog)) !==
          JSON.stringify(catalogEntriesForStack(catalog))
      ) {
        throw new Error(
          'Stack, workload identity, or runtime state changed during preflight. Review it again before removing anything.',
        );
      }
      completed.push(...plan.containersAlreadyAbsent);
      for (const workload of plan.containersToRemove) {
        const expected_runtime_id = workload.expected_runtime_id;
        await pluginOperation(runtimePlugin, 'stop', { id: workload.id, expected_runtime_id });
        await pluginOperation(runtimePlugin, 'remove', { id: workload.id, expected_runtime_id });
        completed.push(workload.id);
      }
      for (const id of plan.networksToRemove) {
        await pluginOperation(runtimePlugin, 'remove_network', { id });
      }
      if (purgeManagedDataInput.checked) {
        // Keep stack/catalog metadata until every explicit data purge succeeds. This lets an
        // administrator retry a partial device/I/O failure without reconstructing volume paths.
        for (const workload of purgePlan) {
          const workloadPurged = await purgeDeclaredManagedVolumes(runtimePlugin, [workload]);
          purgedManagedVolumes.push(...workloadPurged);
          purged.push(workload.id);
        }
      }
      await pluginOperation('apps.core', 'remove_stack', { id: stack.id });
      for (const id of stack.app_ids) await pluginOperation('apps.core', 'remove', { id });
      toast(
        purgeManagedDataInput.checked
          ? `Removed ${stack.name}; purged declared data for ${purged.join(', ') || 'no workloads'}.`
          : `Removed ${stack.name}; managed data for ${completed.join(', ')} was retained.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      const partialPurge = Array.isArray(error.completedManagedVolumes)
        ? ` Volumes already confirmed purged: ${[...purgedManagedVolumes, ...error.completedManagedVolumes].join(', ') || 'none'}; failed volume: ${error.failedManagedVolume || 'unknown'}.`
        : '';
      feedback.textContent = `${errorMessage(error, 'Could not decommission this stack.')} Removed workloads: ${completed.join(', ') || 'none'}. Purged data: ${purged.join(', ') || 'none'}.${partialPurge} Stack metadata is retained when data purge is incomplete so you can retry safely.`;
      feedback.hidden = false;
      remove.disabled = false;
    }
  };
  decommission.append(
    summary,
    warning,
    acknowledge,
    confirmation,
    networkConfirmation,
    purgeManagedData,
    volumeReview,
    purgeConfirmation,
    feedback,
    remove,
  );
  editor.append(title, help, workloads, decommission, back);
  root.append(editor);
}

export function newManagedVolumePurgeRequestId() {
  if (typeof crypto?.randomUUID === 'function') return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof crypto?.getRandomValues === 'function') crypto.getRandomValues(bytes);
  else
    for (let index = 0; index < bytes.length; index += 1)
      bytes[index] = Math.floor(Math.random() * 256);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0'));
  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10).join('')}`;
}

// Persist the helper request ID before the first destructive call. The same receipt is recovered
// after a lost response or page reload; a fresh ID is created only after the previous purge was
// confirmed and its retry record removed.
export async function purgeDeclaredManagedVolumes(
  runtimePlugin,
  workloads,
  invoke = pluginOperation,
  storage = localStorage,
) {
  const completed = [];
  for (const workload of workloads) {
    for (const volume of workload.volumes) {
      const label = `${workload.id}:${volume.name}`;
      const requestKey = `homekhelper.managed-volume-purge.v1.${runtimePlugin}.${encodeURIComponent(workload.id)}.${encodeURIComponent(volume.shared_scope || '-')}.${encodeURIComponent(volume.name)}`;
      const binding = JSON.stringify({
        runtime: runtimePlugin,
        id: workload.id,
        stack_id: workload.stack_id || null,
        volume,
      });
      let saved;
      try {
        saved = JSON.parse(storage.getItem(requestKey) || 'null');
      } catch {
        throw new Error(
          `Could not read the pending purge record for ${label}; data was not changed.`,
        );
      }
      if (saved && (saved.binding !== binding || typeof saved.request_id !== 'string')) {
        throw new Error(
          `A prior purge for ${label} is bound to a different declaration. Inspect recovery state before retrying.`,
        );
      }
      const requestId = saved?.request_id || newManagedVolumePurgeRequestId();
      if (!saved) {
        try {
          storage.setItem(requestKey, JSON.stringify({ request_id: requestId, binding }));
        } catch {
          throw new Error(`Could not persist a recovery ID for ${label}; data was not changed.`);
        }
      }
      const request = {
        id: workload.id,
        request_id: requestId,
        volumes: [volume],
        confirmation: `PURGE MANAGED VOLUMES ${workload.id}`,
      };
      if (workload.stack_id) {
        request.stack_id = workload.stack_id;
        request.stack_confirmation = `PURGE STACK DATA ${workload.stack_id}`;
      }
      let result;
      try {
        result = await invoke(runtimePlugin, 'purge_managed_volumes', request);
      } catch (firstError) {
        try {
          result = await invoke(runtimePlugin, 'purge_managed_volumes', request);
        } catch (retryError) {
          retryError.completedManagedVolumes = completed.slice();
          retryError.failedManagedVolume = label;
          retryError.cause ??= firstError;
          throw retryError;
        }
      }
      if (result?.receipt?.request_id !== requestId) {
        const error = new Error(
          `The helper receipt for ${label} did not match its saved request ID.`,
        );
        error.completedManagedVolumes = completed.slice();
        error.failedManagedVolume = label;
        throw error;
      }
      try {
        storage.removeItem(requestKey);
      } catch {
        const error = new Error(
          `The purge for ${label} completed, but its retry record could not be cleared. Retry with the same request ID.`,
        );
        error.completedManagedVolumes = completed.slice();
        error.failedManagedVolume = label;
        throw error;
      }
      completed.push(label);
    }
  }
  return completed;
}

export function renderStackWorkloadRemovalEditor(
  root,
  stack,
  workloadId,
  catalog,
  runtimeOperations,
) {
  const workloadEntry = catalog.find((entry) => entry?.id === workloadId);
  const runtimeName = runtimeNameForDeployment(workloadEntry?.package?.deployment);
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Remove ${workloadId}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'The container will be stopped and removed, its reverse-proxy routes will be retired, then HomeKhelper will remove its launcher and update the stack. Managed data stays on disk unless you explicitly choose to purge it.';
  const warning = ui.alert(
    'Removing a container does not erase its managed data. A data purge permanently deletes only the declared HomeKhelper volumes for this workload.',
    { variant: 'warning', icon: 'warning' },
  );
  const acknowledge = document.createElement('label');
  acknowledge.className = 'field-label checkbox-field';
  const acknowledged = document.createElement('input');
  acknowledged.type = 'checkbox';
  acknowledge.append(
    acknowledged,
    document.createTextNode(' I understand that this removes the running application workload.'),
  );
  const confirmation = managerTextField('Removal confirmation', 'remove-confirmation', '', {
    required: true,
    placeholder: `REMOVE APPLICATION ${workloadId}`,
    autocomplete: 'off',
  });
  let purgePlan = [];
  let purgePlanError = null;
  try {
    purgePlan = planStackManagedVolumePurge([workloadId], stack.runtime, catalog);
  } catch (error) {
    purgePlanError = error;
  }
  const purgeVolumes = purgePlan.flatMap((workload) =>
    workload.volumes.map((volume) => ({ workloadId: workload.id, volume })),
  );
  const selectedPurgeVolumes = new Set();
  const retentionSummary = document.createElement('p');
  retentionSummary.className = 'hint';
  retentionSummary.textContent = purgePlanError
    ? 'Declared managed volumes could not be verified; they will be retained.'
    : purgeVolumes.length
      ? `Default: retain ${purgeVolumes.map(({ volume }) => `${volume.name} at ${volume.mount_path}`).join(' · ')}.`
      : 'This application has no declared managed volumes.';
  const purgeLabel = document.createElement('label');
  purgeLabel.className = 'field-label checkbox-field';
  const purge = document.createElement('input');
  purge.type = 'checkbox';
  purge.name = 'purge-managed-data';
  purge.disabled =
    Boolean(purgePlanError) ||
    !['docker', 'podman'].includes(stack.runtime) ||
    purgeVolumes.length === 0 ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes');
  let purgeMessage = ' Permanently delete selected managed volumes after removing the workload.';
  if (purgePlanError) {
    purgeMessage = ' Volume declarations could not be verified; data purge is unavailable.';
  } else if (!['docker', 'podman'].includes(stack.runtime)) {
    purgeMessage = ' This runtime does not expose a safe managed-data purge.';
  } else if (purgeVolumes.length === 0) {
    purgeMessage = ' This application has no declared managed volumes.';
  } else if (!runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes')) {
    purgeMessage = ' This runtime does not expose a safe managed-data purge.';
  }
  purgeLabel.append(purge, document.createTextNode(purgeMessage));
  const volumeReview = document.createElement('section');
  volumeReview.className = 'manager-form';
  volumeReview.hidden = true;
  const volumeReviewTitle = document.createElement('h3');
  volumeReviewTitle.textContent = 'Choose data to permanently delete';
  const volumeReviewHint = document.createElement('p');
  volumeReviewHint.className = 'hint';
  volumeReviewHint.textContent = purgeVolumes.length
    ? 'Each volume is kept by default. Select only the exact volumes you want removed.'
    : 'No declared managed volumes are available.';
  volumeReview.append(volumeReviewTitle, volumeReviewHint);
  const purgeCheckboxes = new Map();
  for (const { workloadId: ownerId, volume } of purgeVolumes) {
    const targetLabel = document.createElement('label');
    targetLabel.className = 'field-label checkbox-field';
    const target = document.createElement('input');
    target.type = 'checkbox';
    target.name = 'purge-volume';
    target.value = volume.name;
    target.dataset.workloadId = ownerId;
    purgeCheckboxes.set(volume.name, target);
    const storageRoot = volume.storage_root ? ` · storage root ${volume.storage_root}` : '';
    targetLabel.append(
      target,
      document.createTextNode(` ${volume.name} · ${volume.mount_path}${storageRoot}`),
    );
    volumeReview.append(targetLabel);
  }
  const purgeConfirmation = managerTextField('Data purge confirmation', 'purge-confirmation', '', {
    required: false,
    placeholder: 'Select volumes to see the exact confirmation phrase',
    autocomplete: 'off',
  });
  const purgeConfirmationHint = document.createElement('p');
  purgeConfirmationHint.className = 'hint';
  purgeConfirmationHint.hidden = true;
  volumeReview.append(purgeConfirmationHint, purgeConfirmation);
  const selectedVolumeNames = () =>
    [...purgeCheckboxes.values()]
      .filter((input) => input.checked)
      .map((input) => input.value)
      .sort((left, right) => left.localeCompare(right));
  const expectedPurgeConfirmation = () =>
    `PURGE VOLUMES ${selectedVolumeNames().join(', ')} FOR ${workloadId}`;
  const updatePurgeReview = () => {
    const selected = selectedVolumeNames();
    selectedPurgeVolumes.clear();
    for (const name of selected) selectedPurgeVolumes.add(name);
    const input = purgeConfirmation.querySelector('input');
    const hasSelection = selected.length > 0;
    purgeConfirmation.hidden = !purge.checked || !hasSelection;
    purgeConfirmationHint.hidden = !purge.checked || !hasSelection;
    if (input) {
      input.required = purge.checked && hasSelection;
      input.placeholder = hasSelection
        ? expectedPurgeConfirmation()
        : 'Select at least one managed volume';
    }
    purgeConfirmationHint.textContent = hasSelection
      ? `Type exactly: ${expectedPurgeConfirmation()}`
      : 'Select at least one managed volume to enable its separate confirmation.';
  };
  for (const target of purgeCheckboxes.values()) {
    target.addEventListener('change', updatePurgeReview);
  }
  purge.addEventListener('change', () => {
    volumeReview.hidden = !purge.checked;
    if (!purge.checked) {
      for (const target of purgeCheckboxes.values()) target.checked = false;
      const input = purgeConfirmation.querySelector('input');
      if (input) input.value = '';
    }
    updatePurgeReview();
  });
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Cancel';
  back.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'ui-button ui-button--danger';
  remove.textContent = 'Remove application';
  remove.disabled = !runtimeSupports(runtimeOperations, stack.runtime, 'list', 'stop', 'remove');
  remove.onclick = async () => {
    feedback.hidden = true;
    if (
      !acknowledged.checked ||
      confirmation.querySelector('input')?.value !== `REMOVE APPLICATION ${workloadId}` ||
      (purge.checked &&
        (selectedVolumeNames().length === 0 ||
          purgeConfirmation.querySelector('input')?.value !== expectedPurgeConfirmation()))
    ) {
      feedback.textContent = purge.checked
        ? selectedVolumeNames().length === 0
          ? `Select at least one volume to purge, then confirm with REMOVE APPLICATION ${workloadId}.`
          : `Confirm with REMOVE APPLICATION ${workloadId} and ${expectedPurgeConfirmation()}.`
        : `Confirm with REMOVE APPLICATION ${workloadId} and acknowledge the removal.`;
      feedback.hidden = false;
      return;
    }
    remove.disabled = true;
    back.disabled = true;
    const runtimePlugin = runtimePluginId(stack.runtime);
    let workloadStopped = false;
    let workloadRemoved = false;
    let dataPurged = false;
    let purgedManagedVolumes = [];
    let proxyRemovalPlan = [];
    let proxyRoutesRemoved = false;
    try {
      proxyRemovalPlan = await planAppProxyRouteRemoval(workloadId);
      if (proxyRemovalPlan.length) {
        await removeAppProxyRoutePlan(proxyRemovalPlan);
        proxyRoutesRemoved = true;
      }
      const runtimeRemoval = await removeRuntimeWorkloadWithCompensation(
        runtimePlugin,
        workloadId,
        pluginOperation,
        null,
        null,
        runtimeName,
      );
      workloadStopped = runtimeRemoval.wasRunning && !runtimeRemoval.removed;
      workloadRemoved = true;
      if (purge.checked) {
        const selectedPlan = purgePlan
          .map((workload) => ({
            ...workload,
            volumes: workload.volumes.filter((volume) => selectedPurgeVolumes.has(volume.name)),
          }))
          .filter((workload) => workload.volumes.length > 0);
        purgedManagedVolumes = await purgeDeclaredManagedVolumes(runtimePlugin, selectedPlan);
        dataPurged = true;
      }
      try {
        await pluginOperation('apps.core', 'retire_workload', { id: workloadId });
      } catch (error) {
        // A response can be lost after the atomic SQLite transaction committed. Read back the
        // launcher before deciding whether the operation failed and should be retried.
        const [applications, stacks] = await Promise.all([
          pluginOperation('apps.core', 'list', {}),
          pluginOperation('apps.core', 'list_stacks', {}),
        ]);
        if (!composeRetirementMetadataIsAbsent(applications, stacks, workloadId)) {
          throw error;
        }
      }

      let networkRetained = false;
      if (
        stack.app_ids.length === 1 &&
        runtimeSupports(runtimeOperations, stack.runtime, 'list_networks', 'remove_network')
      ) {
        try {
          const stacks = await pluginOperation('apps.core', 'list_stacks', {});
          if (!Array.isArray(stacks)) throw new Error('Stack inventory is malformed.');
          const stillUsed = new Set(stacks.flatMap((item) => stackNetworkIds(item)));
          for (const network of stackNetworkIds(stack)) {
            if (!stillUsed.has(network)) {
              await pluginOperation(runtimePlugin, 'remove_network', { id: network });
            }
          }
        } catch {
          // Do not turn successful application/data removal into a failed operation if an
          // unmanaged workload still uses the isolated network. The runtime inventory remains
          // available from the Apps workspace for later cleanup.
          networkRetained = true;
        }
      }
      toast(
        `${workloadId} removed${dataPurged ? ' with its managed data' : '; managed data retained'}${networkRetained ? '; its network remains in use' : ''}.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      let proxyRecoveryMessage = '';
      if (proxyRoutesRemoved && !workloadRemoved) {
        try {
          await restoreAppProxyRoutePlan(proxyRemovalPlan);
        } catch (proxyError) {
          proxyRecoveryMessage = ` Reverse-proxy route restoration also failed: ${errorMessage(proxyError, 'inspect the app route before retrying')}.`;
        }
      }
      const purgeProgress = Array.isArray(error.completedManagedVolumes)
        ? ` Managed volumes already purged: ${error.completedManagedVolumes.join(', ') || 'none'}; the failed volume was ${error.failedManagedVolume || 'not identified'}. You can retry safely.`
        : '';
      feedback.textContent = `${errorMessage(error, 'Could not remove this application.')}${workloadRemoved ? (dataPurged ? ' The workload and selected managed data were removed; application metadata remains if the final metadata step failed.' : ' The workload was removed; managed data may be partially purged. You can safely retry.') : error.workloadRestored ? ' The workload was restarted; managed data and app metadata are unchanged.' : error.workloadStopped ? ' The workload remains stopped because automatic restart failed. Managed data and app metadata are unchanged.' : workloadStopped ? ' The workload is stopped but remains present; managed data and app metadata are unchanged. You can retry removal.' : ''}${purgeProgress}${proxyRecoveryMessage}`;
      feedback.hidden = false;
      remove.disabled = false;
      back.disabled = false;
    }
  };
  actions.append(back, remove);
  editor.append(
    title,
    help,
    warning,
    acknowledge,
    confirmation,
    retentionSummary,
    purgeLabel,
    volumeReview,
    feedback,
    actions,
  );
  root.append(editor);
}
