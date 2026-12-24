// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  parseRuntimeContainerNames,
  pluginOperation,
  runtimePluginAvailable,
  runtimePluginId,
} from '../apps/runtime.js';
import { backupVersionsEditor } from './versions.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';

export function buildPrivateAppVolumeRestoreTargets(
  apps,
  catalog,
  roots,
  filesystems,
  runtimeInventories,
) {
  if (
    !Array.isArray(apps) ||
    !Array.isArray(catalog) ||
    !Array.isArray(roots) ||
    !Array.isArray(filesystems) ||
    typeof runtimeInventories?.get !== 'function'
  ) {
    throw new Error('Managed app-volume inventory is malformed.');
  }
  const installedIds = new Set(apps.map((app) => app?.id).filter(Boolean));
  const btrfsMounts = new Set(
    filesystems
      .filter((filesystem) => filesystem?.filesystem_type === 'btrfs')
      .map((filesystem) => filesystem.mount_path)
      .filter((mountPath) => typeof mountPath === 'string'),
  );
  const rootIds = new Set(
    roots
      .filter((root) => typeof root?.mount_path === 'string' && btrfsMounts.has(root.mount_path))
      .map((root) => root.id)
      .filter(Boolean),
  );
  const targets = [];
  for (const entry of catalog) {
    if (!installedIds.has(entry?.id) || !['docker', 'podman'].includes(entry.runtime)) continue;
    const inventory = runtimeInventories.get(entry.runtime);
    if (!inventory || !parseRuntimeContainerNames(inventory).includes(entry.id)) continue;
    const volumes = entry.package?.deployment?.volumes;
    if (!Array.isArray(volumes)) continue;
    for (const volume of volumes) {
      if (
        volume?.shared_scope ||
        typeof volume?.name !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(volume.name)
      ) {
        continue;
      }
      const storageRootId = volume.storage_root || 'default';
      if (!rootIds.has(storageRootId)) continue;
      targets.push({
        runtime: entry.runtime,
        storageRootId,
        container: entry.id,
        volume: volume.name,
        appName: apps.find((app) => app.id === entry.id)?.name || entry.name || entry.id,
      });
    }
  }
  return targets.sort((left, right) =>
    `${left.appName}/${left.volume}/${left.runtime}`.localeCompare(
      `${right.appName}/${right.volume}/${right.runtime}`,
    ),
  );
}

export function buildSharedComposeVolumeRestoreTargets(
  apps,
  catalog,
  stacks,
  roots,
  filesystems,
  runtimeInventories,
) {
  if (
    !Array.isArray(apps) ||
    !Array.isArray(catalog) ||
    !Array.isArray(stacks) ||
    !Array.isArray(roots) ||
    !Array.isArray(filesystems) ||
    typeof runtimeInventories?.get !== 'function'
  ) {
    throw new Error('Managed Compose-volume inventory is malformed.');
  }
  const installedIds = new Set(apps.map((app) => app?.id).filter(Boolean));
  const entriesById = new Map(catalog.map((entry) => [entry?.id, entry]).filter(([id]) => id));
  const btrfsMounts = new Set(
    filesystems
      .filter((filesystem) => filesystem?.filesystem_type === 'btrfs')
      .map((filesystem) => filesystem.mount_path)
      .filter((mountPath) => typeof mountPath === 'string'),
  );
  const rootsById = new Map(
    roots
      .filter((root) => root?.id && btrfsMounts.has(root.mount_path))
      .map((root) => [root.id, root]),
  );
  const targets = [];
  for (const stack of stacks) {
    if (
      !stack ||
      typeof stack.id !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(stack.id) ||
      !['docker', 'podman'].includes(stack.runtime) ||
      !Array.isArray(stack.app_ids) ||
      stack.app_ids.length === 0
    ) {
      continue;
    }
    const inventory = runtimeInventories.get(stack.runtime);
    if (!inventory) continue;
    const runtimeNames = new Set(parseRuntimeContainerNames(inventory));
    const members = stack.app_ids.map((id) => entriesById.get(id));
    if (
      members.some(
        (entry, index) =>
          !installedIds.has(stack.app_ids[index]) ||
          !entry ||
          entry.runtime !== stack.runtime ||
          !entry.package?.deployment ||
          !runtimeNames.has(stack.app_ids[index]),
      )
    ) {
      continue;
    }
    const declarations = new Map();
    const conflictingVolumes = new Set();
    for (const entry of members) {
      for (const volume of entry.package.deployment.volumes || []) {
        if (
          volume?.shared_scope !== stack.id ||
          typeof volume?.name !== 'string' ||
          !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(volume.name)
        ) {
          continue;
        }
        const storageRootId = volume.storage_root || 'default';
        if (!rootsById.has(storageRootId)) continue;
        if (conflictingVolumes.has(volume.name)) continue;
        const declaration = declarations.get(volume.name);
        if (declaration && declaration.storageRootId !== storageRootId) {
          declarations.delete(volume.name);
          conflictingVolumes.add(volume.name);
          continue;
        }
        if (!declaration) {
          declarations.set(volume.name, {
            storageRootId,
            consumers: new Set(),
          });
        }
        declarations.get(volume.name)?.consumers.add(entry.id);
      }
    }
    for (const [volume, declaration] of declarations) {
      targets.push({
        runtime: stack.runtime,
        storageRootId: declaration.storageRootId,
        container: stack.id,
        volume,
        shared_scope: stack.id,
        stackName: stack.name || stack.id,
        consumerNames: [...declaration.consumers]
          .map((id) => apps.find((app) => app.id === id)?.name || id)
          .sort((left, right) => left.localeCompare(right)),
      });
    }
  }
  return targets.sort((left, right) =>
    `${left.stackName}/${left.volume}/${left.runtime}`.localeCompare(
      `${right.stackName}/${right.volume}/${right.runtime}`,
    ),
  );
}

export function appVolumeRestoreRequest(jobId, version, target) {
  if (
    !target ||
    target.shared_scope ||
    !['docker', 'podman'].includes(target.runtime) ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storageRootId || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error('Choose a managed private Docker or Podman volume.');
  }
  const destination = `volume:${target.storageRootId}/${target.container}/${target.volume}`;
  return {
    id: jobId,
    version,
    destination,
    runtime: target.runtime,
    confirmation: `RESTORE BACKUP ${jobId} VERSION ${version} TO VOLUME:${target.storageRootId}/${target.container}/${target.volume}`,
  };
}

export function sharedAppVolumeRestoreRequest(jobId, version, target) {
  if (
    !target ||
    !['docker', 'podman'].includes(target.runtime) ||
    target.shared_scope !== target.container ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storageRootId || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error(
      'Choose a shared Docker or Podman volume from an installed Btrfs Compose stack.',
    );
  }
  const destination = `volume-shared:${target.storageRootId}/${target.container}/${target.volume}`;
  return {
    id: jobId,
    version,
    destination,
    runtime: target.runtime,
    confirmation: `RESTORE BACKUP ${jobId} VERSION ${version} TO VOLUME-SHARED:${target.storageRootId}/${target.container}/${target.volume}`,
  };
}

export function sharedVolumeRestoreDestination(recovery) {
  const target = recovery?.target;
  if (
    !target ||
    !['docker', 'podman'].includes(target.runtime) ||
    target.shared_scope !== target.container ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storage_root_id || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error('The interrupted restore target is invalid or is not a shared Compose volume.');
  }
  return `volume-shared:${target.storage_root_id}/${target.container}/${target.volume}`;
}

export function canFinalizeSharedVolumeRestore(recovery) {
  if (
    !['published', 'finalizing'].includes(recovery?.state) ||
    !Array.isArray(recovery.consumers)
  ) {
    return false;
  }
  return recovery.consumers.every((consumer) =>
    consumer?.was_running ? consumer.state === 'started' : consumer?.state === 'unchanged_stopped',
  );
}

export function sharedVolumeRestoreResumeRequest(recovery) {
  return {
    destination: sharedVolumeRestoreDestination(recovery),
    runtime: recovery.target.runtime,
    restore_id: recovery.restore_id,
  };
}

export function sharedVolumeRestoreFinalizeRequest(jobId, recovery) {
  return {
    id: jobId,
    destination: sharedVolumeRestoreDestination(recovery),
    runtime: recovery.target.runtime,
    restore_id: recovery.restore_id,
  };
}

export async function appendSharedVolumeRestoreRecoveries(editor, job) {
  const section = document.createElement('section');
  section.className = 'backup-staging-section';
  const title = document.createElement('h3');
  title.textContent = 'Interrupted shared-volume restores';
  const help = document.createElement('p');
  help.className = 'hint';
  help.textContent =
    'Resume retries the recorded container stop/start and publication steps. Finalize is a separate destructive action that deletes the preserved original volume; it is never run automatically.';
  const contents = document.createElement('div');
  contents.setAttribute('aria-live', 'polite');
  contents.textContent = 'Checking for interrupted restores…';
  section.append(title, help, contents);
  editor.append(section);
  try {
    const recoveries = await pluginOperation('backup.core', 'list_volume_restore_recoveries', {});
    contents.replaceChildren();
    if (!Array.isArray(recoveries)) throw new Error('The restore recovery list is malformed.');
    if (!recoveries.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No interrupted shared-volume restores are visible to this account.';
      contents.append(empty);
      return;
    }
    for (const recovery of recoveries) {
      const destination = sharedVolumeRestoreDestination(recovery);
      const row = ui.card([], { className: 'backup-version-card' });
      const summary = document.createElement('div');
      const target = document.createElement('strong');
      target.textContent = destination;
      const state = document.createElement('p');
      state.className = 'hint';
      state.textContent = `State: ${recovery.state} · ${recovery.target.runtime} · restore ${recovery.restore_id}`;
      const consumers = document.createElement('ul');
      consumers.className = 'backup-restore-consumers';
      for (const consumer of recovery.consumers || []) {
        const item = document.createElement('li');
        item.textContent = `${consumer.container_name || consumer.container_id}: ${consumer.state}${consumer.was_running ? ' (was running)' : ' (was stopped)'}`;
        consumers.append(item);
      }
      summary.append(target, state, consumers);
      const actions = document.createElement('div');
      actions.className = 'manager-actions';
      const resume = ui.button('Resume restore', { variant: 'primary' });
      // The backend treats resume on a Finalizing journal as a finalization retry, which can
      // delete the preserved original. Keep that destructive retry behind the explicit button.
      resume.hidden = recovery.state === 'finalizing';
      resume.onclick = async () => {
        if (
          !window.confirm(
            `Resume the interrupted restore for ${destination}? The preserved original volume will remain untouched.`,
          )
        )
          return;
        resume.disabled = true;
        try {
          await pluginOperation(
            'backup.core',
            'resume_volume_restore',
            sharedVolumeRestoreResumeRequest(recovery),
          );
          toast(`Restore recovery resumed for ${destination}`);
          await backupVersionsEditor(editor.parentElement || editor, job);
        } catch (error) {
          toast(errorMessage(error, 'The shared-volume restore could not be resumed.'));
          resume.disabled = false;
        }
      };
      const finalize = ui.button('Finalize and delete preserved original', { variant: 'danger' });
      finalize.disabled = !canFinalizeSharedVolumeRestore(recovery);
      finalize.title = finalize.disabled
        ? 'Finalize is available after publication and all original running consumers have restarted.'
        : 'Permanently remove the preserved original volume.';
      finalize.onclick = async () => {
        if (!canFinalizeSharedVolumeRestore(recovery)) return;
        const prompt = `Permanently delete the preserved original for ${destination}? This cannot be undone. The restored volume and its consumers will remain in place.`;
        if (!window.confirm(prompt)) return;
        finalize.disabled = true;
        try {
          await pluginOperation(
            'backup.core',
            'finalize_volume_restore',
            sharedVolumeRestoreFinalizeRequest(job.id, recovery),
          );
          toast(`Preserved original volume deleted for ${destination}`);
          await backupVersionsEditor(editor.parentElement || editor, job);
        } catch (error) {
          toast(errorMessage(error, 'The preserved original volume could not be finalized.'));
          finalize.disabled = !canFinalizeSharedVolumeRestore(recovery);
        }
      };
      actions.append(resume, finalize);
      row.append(summary, actions);
      contents.append(row);
    }
  } catch (error) {
    contents.replaceChildren(
      ui.alert(errorMessage(error, 'Interrupted volume restores could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}

export function backupVersionRestoreRequest(jobId, version, mode, folderDestination, volumeTarget) {
  if (mode === 'volume') return appVolumeRestoreRequest(jobId, version, volumeTarget);
  if (mode !== 'folder' || typeof folderDestination !== 'string' || !folderDestination) {
    throw new Error('Choose a valid backup restore destination.');
  }
  return { id: jobId, version, destination: folderDestination };
}

export async function loadPrivateAppVolumeRestoreTargets(invoke = pluginOperation) {
  if (!state.visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core to list managed Btrfs volumes.');
  }
  const [apps, catalog, roots, filesystems] = await Promise.all([
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_catalog', {}),
    invoke('storage.core', 'list_workload_roots', {}),
    invoke('storage.core', 'list_filesystems', {}),
  ]);
  const runtimeResults = await Promise.allSettled(
    ['docker', 'podman']
      .filter((runtime) => runtimePluginAvailable(runtime))
      .map(async (runtime) => [runtime, await invoke(runtimePluginId(runtime), 'list', {})]),
  );
  const runtimeInventories = new Map(
    runtimeResults.filter((result) => result.status === 'fulfilled').map((result) => result.value),
  );
  return buildPrivateAppVolumeRestoreTargets(apps, catalog, roots, filesystems, runtimeInventories);
}

export async function loadSharedComposeVolumeRestoreTargets(invoke = pluginOperation) {
  if (!state.visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core to list managed Btrfs volumes.');
  }
  const [apps, catalog, stacks, roots, filesystems] = await Promise.all([
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_catalog', {}),
    invoke('apps.core', 'list_stacks', {}),
    invoke('storage.core', 'list_workload_roots', {}),
    invoke('storage.core', 'list_filesystems', {}),
  ]);
  const runtimeResults = await Promise.allSettled(
    ['docker', 'podman']
      .filter((runtime) => runtimePluginAvailable(runtime))
      .map(async (runtime) => [runtime, await invoke(runtimePluginId(runtime), 'list', {})]),
  );
  const runtimeInventories = new Map(
    runtimeResults.filter((result) => result.status === 'fulfilled').map((result) => result.value),
  );
  return buildSharedComposeVolumeRestoreTargets(
    apps,
    catalog,
    stacks,
    roots,
    filesystems,
    runtimeInventories,
  );
}
