// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  confirmAdministratorElevation,
  parseRuntimeContainerState,
  parseRuntimeNetworkNamesStrict,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimeTargetInput,
} from '../apps/runtime.js';
import {
  applyCatalogProxyRoutePlan,
  catalogWorkloadCreateInput,
  createCatalogWorkload,
  planCatalogProxyRouteSync,
} from './proxy.js';
import { managedVolumeCopyRollbackInput } from '../compose/launcher.js';
import { key, state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export function managedVolumeRootMigrations(previousVolumes = [], nextVolumes = []) {
  const nextByName = new Map(nextVolumes.map((volume) => [volume.name, volume]));
  return previousVolumes.flatMap((previous) => {
    const next = nextByName.get(previous.name);
    if (!next) return [];
    const sourceRoot = previous.storage_root || 'default';
    const targetRoot = next.storage_root || 'default';
    return sourceRoot === targetRoot
      ? []
      : [
          {
            name: previous.name,
            source_root: sourceRoot,
            target_root: targetRoot,
            shared_scope: previous.shared_scope || next.shared_scope || null,
            compression: next.btrfs_compression || null,
          },
        ];
  });
}

export function prepareSharedStackVolumeMigrations(plan) {
  const candidates = new Map();
  for (const item of plan.actions) {
    if (!item.previous?.package || !item.next?.package) continue;
    for (const migration of managedVolumeRootMigrations(
      item.previous.package.deployment?.volumes || [],
      item.next.package.deployment?.volumes || [],
    )) {
      if (!migration.shared_scope) continue;
      if (!plan.nextStack || migration.shared_scope !== plan.nextStack.id) {
        throw new Error(`Shared volume “${migration.name}” can only move in its owning stack.`);
      }
      const key = `${migration.shared_scope}\0${migration.name}`;
      const current = candidates.get(key);
      if (
        current &&
        (current.source_root !== migration.source_root ||
          current.target_root !== migration.target_root)
      ) {
        throw new Error(`Shared volume “${migration.name}” has conflicting root changes.`);
      }
      candidates.set(key, { ...migration, key, stack_id: plan.nextStack.id });
    }
  }

  const migrations = [...candidates.values()];
  for (const migration of migrations) {
    const consumers = (plan.nextStack.app_ids || [])
      .map((id) => plan.actions.find((item) => item.id === id))
      .filter((item) =>
        (item?.previous?.package?.deployment?.volumes || []).some(
          (volume) =>
            volume.name === migration.name &&
            volume.shared_scope === migration.shared_scope &&
            (volume.storage_root || 'default') === migration.source_root,
        ),
      );
    const expectedConsumers = (plan.catalogSnapshot || []).filter((entry) =>
      (entry.package?.deployment?.volumes || []).some(
        (volume) =>
          volume.name === migration.name &&
          volume.shared_scope === migration.shared_scope &&
          (volume.storage_root || 'default') === migration.source_root,
      ),
    );
    if (
      !consumers.length ||
      consumers.length !== expectedConsumers.length ||
      expectedConsumers.some((entry) => !consumers.some((item) => item.id === entry.id))
    ) {
      throw new Error(
        `Every service using shared volume “${migration.name}” must be present in this stack update.`,
      );
    }
    for (const item of consumers) {
      const volume = item.next.package?.deployment?.volumes?.find(
        (candidate) =>
          candidate.name === migration.name && candidate.shared_scope === migration.shared_scope,
      );
      if (!volume || !['docker', 'podman'].includes(item.previous.runtime)) {
        throw new Error(
          `Service ${item.id} cannot be safely migrated with shared volume “${migration.name}”.`,
        );
      }
      const declaredRoot = volume.storage_root || 'default';
      if (declaredRoot !== migration.source_root && declaredRoot !== migration.target_root) {
        throw new Error(
          `Service ${item.id} declares a conflicting root for shared volume “${migration.name}”.`,
        );
      }
      volume.storage_root = migration.target_root === 'default' ? undefined : migration.target_root;
      if (JSON.stringify(item.previous.package) !== JSON.stringify(item.next.package)) {
        item.action = 'update';
        item.packageChanged = true;
      }
      item.sharedMigrationMember = true;
    }
    migration.consumers = consumers.map((item) => ({
      id: item.id,
      wasRunning: item.runtimeState === 'running',
    }));
    migration.runtime = plan.runtime;
  }
  return migrations;
}

export async function updateCatalogWorkloadWithRollback(
  entry,
  nextEntry,
  runtimePlugin,
  onMigrationProgress = () => {},
  options = {},
) {
  const deployment = nextEntry.package?.deployment || {};
  const previousRuntimeName = runtimeNameForDeployment(entry.package?.deployment);
  const nextRuntimeName = runtimeNameForDeployment(deployment);
  const networks = deployment.networks || [];
  const originalEntry = JSON.parse(JSON.stringify(entry));
  const previousVolumes = entry.package?.deployment?.volumes || [];
  const nextVolumes = deployment.volumes || [];
  const nextVolumesByName = new Map(nextVolumes.map((volume) => [volume.name, volume]));
  const requestedMigrations = managedVolumeRootMigrations(previousVolumes, nextVolumes);
  const sharedMigrations = requestedMigrations.filter((migration) => migration.shared_scope);
  if (sharedMigrations.length && !options.stackSharedMigration) {
    throw new Error(
      `Shared Compose volume “${sharedMigrations[0].name}” can only migrate through its owning stack editor.`,
    );
  }
  const migratedSharedKeys = new Set(options.migratedSharedKeys || []);
  const preMigratedVolumeNames = new Set(options.preMigratedVolumeNames || []);
  const volumeMigrations = requestedMigrations.filter((migration) =>
    migration.shared_scope
      ? !migratedSharedKeys.has(`${migration.shared_scope}\0${migration.name}`)
      : !preMigratedVolumeNames.has(migration.name),
  );
  const volumeCopies = [];
  const volumeCompressionChanges = [];
  for (const previous of previousVolumes) {
    const next = nextVolumesByName.get(previous.name);
    if (!next) {
      throw new Error(
        `Managed volume “${previous.name}” cannot be detached by editing the app. Keep it declared and use an explicit data-retirement workflow.`,
      );
    }
    const sourceRoot = previous.storage_root || 'default';
    const targetRoot = next.storage_root || 'default';
    if (
      sourceRoot === targetRoot &&
      (previous.btrfs_compression || null) !== (next.btrfs_compression || null)
    ) {
      volumeCompressionChanges.push({
        name: previous.name,
        mount_path: next.mount_path,
        storage_root: targetRoot,
        previous: previous.btrfs_compression || null,
        next: next.btrfs_compression || null,
      });
    }
  }
  if (volumeMigrations.length && !['docker', 'podman'].includes(entry.runtime)) {
    throw new Error('Managed volume migration is currently available for Docker and Podman.');
  }
  if (volumeMigrations.length && !state.visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core before changing an app storage root.');
  }
  for (const migration of volumeMigrations) {
    volumeCopies.push({
      runtime: entry.runtime,
      container: entry.id,
      shared_scope: migration.shared_scope || undefined,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${entry.id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root}${migration.shared_scope ? ` SHARED SCOPE ${migration.shared_scope}` : ''}`,
    });
  }
  const hadApfsAllocation = [entry, nextEntry].some((candidate) =>
    (candidate.package?.deployment?.volumes || []).some((volume) => volume.apfs != null),
  );
  const imageChanged = entry.package.image !== nextEntry.package.image;
  const backupContainerId = `hk-rb-${crypto.randomUUID().replaceAll('-', '').slice(0, 24)}`;
  let originalContainerExisted = false;
  let previousRenamed = false;
  let proxyPlanApplied = false;
  let proxyRoutePlan = [];
  let catalogWriteAttempted = false;
  let replacementPhaseAttempted = false;
  let wasRunning = false;
  let originalRuntimeId = null;
  let replacementRuntimeId = null;
  const resolveRuntimeIdentity =
    typeof runtimeContainerIdentityForWorkload === 'function'
      ? runtimeContainerIdentityForWorkload
      : null;
  const migrationReceipts = [];
  let migrationReceiptWarning = '';
  let volumeCopyAttempted = false;
  const appliedCompressionChanges = [];
  try {
    // Collect all fallible inventory and privilege checks before stopping the running service.
    proxyRoutePlan = await planCatalogProxyRouteSync(
      entry.id,
      entry.package?.deployment || {},
      nextEntry.package?.deployment || {},
    );
    const containerInventory = await pluginOperation(runtimePlugin, 'list', {});
    originalContainerExisted = Boolean(
      runtimeContainerIdentityForWorkload(containerInventory, entry.id, previousRuntimeName),
    );
    if (options.expectedRuntimeAbsent && originalContainerExisted) {
      throw new Error(
        `Runtime workload ${entry.id} reappeared during the coordinated storage migration; refusing to replace it.`,
      );
    }
    const originalIdentity =
      originalContainerExisted && resolveRuntimeIdentity
        ? resolveRuntimeIdentity(containerInventory, entry.id, previousRuntimeName)
        : null;
    if (originalContainerExisted && options.expectedRuntimeId && !originalIdentity) {
      throw new Error(`Runtime identity for ${entry.id} is unavailable; refusing replacement.`);
    }
    originalRuntimeId = originalIdentity?.expected_runtime_id || null;
    if (options.expectedRuntimeId && options.expectedRuntimeId !== originalRuntimeId) {
      throw new Error(
        `Runtime identity for ${entry.id} changed after Compose preview. Plan again before applying.`,
      );
    }
    const originalRuntimeState = originalContainerExisted
      ? parseRuntimeContainerState(containerInventory, previousRuntimeName || entry.id)
      : null;
    wasRunning = originalRuntimeState === 'running';
    if (options.expectedRuntimeState && options.expectedRuntimeState !== originalRuntimeState) {
      throw new Error(
        `Runtime state for ${entry.id} changed after Compose preview. Plan again before applying.`,
      );
    }
    const originalIdentityInput = originalRuntimeId
      ? {
          ...runtimeTargetInput(entry.id, previousRuntimeName),
          expected_runtime_id: originalRuntimeId,
          expected_runtime_state: originalRuntimeState,
        }
      : runtimeTargetInput(entry.id, previousRuntimeName);
    const existingNetworks = networks.length
      ? parseRuntimeNetworkNamesStrict(await pluginOperation(runtimePlugin, 'list_networks', {}))
      : [];
    const missingNetworks = networks
      .map((network) => network.name)
      .filter((name) => !existingNetworks.includes(name));
    for (const copy of volumeCopies) {
      await pluginOperation('storage.core', 'preflight_managed_volume_copy', copy);
    }
    if (volumeCopies.length) {
      onMigrationProgress(
        `Storage preflight passed for ${volumeCopies.length} volume(s). Checking the replacement before any workload changes.`,
      );
    }
    if (imageChanged) {
      await pluginOperation('apps.core', 'preflight_catalog', { id: entry.id });
      await pluginOperation(runtimePlugin, 'preflight_pull', {
        image: nextEntry.package.image,
      });
      await pluginOperation(
        runtimePlugin,
        'preflight_create',
        catalogWorkloadCreateInput(nextEntry, nextEntry.package.image),
      );
    }
    if (hadApfsAllocation || volumeCopies.length || volumeCompressionChanges.length) {
      await confirmAdministratorElevation();
    }
    if (imageChanged) {
      await pluginOperation(runtimePlugin, 'pull_image', { image: nextEntry.package.image });
    }
    for (const id of missingNetworks) {
      await pluginOperation(runtimePlugin, 'ensure_network', { id });
    }

    if (originalContainerExisted && wasRunning) {
      replacementPhaseAttempted = true;
      await pluginOperation(runtimePlugin, 'stop', {
        ...originalIdentityInput,
      });
    }
    if (originalContainerExisted) {
      replacementPhaseAttempted = true;
      await pluginOperation(runtimePlugin, 'rename', {
        id: entry.id,
        ...(previousRuntimeName ? { runtime_name: previousRuntimeName } : {}),
        new_id: backupContainerId,
        ...(originalRuntimeId
          ? {
              expected_runtime_id: originalRuntimeId,
              expected_runtime_state: 'stopped',
            }
          : {}),
      });
      previousRenamed = true;
    }
    for (const [copyIndex, copy] of volumeCopies.entries()) {
      onMigrationProgress(
        `Copying ${copy.container}/${copy.volume} (${copyIndex + 1}/${volumeCopies.length}) from ${copy.source_root} to ${copy.target_root}…`,
      );
      const copyInput = previousRenamed
        ? {
            ...copy,
            stopped_container: backupContainerId,
            confirmation: `${copy.confirmation} WITH STOPPED CONTAINER ${backupContainerId}`,
          }
        : copy;
      let result;
      // Even an error response can follow a completed copy, so staging recovery must run after
      // the old workload is removed from its public runtime ID.
      volumeCopyAttempted = true;
      try {
        result = await pluginOperation('storage.core', 'copy_managed_volume', copyInput);
      } catch (copyError) {
        migrationReceiptWarning = `copy result for ${copyInput.container}/${copyInput.volume} is ambiguous; any destination without a receipt was retained`;
        throw copyError;
      }
      try {
        migrationReceipts.push(managedVolumeCopyRollbackInput(copyInput, result));
        const receipt = migrationReceipts.at(-1).target_subvolume_uuid;
        onMigrationProgress(
          `Copied ${copy.container}/${copy.volume}; destination receipt ${receipt} is held for rollback. The source remains intact.`,
        );
      } catch (receiptError) {
        migrationReceiptWarning = `copy receipt for ${copyInput.container}/${copyInput.volume} was invalid; any destination without a matching receipt was retained`;
        throw receiptError;
      }
    }
    for (const change of volumeCompressionChanges) {
      const applyCompression = async (compression) => {
        const policy = compression || 'default';
        await pluginOperation(runtimePlugin, 'set_managed_volume_compression', {
          id: entry.id,
          ...(previousRuntimeName ? { runtime_name: previousRuntimeName } : {}),
          volumes: [
            {
              name: change.name,
              mount_path: change.mount_path,
              storage_root: change.storage_root === 'default' ? null : change.storage_root,
              btrfs_compression: compression,
            },
          ],
          confirmation: `SET MANAGED VOLUME COMPRESSION ${entry.id}/${change.name} ${policy}`,
        });
      };
      // Record before dispatch because a lost response can follow a completed helper mutation.
      appliedCompressionChanges.push({ ...change, apply: applyCompression });
      await applyCompression(change.next);
    }
    replacementPhaseAttempted = true;
    const replacementIdentity = await createCatalogWorkload(
      runtimePlugin,
      nextEntry,
      nextEntry.package.image,
      wasRunning,
      {
        captureRuntimeIdentity:
          Boolean(options.expectedRuntimeId) || Boolean(options.captureRuntimeIdentity),
        onRuntimeIdentity: (identity) => {
          replacementRuntimeId = identity.expected_runtime_id;
          options.onReplacementRuntimeId?.(replacementRuntimeId);
        },
      },
    );
    replacementRuntimeId = replacementIdentity?.expected_runtime_id || null;
    if (options.expectedRuntimeId && !replacementRuntimeId) {
      throw new Error(`Replacement runtime identity for ${entry.id} could not be verified.`);
    }
    catalogWriteAttempted = true;
    await pluginOperation('apps.core', 'upsert_catalog', nextEntry);
    await applyCatalogProxyRoutePlan(proxyRoutePlan);
    proxyPlanApplied = true;
    if (previousRenamed) {
      await pluginOperation(runtimePlugin, 'remove', {
        id: entry.id,
        runtime_name: backupContainerId,
        ...(originalRuntimeId
          ? {
              expected_runtime_id: originalRuntimeId,
              expected_runtime_state: 'stopped',
            }
          : {}),
      });
      previousRenamed = false;
    }
    if (volumeCopies.length) {
      onMigrationProgress(
        `Migration completed for ${volumeCopies.length} volume(s). Source volumes remain available until separately retired.`,
      );
    }
    return nextEntry;
  } catch (error) {
    // A runtime-missing workload can still have a managed-volume compression mutation in flight.
    // Roll those back even though the replacement phase never began.
    if (!replacementPhaseAttempted && !appliedCompressionChanges.length) throw error;
    let migrationRecoveryError = migrationReceiptWarning;
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const candidateIdentity = resolveRuntimeIdentity
        ? resolveRuntimeIdentity(inventory, entry.id, nextRuntimeName)
        : null;
      const backupIdentity = resolveRuntimeIdentity
        ? resolveRuntimeIdentity(inventory, entry.id, backupContainerId)
        : null;
      const candidateExists = Boolean(candidateIdentity);
      const backupExists = Boolean(backupIdentity);
      if (candidateExists && options.expectedRuntimeId && !candidateIdentity) {
        throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
      }
      if (
        candidateExists &&
        replacementRuntimeId &&
        candidateIdentity.expected_runtime_id !== replacementRuntimeId
      ) {
        throw new Error(
          `Runtime identity for rollback candidate ${entry.id} changed; leaving it untouched.`,
        );
      }
      if (
        backupExists &&
        originalRuntimeId &&
        backupIdentity?.expected_runtime_id !== originalRuntimeId
      ) {
        throw new Error(
          `Runtime identity for rollback container ${backupContainerId} changed; leaving it untouched.`,
        );
      }
      // The helper may have completed the final backup removal but lost its response. Once the
      // candidate is live, proxy/catalog changes are committed, and the backup is absent, the
      // transaction is complete; reversing it would destroy the only remaining workload.
      if (previousRenamed && !backupExists && candidateExists && proxyPlanApplied) {
        previousRenamed = false;
        return nextEntry;
      }
      if (proxyPlanApplied) {
        await applyCatalogProxyRoutePlan(
          proxyRoutePlan.map((item) => ({
            ...item,
            previous: item.next,
            next: item.previous,
          })),
        );
      }
      if (backupExists) {
        if (candidateExists) {
          const candidateRuntimeId = options.expectedRuntimeId
            ? replacementRuntimeId
            : replacementRuntimeId || candidateIdentity?.expected_runtime_id;
          if (!candidateRuntimeId && options.expectedRuntimeId) {
            throw new Error(
              `Replacement identity for ${entry.id} was not captured; refusing to remove it.`,
            );
          }
          if (!candidateRuntimeId) {
            throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
          }
          const candidateState = parseRuntimeContainerState(inventory, nextRuntimeName || entry.id);
          if (candidateState === 'running') {
            await pluginOperation(runtimePlugin, 'stop', {
              ...runtimeTargetInput(entry.id, nextRuntimeName),
              expected_runtime_id: candidateRuntimeId,
              expected_runtime_state: 'running',
            });
          }
          await pluginOperation(runtimePlugin, 'remove', {
            ...runtimeTargetInput(entry.id, nextRuntimeName),
            expected_runtime_id: candidateRuntimeId,
            expected_runtime_state: 'stopped',
          });
        }
      } else if (originalContainerExisted && candidateExists && previousRenamed) {
        throw new Error(
          `The rollback container ${backupContainerId} is missing; refusing to replace the candidate.`,
        );
      } else if (!originalContainerExisted && candidateExists) {
        const candidateRuntimeId = options.expectedRuntimeId
          ? replacementRuntimeId
          : replacementRuntimeId || candidateIdentity?.expected_runtime_id;
        if (!candidateRuntimeId && options.expectedRuntimeId) {
          throw new Error(
            `Replacement identity for ${entry.id} was not captured; refusing to remove it.`,
          );
        }
        if (!candidateRuntimeId) {
          throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
        }
        const candidateState = parseRuntimeContainerState(inventory, nextRuntimeName || entry.id);
        if (candidateState === 'running') {
          await pluginOperation(runtimePlugin, 'stop', {
            ...runtimeTargetInput(entry.id, nextRuntimeName),
            expected_runtime_id: candidateRuntimeId,
            expected_runtime_state: 'running',
          });
        }
        await pluginOperation(runtimePlugin, 'remove', {
          ...runtimeTargetInput(entry.id, nextRuntimeName),
          expected_runtime_id: candidateRuntimeId,
          expected_runtime_state: 'stopped',
        });
      }
      // Both receipt rollback and interrupted-copy recovery require the workload to be absent
      // under its public runtime ID. Keep the old container under its temporary ID until storage
      // has completed its receipt and staging cleanup.
      if (volumeCopyAttempted) {
        const recoveryTargets = new Map();
        for (const copy of volumeCopies) {
          recoveryTargets.set(`${copy.source_root}\0${copy.target_root}`, copy);
        }
        for (const copy of recoveryTargets.values()) {
          try {
            await pluginOperation('storage.core', 'recover_managed_volume_copies', {
              runtime: copy.runtime,
              container: copy.container,
              source_root: copy.source_root,
              target_root: copy.target_root,
              confirmation: `RECOVER MANAGED VOLUME COPIES ${copy.container} FROM ${copy.source_root} TO ${copy.target_root}`,
            });
          } catch (recoveryError) {
            migrationRecoveryError = [
              migrationRecoveryError,
              errorMessage(recoveryError, 'interrupted volume-copy staging could not be removed'),
            ]
              .filter(Boolean)
              .join('; ');
          }
        }
        for (const rollback of [...migrationReceipts].reverse()) {
          try {
            await pluginOperation('storage.core', 'rollback_managed_volume_copy', rollback);
          } catch (rollbackError) {
            migrationRecoveryError = [
              migrationRecoveryError,
              `copied destination ${rollback.container}/${rollback.volume} was retained: ${errorMessage(rollbackError, 'receipt rollback failed')}`,
            ]
              .filter(Boolean)
              .join('; ');
          }
        }
      }
      for (const change of [...appliedCompressionChanges].reverse()) {
        try {
          await change.apply(change.previous);
        } catch (compressionError) {
          migrationRecoveryError = [
            migrationRecoveryError,
            `compression for ${entry.id}/${change.name} could not be restored: ${errorMessage(compressionError, 'restore failed')}`,
          ]
            .filter(Boolean)
            .join('; ');
          throw compressionError;
        }
      }
      if (backupExists) {
        await pluginOperation(runtimePlugin, 'rename', {
          id: entry.id,
          runtime_name: backupContainerId,
          new_id: previousRuntimeName || entry.id,
          expected_runtime_id: originalRuntimeId,
          expected_runtime_state: 'stopped',
        });
        previousRenamed = false;
        if (wasRunning) {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(entry.id, previousRuntimeName),
            ...(originalRuntimeId
              ? {
                  expected_runtime_id: originalRuntimeId,
                  expected_runtime_state: 'stopped',
                }
              : {}),
          });
        }
      } else if (originalContainerExisted && candidateExists && !previousRenamed) {
        const currentIdentity = runtimeContainerIdentityForWorkload(
          inventory,
          entry.id,
          previousRuntimeName,
        );
        if (originalRuntimeId && currentIdentity?.expected_runtime_id !== originalRuntimeId) {
          throw new Error(
            `Runtime identity for ${entry.id} changed during rollback; leaving it untouched.`,
          );
        }
        const currentState = parseRuntimeContainerState(inventory, previousRuntimeName || entry.id);
        if (wasRunning && currentState === 'stopped') {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(entry.id, previousRuntimeName),
            ...(originalRuntimeId
              ? {
                  expected_runtime_id: originalRuntimeId,
                  expected_runtime_state: 'stopped',
                }
              : {}),
          });
        }
      }
      if (catalogWriteAttempted) {
        const catalog = await pluginOperation('apps.core', 'list_catalog', {});
        const persistedEntry = Array.isArray(catalog)
          ? catalog.find((candidate) => candidate?.id === entry.id)
          : null;
        if (!persistedEntry) {
          throw new Error('The catalog entry disappeared during rollback; its state is uncertain.');
        }
        if (JSON.stringify(persistedEntry) !== JSON.stringify(originalEntry)) {
          await pluginOperation('apps.core', 'upsert_catalog', originalEntry);
        }
      }
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Image update failed.')} Automatic rollback also failed: ${errorMessage(rollbackError, 'runtime recovery could not be verified')}.${migrationRecoveryError ? ` Interrupted migration cleanup also failed: ${migrationRecoveryError}.` : ''} Inspect ${entry.id} in the runtime before retrying.`,
      );
    }
    throw new Error(
      `${errorMessage(error, 'Image update failed.')} The previous workload and its prior state were restored.${migrationRecoveryError ? ` Temporary migration data needs administrator recovery: ${migrationRecoveryError}.` : ''}`,
    );
  }
}
