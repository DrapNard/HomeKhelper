// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  confirmAdministratorElevation,
  parseRuntimeContainerState,
  parseRuntimeNetworkNamesStrict,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimePluginId,
  runtimeTargetInput,
} from '../apps/runtime.js';
import {
  composeDependencyDefinitions,
  composeShouldWaitForDependencies,
  waitForComposeDependency,
} from '../apps/stack-lifecycle.js';
import { stackMatches } from '../apps/stack-membership.js';
import { applyCatalogProxyRoutePlan } from '../catalog/proxy.js';
import {
  managedVolumeRootMigrations,
  updateCatalogWorkloadWithRollback,
} from '../catalog/volume-migration.js';
import {
  applyComposeLauncherUpdate,
  composeLauncherUpdate,
  managedVolumeCopyReceiptsForIntent,
  managedVolumeCopyRollbackInput,
  restoreComposeLauncherUpdate,
  validateComposeLauncherUrl,
  verifyComposeLauncherUpdates,
} from './launcher.js';
import {
  compensateComposeStackWrite,
  composeStackAfterSelectedRemovals,
  preflightComposeReconciliation,
  rollbackComposePrivateVolumeMigrations,
  stageComposePrivateVolumeMigrations,
  upsertComposeCatalogAndConfirm,
  verifyComposeReconciliationApplied,
} from './plan.js';
import {
  applyComposeProxyPlan,
  composeExposureSnapshot,
  composeProxyRouteSnapshot,
  composeProxySnapshot,
  createComposeWorkload,
  removeComposeProxyPublications,
  restoreComposeWorkload,
  retireComposeWorkload,
  rollbackComposeCreateWorkload,
} from './workload.js';
import { state } from '../core/state.js';
import { errorMessage } from '../shell/router.js';

export async function reconcileComposeWorkloads(
  plan,
  launcherUrls,
  selectedRemovals = new Set(),
  removalConfirmation = '',
  proxyConfigurations = new Map(),
  onMigrationProgress = () => {},
  composeDocument = null,
) {
  const runtimePlugin = runtimePluginId(plan.runtime);
  for (const item of plan.actions) {
    if (item.action === 'create' && !item.app) {
      launcherUrls.set(item.id, validateComposeLauncherUrl(launcherUrls.get(item.id), item.id));
    } else if (item.app && launcherUrls.has(item.id)) {
      item.nextApp = composeLauncherUpdate(item, launcherUrls.get(item.id));
    }
  }
  const confirmation = `REMOVE COMPOSE WORKLOADS ${plan.prefix}`;
  if (selectedRemovals.size && removalConfirmation !== confirmation) {
    throw new Error(`Confirm deletions by entering ${confirmation}.`);
  }
  const { existingNetworks, missingNetworks, sharedMigrations, proxyStateSnapshot } =
    await preflightComposeReconciliation(
      plan,
      selectedRemovals,
      proxyConfigurations,
      onMigrationProgress,
    );
  const migrations = plan.actions.flatMap((item) =>
    item.action === 'update'
      ? managedVolumeRootMigrations(
          item.previous?.package?.deployment?.volumes || [],
          item.next?.package?.deployment?.volumes || [],
        )
          .filter((migration) => !migration.shared_scope)
          .map((migration) => ({ ...migration, id: item.id }))
      : [],
  );
  if (
    (migrations.length || sharedMigrations.length) &&
    !state.visiblePluginIds?.has('storage.core')
  ) {
    throw new Error('Install and enable storage.core before moving a Compose volume.');
  }
  const sharedCopies = sharedMigrations.map((migration) => ({
    runtime: plan.runtime,
    container: migration.stack_id,
    shared_scope: migration.shared_scope,
    volume: migration.name,
    source_root: migration.source_root,
    target_root: migration.target_root,
    compression: migration.compression || undefined,
    confirmation: `COPY MANAGED VOLUME ${migration.stack_id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root} SHARED SCOPE ${migration.shared_scope}`,
  }));
  if (migrations.length || sharedMigrations.length) {
    onMigrationProgress(
      `Preflight passed for ${migrations.length + sharedMigrations.length} managed volume migration(s). Confirm administrator access before any network or workload changes.`,
    );
    await confirmAdministratorElevation();
    onMigrationProgress(
      `Administrator access confirmed. ${migrations.length} volume(s) will be copied; source data will be retained.`,
    );
  }
  const createdNetworks = [];
  const applied = [];
  const migratedSharedKeys = new Set();
  const sharedCopyReceipts = [];
  const sharedCopyAttempts = [];
  const privateVolumeTransaction = {
    backups: new Map(),
    copyAttempted: [],
    receipts: [],
  };
  // Shared volume moves stop all readers as one stack transaction. Keep the full runtime ID for
  // each stopped consumer and update it whenever a replacement gets created; name-only starts
  // could otherwise wake a same-name container installed by another actor during the move.
  const stoppedSharedConsumers = new Map();
  // Journal the original identity immutably. Runtime rollback bookkeeping above may switch to a
  // replacement identity after apply begins, but staging recovery must retain the pre-migration ID.
  const journalStoppedConsumers = new Map();
  let stackWriteAttempted = false;
  const nextStack = composeStackAfterSelectedRemovals(plan.nextStack, selectedRemovals);
  const proxyPlans = plan.actions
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
      plan.removalCandidates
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
      (item.proxyExposurePlan || []).map((exposure) => ({ id: exposure.id, next: exposure })),
    )
    .concat(
      plan.removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || [])
            .filter((route) => route.exposure)
            .map((route) => ({ id: route.exposure.id, next: null })),
        ),
    );
  const proxyRoutesBefore = composeProxySnapshot(
    proxyStateSnapshot?.routes || [],
    composeProxyRouteSnapshot,
  );
  const proxyExposuresBefore = composeProxySnapshot(
    proxyStateSnapshot?.exposures || [],
    composeExposureSnapshot,
  );
  const proxyRoutesAfterById = new Map(proxyRoutesBefore.map((route) => [route.id, route]));
  for (const route of proxyPlans) {
    if (!route.id) continue;
    if (route.next) proxyRoutesAfterById.set(route.id, composeProxyRouteSnapshot(route.next));
    else proxyRoutesAfterById.delete(route.id);
  }
  const proxyExposuresAfterById = new Map(
    proxyExposuresBefore.map((exposure) => [exposure.id, exposure]),
  );
  for (const exposure of exposurePlans) {
    if (!exposure.id) continue;
    if (exposure.next)
      proxyExposuresAfterById.set(exposure.id, composeExposureSnapshot(exposure.next));
    else proxyExposuresAfterById.delete(exposure.id);
  }
  const proxyRoutesAfter = [...proxyRoutesAfterById.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
  const proxyExposuresAfter = [...proxyExposuresAfterById.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
  const hasProxyConfigurations =
    proxyConfigurations.size > 0 || proxyPlans.length > 0 || exposurePlans.length > 0;
  const hasRuntimeMutations =
    plan.actions.some((item) => item.action === 'create' || item.action === 'update') ||
    selectedRemovals.size > 0;
  const hasMutations =
    plan.actions.some((item) => item.action !== 'unchanged') ||
    selectedRemovals.size > 0 ||
    missingNetworks.length > 0 ||
    !stackMatches(plan.previousStack, nextStack) ||
    hasProxyConfigurations;
  let durableJournal = null;
  let applicationVerified = false;
  const checkpointMigration = async (phase = 'staging', cleanupPending = false) => {
    if (!durableJournal) return;
    const recovery = {
      private_backups: [...privateVolumeTransaction.backups].map(([id, backup]) => ({
        id,
        ...(backup.runtimeName ? { runtime_name: backup.runtimeName } : {}),
        backup_id: backup.backupId,
        runtime_id: backup.runtimeId,
        was_running: backup.wasRunning,
        stopped: Boolean(backup.stopped),
        renamed: Boolean(backup.renamed),
      })),
      private_copy_attempts: privateVolumeTransaction.copyAttempted.map((copy) => ({
        runtime: copy.runtime,
        container: copy.container,
        volume: copy.volume,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: copy.confirmation,
        compression: copy.compression || null,
        shared_scope: copy.shared_scope || null,
        stopped_container: copy.stopped_container || null,
      })),
      private_copy_receipts: privateVolumeTransaction.receipts,
      shared_copy_attempts: sharedCopyAttempts,
      shared_copy_receipts: sharedCopyReceipts,
      stopped_consumers: [...journalStoppedConsumers].map(([id, runtime_id]) => ({
        id,
        runtime_id,
        ...(plan.actions.find((item) => item.id === id)?.runtimeName
          ? { runtime_name: plan.actions.find((item) => item.id === id).runtimeName }
          : plan.removalCandidates.find((item) => item.id === id)?.runtimeName
            ? {
                runtime_name: plan.removalCandidates.find((item) => item.id === id).runtimeName,
              }
            : {}),
      })),
    };
    const expectedRevision = durableJournal.revision;
    try {
      durableJournal = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
        id: durableJournal.id,
        expected_revision: expectedRevision,
        phase,
        ...(cleanupPending ? { cleanup_pending: true } : {}),
        recovery,
      });
    } catch (error) {
      // A response can be lost after SQLite commits. Confirm the identical revision before
      // retrying or allowing another external mutation.
      const journals = await pluginOperation('apps.core', 'list_compose_migrations', {}).catch(
        () => null,
      );
      const committed = Array.isArray(journals)
        ? journals.find(
            (journal) =>
              journal.id === durableJournal.id &&
              journal.revision === expectedRevision + 1 &&
              journal.phase === phase &&
              JSON.stringify(journal.recovery) === JSON.stringify(recovery),
          )
        : null;
      if (!committed) throw error;
      durableJournal = committed;
    }
  };
  if (hasMutations || migrations.length || sharedMigrations.length) {
    durableJournal = await pluginOperation('apps.core', 'begin_compose_migration', {
      stack_id: nextStack?.id || plan.prefix,
      runtime: plan.runtime,
      document: composeDocument || undefined,
      launcher_urls: Object.fromEntries(launcherUrls),
      display_names: Object.fromEntries(plan.actions.map((item) => [item.id, item.next.name])),
      selected_removals: [...selectedRemovals].sort(),
      removal_confirmation: removalConfirmation,
      has_proxy_configurations: hasProxyConfigurations,
      has_runtime_mutations: hasRuntimeMutations,
      expected_stack_checked: true,
      expected_stack: plan.previousStack || null,
      review_state: {
        base_stack: plan.previousStack || null,
        target_stack: nextStack || null,
        catalog_entries_before: [
          ...plan.actions.map((item) => item.previous).filter(Boolean),
          ...plan.removalCandidates
            .filter((item) => selectedRemovals.has(item.id))
            .map((item) => item.previous),
        ],
        catalog_entries_after: plan.actions.map((item) => item.next).filter(Boolean),
        proxy_routes_before: proxyRoutesBefore,
        proxy_routes_after: proxyRoutesAfter,
        proxy_exposures_before: proxyExposuresBefore,
        proxy_exposures_after: proxyExposuresAfter,
      },
    });
  }
  try {
    const knownNetworks = new Set(existingNetworks);
    for (const migration of sharedMigrations) {
      for (const consumer of migration.consumers) {
        if (!consumer.wasRunning || stoppedSharedConsumers.has(consumer.id)) continue;
        const consumerAction = plan.actions.find((item) => item.id === consumer.id);
        if (!consumerAction?.expectedRuntimeId || consumerAction.runtimeState !== 'running') {
          throw new Error(
            `Runtime identity for shared-volume consumer ${consumer.id} is unavailable; refusing to stop it.`,
          );
        }
        stoppedSharedConsumers.set(consumer.id, consumerAction.expectedRuntimeId);
        journalStoppedConsumers.set(consumer.id, consumerAction.expectedRuntimeId);
        await checkpointMigration('staging');
        await pluginOperation(runtimePlugin, 'stop', {
          ...runtimeTargetInput(consumer.id, consumerAction.runtimeName),
          expected_runtime_id: consumerAction.expectedRuntimeId,
          expected_runtime_state: 'running',
        });
      }
    }
    for (const [index, copy] of sharedCopies.entries()) {
      onMigrationProgress(
        `Copying shared stack volume ${copy.shared_scope}/${copy.volume} (${index + 1}/${sharedCopies.length})…`,
      );
      sharedCopyAttempts.push({
        runtime: copy.runtime,
        container: copy.container,
        volume: copy.volume,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: copy.confirmation,
        compression: copy.compression || null,
        shared_scope: copy.shared_scope,
      });
      await checkpointMigration('staging');
      try {
        const result = await pluginOperation('storage.core', 'copy_managed_volume', copy);
        sharedCopyReceipts.push(managedVolumeCopyRollbackInput(copy, result));
        migratedSharedKeys.add(`${copy.shared_scope}\0${copy.volume}`);
        await checkpointMigration('staging');
      } catch (error) {
        const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
          container: copy.container,
        }).catch(() => []);
        const receipt = managedVolumeCopyReceiptsForIntent(receipts, copy)[0] || null;
        if (receipt) {
          sharedCopyReceipts.push(managedVolumeCopyRollbackInput(copy, receipt));
        }
        throw error;
      }
    }
    if (migrations.length) {
      await stageComposePrivateVolumeMigrations(
        plan,
        migrations,
        runtimePlugin,
        privateVolumeTransaction,
        onMigrationProgress,
        stoppedSharedConsumers,
        checkpointMigration,
      );
    }
    await checkpointMigration('applying');
    for (const id of missingNetworks) {
      try {
        await pluginOperation(runtimePlugin, 'ensure_network', { id });
        createdNetworks.push(id);
        knownNetworks.add(id);
      } catch (error) {
        const refreshed = parseRuntimeNetworkNamesStrict(
          await pluginOperation(runtimePlugin, 'list_networks', {}),
        );
        if (!refreshed.includes(id)) throw error;
        knownNetworks.add(id);
      }
    }
    for (const item of plan.actions) {
      if (item.action === 'unchanged') {
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
          applied.push(item);
        }
        continue;
      }
      if (item.action === 'create' || item.action === 'update') {
        for (const dependency of composeShouldWaitForDependencies(item)
          ? composeDependencyDefinitions(item.next.package?.deployment)
          : []) {
          const dependencyAction = plan.actions.find(
            (candidate) => candidate.id === dependency.service,
          );
          if (
            dependencyAction?.coordinatedPrivateMigration ||
            dependencyAction?.sharedMigrationMember
          ) {
            continue;
          }
          await waitForComposeDependency(
            runtimePlugin,
            dependency.service,
            dependency.condition,
            undefined,
            dependencyAction?.nextRuntimeName || dependencyAction?.runtimeName,
          );
        }
      }
      if (item.action === 'update') {
        await updateCatalogWorkloadWithRollback(
          item.previous,
          item.next,
          runtimePlugin,
          onMigrationProgress,
          {
            stackSharedMigration: true,
            migratedSharedKeys,
            expectedRuntimeId: item.coordinatedPrivateMigration ? null : item.expectedRuntimeId,
            expectedRuntimeAbsent: item.coordinatedPrivateMigration,
            captureRuntimeIdentity: item.coordinatedPrivateMigration,
            preMigratedVolumeNames: migrations
              .filter((migration) => migration.id === item.id)
              .map((migration) => migration.name),
            // The stack transaction already quiesced every shared-volume consumer. This
            // replacement remains stopped until the entire stack is coherent and the parent
            // transaction starts the current runtime IDs together.
            expectedRuntimeState: item.coordinatedPrivateMigration
              ? null
              : item.sharedMigrationMember
                ? 'stopped'
                : item.runtimeState,
            onReplacementRuntimeId: (runtimeId) => {
              item.appliedRuntimeId = runtimeId;
              if (item.sharedMigrationMember && stoppedSharedConsumers.has(item.id)) {
                stoppedSharedConsumers.set(item.id, runtimeId);
              }
            },
          },
        );
        applied.push(item);
        if (item.proxyPlan?.length) {
          // Updating a Compose host port changes the reverse proxy's upstream target. Stage the
          // rollback before dispatch because the provider may reload even if its response is lost.
          item.proxyPlanApplied = true;
          await applyCatalogProxyRoutePlan(item.proxyPlan);
        }
        await applyComposeLauncherUpdate(item);
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
        }
        continue;
      }
      if (item.action === 'catalog') {
        await upsertComposeCatalogAndConfirm(item.next);
        applied.push(item);
        await applyComposeLauncherUpdate(item);
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
        }
        continue;
      }
      await createComposeWorkload(
        item,
        runtimePlugin,
        launcherUrls.get(item.id),
        item.proxyCreatePlan || [],
        item.proxyExposurePlan || [],
      );
      applied.push(item);
      await applyComposeLauncherUpdate(item);
      if (item.proxyPlan?.length) {
        await applyCatalogProxyRoutePlan(item.proxyPlan);
        item.proxyPlanApplied = true;
      }
    }
    for (const candidate of plan.removalCandidates.filter((item) =>
      selectedRemovals.has(item.id),
    )) {
      await retireComposeWorkload(candidate, runtimePlugin);
      applied.push({ action: 'remove', ...candidate });
    }
    await verifyComposeLauncherUpdates(plan);
    if (nextStack && JSON.stringify(plan.previousStack) !== JSON.stringify(nextStack)) {
      stackWriteAttempted = true;
      try {
        await pluginOperation('apps.core', 'upsert_stack', nextStack);
      } catch (error) {
        const stacks = await pluginOperation('apps.core', 'list_stacks', {});
        if (!Array.isArray(stacks) || !stacks.some((stack) => stackMatches(stack, nextStack))) {
          throw error;
        }
      }
    }
    await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals, {
      allowStoppedMigrationMembers: true,
    });
    const stagedConsumerIds = new Set([
      ...stoppedSharedConsumers.keys(),
      ...privateVolumeTransaction.backups.keys(),
    ]);
    for (const item of plan.actions) {
      for (const dependency of composeShouldWaitForDependencies(item)
        ? composeDependencyDefinitions(item.next.package?.deployment)
        : []) {
        if (!stagedConsumerIds.has(dependency.service)) continue;
        await waitForComposeDependency(runtimePlugin, dependency.service, dependency.condition);
      }
      const backup = privateVolumeTransaction.backups.get(item.id);
      const expectedRuntimeId =
        stoppedSharedConsumers.get(item.id) || (backup?.wasRunning ? item.appliedRuntimeId : null);
      if (!expectedRuntimeId) continue;
      if (backup && expectedRuntimeId !== item.appliedRuntimeId) {
        throw new Error(`Replacement runtime identity for ${item.id} could not be verified.`);
      }
      await pluginOperation(runtimePlugin, 'start', {
        ...runtimeTargetInput(item.id, item.nextRuntimeName || item.runtimeName),
        expected_runtime_id: expectedRuntimeId,
        expected_runtime_state: 'stopped',
      });
      if (backup) backup.replacementStarted = true;
    }
    await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals);
    applicationVerified = true;
    // The stack, catalog, launchers, and replacement workloads are now verified as one
    // committed state. Persist this boundary before deleting rollback workloads so an interrupted
    // cleanup can be retried without replaying or undoing the active stack.
    if (privateVolumeTransaction.backups.size) {
      await checkpointMigration('applying', true);
    }
    const cleanupPending = [];
    for (const [id, backup] of privateVolumeTransaction.backups) {
      try {
        await pluginOperation(runtimePlugin, 'remove', {
          ...runtimeTargetInput(id, backup.backupId),
          expected_runtime_id: backup.runtimeId,
          expected_runtime_state: 'stopped',
        });
        backup.renamed = false;
        await checkpointMigration('applying', true);
      } catch (cleanupError) {
        cleanupPending.push(backup.backupId);
        onMigrationProgress(
          `The stack is active, but stopped rollback workload ${backup.backupId} needs cleanup: ${errorMessage(cleanupError, 'runtime cleanup failed')}.`,
        );
      }
    }
    if (!cleanupPending.length) await checkpointMigration('committed');
    return {
      created: plan.actions.filter((item) => item.action === 'create').length,
      updated: plan.actions.filter((item) => item.action === 'update').length,
      unchanged: plan.actions.filter((item) => item.action === 'unchanged').length,
      cleanupPending,
      preservedVolumes: plan.actions.reduce((count, item) => {
        if (!item.previous?.package) return count;
        const previous = item.previous.package.deployment?.volumes || [];
        const declared = new Set(
          item.next.package.deployment?.volumes?.map((volume) => volume.name) || [],
        );
        return count + previous.filter((volume) => !declared.has(volume.name)).length;
      }, 0),
    };
  } catch (error) {
    if (applicationVerified) {
      throw new Error(
        `Compose changes are active and verified, but rollback cleanup could not be checkpointed: ${errorMessage(error, 'journal update failed')}. Review the migration journal before retrying.`,
      );
    }
    const rollbackErrors = [];
    for (const [id, expectedRuntimeId] of stoppedSharedConsumers) {
      const item = plan.actions.find((candidate) => candidate.id === id);
      if (item?.appliedRuntimeId !== expectedRuntimeId) continue;
      try {
        const inventory = await pluginOperation(runtimePlugin, 'list', {});
        const identity = runtimeContainerIdentityForWorkload(inventory, id);
        if (identity?.expected_runtime_id !== expectedRuntimeId) continue;
        if (parseRuntimeContainerState(inventory, id) === 'running') {
          await pluginOperation(runtimePlugin, 'stop', {
            id,
            expected_runtime_id: expectedRuntimeId,
            expected_runtime_state: 'running',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(
          `${id} replacement stop: ${errorMessage(rollbackError, 'could not quiesce replacement before rollback')}`,
        );
      }
    }
    if (stackWriteAttempted) {
      try {
        await compensateComposeStackWrite(plan, pluginOperation);
      } catch (rollbackError) {
        rollbackErrors.push(
          `stack ${plan.nextStack?.id || plan.previousStack?.id}: ${errorMessage(rollbackError, 'restore failed')}`,
        );
      }
    }
    for (const item of [...applied].reverse()) {
      if (item.proxyPlanApplied && item.action === 'update') {
        try {
          await applyCatalogProxyRoutePlan(
            item.proxyPlan.map((route) => ({
              ...route,
              previous: route.next,
              next: route.previous,
            })),
          );
          item.proxyPlanApplied = false;
        } catch (rollbackError) {
          rollbackErrors.push(
            `${item.id} proxy route: ${errorMessage(rollbackError, 'route restoration failed')}`,
          );
        }
      }
      try {
        if (item.proxyCreateApplied) {
          await removeComposeProxyPublications(
            item.proxyCreatePlan || [],
            item.proxyExposurePlan || [],
          );
          item.proxyCreateApplied = false;
        }
      } catch (rollbackError) {
        rollbackErrors.push(`${item.id} proxy: ${errorMessage(rollbackError, 'rollback failed')}`);
      }
      try {
        if (item.action === 'update') {
          if (item.coordinatedPrivateMigration) {
            const inventory = await pluginOperation(runtimePlugin, 'list', {});
            const identity = runtimeContainerIdentityForWorkload(inventory, item.id);
            const currentId = identity?.expected_runtime_id;
            if (currentId && currentId !== item.appliedRuntimeId) {
              throw new Error(
                `Replacement runtime identity for ${item.id} changed during rollback.`,
              );
            }
            if (currentId) {
              const currentState = parseRuntimeContainerState(inventory, item.id);
              if (currentState === 'running') {
                await pluginOperation(runtimePlugin, 'stop', {
                  id: item.id,
                  expected_runtime_id: currentId,
                  expected_runtime_state: 'running',
                });
              }
              await pluginOperation(runtimePlugin, 'remove', {
                id: item.id,
                expected_runtime_id: currentId,
                expected_runtime_state: 'stopped',
              });
            }
            await upsertComposeCatalogAndConfirm(item.previous);
          } else {
            await updateCatalogWorkloadWithRollback(
              item.next,
              item.previous,
              runtimePlugin,
              () => {},
              {
                stackSharedMigration: true,
                migratedSharedKeys,
                expectedRuntimeId: item.appliedRuntimeId,
                expectedRuntimeState: item.sharedMigrationMember ? 'stopped' : item.runtimeState,
                onReplacementRuntimeId: (runtimeId) => {
                  if (item.sharedMigrationMember && stoppedSharedConsumers.has(item.id)) {
                    stoppedSharedConsumers.set(item.id, runtimeId);
                  }
                },
              },
            );
          }
        } else if (item.action === 'catalog') {
          await upsertComposeCatalogAndConfirm(item.previous);
        } else if (item.action === 'create') {
          await rollbackComposeCreateWorkload(item, runtimePlugin);
        } else if (item.action === 'remove') {
          await restoreComposeWorkload(item, runtimePlugin);
        }
      } catch (rollbackError) {
        rollbackErrors.push(
          `${item.id} workload: ${errorMessage(rollbackError, 'rollback failed')}`,
        );
      }
      try {
        await restoreComposeLauncherUpdate(item);
      } catch (rollbackError) {
        rollbackErrors.push(
          `${item.id} launcher: ${errorMessage(rollbackError, 'restore failed')}`,
        );
      }
    }
    rollbackErrors.push(
      ...(await rollbackComposePrivateVolumeMigrations(privateVolumeTransaction, runtimePlugin)),
    );
    for (const id of privateVolumeTransaction.backups.keys()) {
      stoppedSharedConsumers.delete(id);
    }
    for (const receipt of [...sharedCopyReceipts].reverse()) {
      try {
        await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
      } catch (rollbackError) {
        rollbackErrors.push(
          `shared volume ${receipt.shared_scope}/${receipt.volume}: ${errorMessage(rollbackError, 'copy rollback failed')}`,
        );
      }
    }
    for (const [id, expectedRuntimeId] of stoppedSharedConsumers) {
      try {
        await pluginOperation(runtimePlugin, 'start', {
          id,
          expected_runtime_id: expectedRuntimeId,
          expected_runtime_state: 'stopped',
        });
      } catch (rollbackError) {
        rollbackErrors.push(
          `${id} restart: ${errorMessage(rollbackError, 'workload restart failed')}`,
        );
      }
    }
    for (const id of [...createdNetworks].reverse()) {
      try {
        await pluginOperation(runtimePlugin, 'remove_network', { id });
      } catch (rollbackError) {
        rollbackErrors.push(`network ${id}: ${errorMessage(rollbackError, 'cleanup failed')}`);
      }
    }
    if (rollbackErrors.length) {
      // Once application/proxy changes began, the storage-only recovery action is no longer
      // sufficient. Leave the phase at applying so the UI requires a full operator review.
      const recoveryPhase = durableJournal?.phase === 'applying' ? 'applying' : 'needs_attention';
      await checkpointMigration(recoveryPhase).catch((journalError) => {
        rollbackErrors.push(
          `migration journal: ${errorMessage(journalError, 'could not persist recovery status')}`,
        );
      });
      throw new Error(
        `${errorMessage(error, 'Compose reconciliation failed.')} Rollback was incomplete: ${rollbackErrors.join('; ')}. Inspect the listed workloads and networks before retrying.`,
      );
    }
    await checkpointMigration('rolled_back');
    throw error;
  }
}
