// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderAppsManager } from '../apps/manager.js';
import {
  confirmAdministratorElevation,
  parseRuntimeContainerNames,
  parseRuntimeContainerState,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeTargetInput,
} from '../apps/runtime.js';
import { managedVolumeCopyReceiptsForIntent, managedVolumeCopyRollbackInput } from './launcher.js';
import { rollbackComposePrivateVolumeMigrations } from './plan.js';
import { key } from '../core/state.js';
import { errorMessage, toast } from '../shell/router.js';

export async function recoverComposeMigrationJournal(journal) {
  await confirmAdministratorElevation();
  const runtimePlugin = runtimePluginId(journal.runtime);
  const lookupReceipts = async (copy) => {
    const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
      container: copy.container,
    });
    if (!Array.isArray(receipts)) throw new Error('Storage returned an invalid copy-receipt list.');
    return managedVolumeCopyReceiptsForIntent(receipts, copy).map((receipt) =>
      managedVolumeCopyRollbackInput(copy, receipt),
    );
  };
  const privateAttempts = journal.recovery?.private_copy_attempts || [];
  const recoveredPrivateReceipts = [
    ...(journal.recovery?.private_copy_receipts || []),
    ...(await Promise.all(privateAttempts.map(lookupReceipts))).flat(),
  ];
  const privateTransaction = {
    backups: new Map(
      (journal.recovery?.private_backups || []).map((backup) => [
        backup.id,
        {
          backupId: backup.backup_id,
          runtimeName: runtimeNameForDeployment({ runtime_name: backup.runtime_name }),
          runtimeId: backup.runtime_id,
          wasRunning: backup.was_running,
          stopped: backup.stopped,
          renamed: backup.renamed,
        },
      ]),
    ),
    copyAttempted: (journal.recovery?.private_copy_attempts || []).map((copy) => ({ ...copy })),
    receipts: [
      ...new Map(
        recoveredPrivateReceipts.map((receipt) => [receipt.target_subvolume_uuid, receipt]),
      ).values(),
    ],
  };
  const errors = [];
  errors.push(...(await rollbackComposePrivateVolumeMigrations(privateTransaction, runtimePlugin)));
  const sharedAttempts = journal.recovery?.shared_copy_attempts || [];
  const recoveredShared = new Set();
  const sharedReceipts = [
    ...(journal.recovery?.shared_copy_receipts || []),
    ...(await Promise.all(sharedAttempts.map(lookupReceipts))).flat(),
  ];
  for (const copy of [...sharedAttempts].reverse()) {
    const key = `${copy.container}\0${copy.source_root}\0${copy.target_root}`;
    if (recoveredShared.has(key)) continue;
    recoveredShared.add(key);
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
  for (const receipt of [
    ...new Map(sharedReceipts.map((receipt) => [receipt.target_subvolume_uuid, receipt])).values(),
  ].reverse()) {
    try {
      await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
    } catch (error) {
      errors.push(
        `${receipt.shared_scope}/${receipt.volume}: ${errorMessage(error, 'copy rollback failed')}`,
      );
    }
  }
  for (const consumer of [...(journal.recovery?.stopped_consumers || [])].reverse()) {
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const runtimeName = runtimeNameForDeployment({ runtime_name: consumer.runtime_name });
      const identity = runtimeContainerIdentityForWorkload(inventory, consumer.id, runtimeName);
      if (identity?.expected_runtime_id !== consumer.runtime_id) {
        errors.push(`${consumer.id}: runtime identity changed; left untouched`);
        continue;
      }
      if (parseRuntimeContainerState(inventory, runtimeName || consumer.id) === 'stopped') {
        await pluginOperation(runtimePlugin, 'start', {
          ...runtimeTargetInput(consumer.id, runtimeName),
          expected_runtime_id: consumer.runtime_id,
          expected_runtime_state: 'stopped',
        });
      }
    } catch (error) {
      errors.push(`${consumer.id}: ${errorMessage(error, 'workload restart failed')}`);
    }
  }
  const phase = errors.length ? 'needs_attention' : 'rolled_back';
  const result = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
    id: journal.id,
    expected_revision: journal.revision,
    phase,
    recovery: composeMigrationRecoveryWithObservedBackups(
      journal.recovery,
      privateTransaction.backups,
    ),
  });
  if (errors.length) {
    throw new Error(`Recovery remains incomplete (${result.phase}): ${errors.join('; ')}`);
  }
  return result;
}

export function composeMigrationRecoveryWithObservedBackups(recovery = {}, backups = new Map()) {
  return {
    ...structuredClone(recovery),
    private_backups: [...backups].map(([id, backup]) => ({
      id,
      ...(backup.runtimeName ? { runtime_name: backup.runtimeName } : {}),
      backup_id: backup.backupId,
      runtime_id: backup.runtimeId,
      was_running: Boolean(backup.wasRunning),
      stopped: Boolean(backup.stopped),
      renamed: Boolean(backup.renamed),
    })),
  };
}

export async function retryComposeMigrationBackupCleanup(journal) {
  if (journal.phase !== 'applying' || journal.version < 3) {
    throw new Error('Only a verified migration with pending backup cleanup can be resumed.');
  }
  await confirmAdministratorElevation();
  const confirmation = `REMOVE COMPOSE ROLLBACK WORKLOADS ${journal.stack_id}`;
  const supplied = window.prompt(
    `The updated stack is already active. This permanently removes only stopped rollback containers; managed volume data is retained. Type exactly: ${confirmation}`,
  );
  if (supplied !== confirmation) {
    throw new Error('Rollback cleanup was cancelled or the confirmation did not match.');
  }

  const runtimePlugin = runtimePluginId(journal.runtime);
  const recovery = structuredClone(journal.recovery || {});
  recovery.private_backups ||= [];
  for (const backup of recovery.private_backups) {
    if (!backup.renamed) continue;
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const names = parseRuntimeContainerNames(inventory);
    const backupRuntimeName = backup.backup_id;
    if (names.includes(backupRuntimeName)) {
      const identity = runtimeContainerIdentityForWorkload(inventory, backup.id, backupRuntimeName);
      if (identity?.expected_runtime_id !== backup.runtime_id) {
        throw new Error(
          `${backup.backup_id}: rollback container identity changed; left untouched.`,
        );
      }
      if (parseRuntimeContainerState(inventory, backupRuntimeName) !== 'stopped') {
        throw new Error(`${backup.backup_id}: rollback container is not stopped; left untouched.`);
      }
      await pluginOperation(runtimePlugin, 'remove', {
        ...runtimeTargetInput(backup.id, backupRuntimeName),
        expected_runtime_id: backup.runtime_id,
        expected_runtime_state: 'stopped',
      });
    }
    backup.renamed = false;
    journal = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
      id: journal.id,
      expected_revision: journal.revision,
      phase: 'applying',
      cleanup_pending: true,
      recovery,
    });
  }
  return pluginOperation('apps.core', 'checkpoint_compose_migration', {
    id: journal.id,
    expected_revision: journal.revision,
    phase: 'committed',
    recovery,
  });
}

export async function closeUnreplayableComposeReview(journal) {
  if (journal.phase !== 'applying') {
    throw new Error('Only an applying migration can be closed after manual review.');
  }
  await confirmAdministratorElevation();
  const confirmation = `ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION ${journal.stack_id}`;
  const supplied = window.prompt(
    'Inspect the live workloads, catalog, managed volumes, and proxy routes first. No rollback will be performed by HomeKhelper. Type exactly: ' +
      confirmation,
  );
  if (supplied !== confirmation) {
    throw new Error('Manual review was cancelled or the confirmation did not match.');
  }
  const note = window.prompt(
    'Record what you inspected and how you resolved the situation. This note is retained in the migration journal.',
  );
  if (note === null || note.trim().length < 16) {
    throw new Error('Enter a review note of at least 16 characters.');
  }
  return pluginOperation('apps.core', 'resolve_compose_migration_review', {
    id: journal.id,
    expected_revision: journal.revision,
    confirmation,
    note,
  });
}

export function appendComposeMigrationJournalDetails(row, journal) {
  const details = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Inspect saved migration state';
  const pre = document.createElement('pre');
  pre.className = 'operation-result-json';
  pre.textContent = JSON.stringify(
    {
      recovery: journal.recovery,
      review_state: journal.review_state || null,
      resolution: journal.resolution || null,
    },
    null,
    2,
  );
  details.append(summary, pre);
  row.append(details);
}

export async function renderComposeMigrationRecovery(shell) {
  let journals;
  try {
    journals = await pluginOperation('apps.core', 'list_compose_migrations', {});
  } catch (error) {
    if (error.status === 403) return;
    throw error;
  }
  if (!Array.isArray(journals) || !journals.length) return;
  const section = document.createElement('section');
  section.className = 'ui-alert ui-alert--warning';
  section.setAttribute('aria-label', 'Interrupted Compose operations');
  const title = document.createElement('strong');
  title.textContent = 'Compose operation recovery';
  section.append(title);
  for (const journal of journals) {
    const row = document.createElement('div');
    row.className = 'compose-migration-recovery-row';
    const summary = document.createElement('p');
    const copyCount =
      (journal.recovery?.private_copy_attempts?.length || 0) +
      (journal.recovery?.shared_copy_attempts?.length || 0);
    summary.textContent = `${journal.stack_id} · ${journal.runtime} · ${journal.phase.replaceAll('_', ' ')} · ${copyCount} volume copy attempt(s)`;
    row.append(summary);
    if (journal.phase === 'recovering') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'The service is recovering staged work. Any copied data is preserved for administrator review.';
      row.append(detail);
    } else if (['preparing', 'staging', 'needs_attention'].includes(journal.phase)) {
      const recover = document.createElement('button');
      recover.type = 'button';
      recover.className = 'ui-button ui-button--secondary';
      recover.textContent = 'Recover staged operation';
      recover.onclick = async () => {
        recover.disabled = true;
        try {
          await recoverComposeMigrationJournal(journal);
          await renderAppsManager(shell);
        } catch (error) {
          recover.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Compose operation recovery failed.');
          row.append(failure);
        }
      };
      row.append(recover);
    } else if (journal.phase === 'applying' && journal.version >= 3) {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'The updated stack is active and verified. Cleanup of one or more stopped rollback containers was interrupted; managed volume data remains in place.';
      row.append(detail);
      appendComposeMigrationJournalDetails(row, journal);
      const cleanup = document.createElement('button');
      cleanup.type = 'button';
      cleanup.className = 'ui-button ui-button--secondary';
      cleanup.textContent = 'Finish rollback cleanup';
      cleanup.onclick = async () => {
        cleanup.disabled = true;
        try {
          await retryComposeMigrationBackupCleanup(journal);
          toast('Stopped rollback containers were cleaned up. Managed data was retained.');
          await renderAppsManager(shell);
        } catch (error) {
          cleanup.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Rollback cleanup could not be completed.');
          row.append(failure);
        }
      };
      row.append(cleanup);
    } else if (journal.phase === 'applying') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'This operation cannot be replayed automatically. Inspect the live workloads, saved stack and workload snapshots, managed-volume receipts, and proxy routes. Closing this review records that you checked the live state; HomeKhelper will perform no rollback.';
      row.append(detail);
      appendComposeMigrationJournalDetails(row, journal);
      const review = document.createElement('button');
      review.type = 'button';
      review.className = 'ui-button ui-button--secondary';
      review.textContent = 'Acknowledge review and close';
      review.onclick = async () => {
        review.disabled = true;
        try {
          await closeUnreplayableComposeReview(journal);
          toast('Manual review recorded. No rollback was performed.');
          await renderAppsManager(shell);
        } catch (error) {
          review.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Compose review could not be recorded.');
          row.append(failure);
        }
      };
      row.append(review);
    } else if (journal.phase === 'reviewed') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'Operator acknowledged uncertainty. No rollback was performed. The journal is retained for review.';
      row.append(detail);
      if (journal.resolution?.note) {
        const note = document.createElement('p');
        note.textContent = `Review note: ${journal.resolution.note}`;
        row.append(note);
      }
      appendComposeMigrationJournalDetails(row, journal);
    } else {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'Application changes had started before interruption. Check workload identities, app definitions, volume roots, and proxy routes before resuming manually; automatic storage-only compensation is disabled for this phase.';
      row.append(detail);
    }
    section.append(row);
  }
  shell.append(section);
}
