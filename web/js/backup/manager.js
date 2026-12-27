// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { managerHeading, managerTextField } from '../apps/stack-membership.js';
import { renderUnifiedBackupRestoreWorkspace } from './unified-restore.js';
import { backupVersionsEditor } from './versions.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function backupEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create backup job';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Backups copy a managed folder to a versioned destination. Prefix the source with files/ to select a folder from Files; unprefixed paths continue to use managed application data.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'documents',
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('Source folder', 'source', existing?.source || '', { required: true }),
    managerTextField('Destination folder', 'destination', existing?.destination || '', {
      required: true,
    }),
    managerTextField(
      'Versions to retain (optional)',
      'keep_versions',
      existing?.keep_versions ?? '',
      {
        type: 'number',
        min: '1',
        max: '3650',
      },
    ),
  );
  const enabled = document.createElement('label');
  enabled.className = 'checkbox-label';
  const enabledInput = document.createElement('input');
  enabledInput.type = 'checkbox';
  enabledInput.name = 'enabled';
  enabledInput.checked = existing?.enabled ?? true;
  enabled.append(enabledInput, ' Enabled');
  form.append(enabled);
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save backup job', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const retention = String(fields.get('keep_versions') || '').trim();
    const nextRetention = retention ? Number(retention) : null;
    const previousRetention = existing?.keep_versions ?? null;
    if (
      nextRetention !== null &&
      (previousRetention === null || nextRetention < previousRetention) &&
      !window.confirm(
        `Keep only the newest ${nextRetention} local versions? Older verified versions may be permanently deleted after the next successful backup. No versions are deleted now.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.core', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        source: String(fields.get('source')).trim(),
        destination: String(fields.get('destination')).trim(),
        enabled: fields.get('enabled') === 'on',
        keep_versions: nextRetention,
      });
      toast('Backup job saved');
      await renderBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The backup job could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

export async function renderBackupsManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = managerHeading('Protected copies', 'Backup jobs', '+ Create backup job', () =>
    backupEditor(root),
  );
  const createJob = heading.lastElementChild;
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  headingActions.append(
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () => renderUnifiedBackupRestoreWorkspace(root),
    }),
    createJob,
  );
  heading.replaceChildren(heading.firstElementChild, headingActions);
  shell.append(heading);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage local versioned backup jobs. Running a job copies its selected managed source; it does not touch arbitrary host paths.';
  shell.append(intro);
  const jobs = await pluginOperation('backup.core', 'list', {});
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  if (!jobs.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-app';
    empty.textContent = 'No backup jobs are configured.';
    grid.append(empty);
  }
  for (const job of jobs) {
    const card = document.createElement('article');
    card.className =
      'ui-card ui-card--interactive ui-animate-in app-manager-card' +
      (job.enabled ? '' : ' disabled');
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = 'B';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = job.name;
    const state = document.createElement('span');
    state.textContent = job.enabled ? 'Enabled' : 'Disabled';
    details.append(name, state);
    top.append(icon, details);
    const paths = document.createElement('p');
    paths.className = 'manager-card-detail';
    paths.textContent = `${job.source} → ${job.destination} · ${job.keep_versions ?? 'all'} version(s)`;
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const run = ui.button('Run now', { variant: 'ghost' });
    run.onclick = async () => {
      if (
        !(await ui.confirm(
          'Run backup now',
          `Run ${job.name} now? This will create a backup version.`,
          { confirmLabel: 'Run now' },
        ))
      )
        return;
      run.disabled = true;
      try {
        await pluginOperation('backup.core', 'run', { id: job.id });
        toast('Backup completed');
      } catch (error) {
        toast(errorMessage(error, 'The backup did not complete.'));
      } finally {
        run.disabled = false;
      }
    };
    const edit = ui.button('Edit', { variant: 'ghost', onClick: () => backupEditor(root, job) });
    const versions = ui.button('Versions', {
      variant: 'ghost',
      onClick: () => backupVersionsEditor(root, job),
    });
    const recovery = ui.button('Recovery', {
      variant: 'ghost',
      icon: 'refresh',
      onClick: () => renderBackupRecoveryWorkspace(root, job),
    });
    const remove = ui.button('Remove', { variant: 'danger' });
    remove.onclick = async () => {
      if (
        !(await ui.confirm(
          'Remove backup job',
          `Remove ${job.name}? Existing backup versions are kept.`,
          { confirmLabel: 'Remove', danger: true },
        ))
      )
        return;
      remove.disabled = true;
      try {
        await pluginOperation('backup.core', 'remove', { id: job.id });
        toast('Backup job removed; stored versions were kept');
        await renderBackupsManager(root);
      } catch (error) {
        toast(errorMessage(error, 'The backup job could not be removed.'));
        remove.disabled = false;
      }
    };
    controls.append(run, versions, recovery, edit, remove);
    card.append(top, paths, controls);
    grid.append(card);
  }
  shell.append(grid);
  root.append(shell);
}

export async function renderBackupRecoveryWorkspace(root, job) {
  root.replaceChildren();
  const shell = document.createElement('section');
  shell.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `Recovery · ${job.name}`;
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const scan = ui.button('Scan interrupted work', { variant: 'primary', icon: 'refresh' });
  heading.append(title, back, scan);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Inspect interrupted backup and restore work for this job. A verified backup can be published as a completed version; partial backup data can be discarded. Restore recovery only removes a staging folder with a valid HomeKhelper ownership receipt.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const backupSection = ui.card([], { className: 'backup-recovery-section' });
  const backupTitle = document.createElement('h3');
  backupTitle.textContent = 'Interrupted backup';
  const backupList = document.createElement('div');
  backupList.className = 'apps-manager-grid';
  const restoreSection = ui.card([], { className: 'backup-recovery-section' });
  const restoreTitle = document.createElement('h3');
  restoreTitle.textContent = 'Interrupted restore';
  const restoreHelp = document.createElement('p');
  restoreHelp.className = 'hint';
  restoreHelp.textContent =
    'Enter the destination path you selected for the restore. Only attempts owned by HomeKhelper at that destination are shown.';
  const restoreForm = document.createElement('form');
  restoreForm.className = 'manager-form';
  const destinationLabel = document.createElement('label');
  destinationLabel.className = 'ui-field';
  destinationLabel.append(document.createTextNode('Restore destination'));
  const destination = document.createElement('input');
  destination.className = 'ui-field-control';
  destination.required = true;
  destination.maxLength = 512;
  destination.placeholder = 'files/restored-data';
  destinationLabel.append(destination);
  const restoreScan = ui.button('Inspect restore attempts', { variant: 'ghost', type: 'submit' });
  restoreForm.append(destinationLabel, restoreScan);
  const restoreList = document.createElement('div');
  restoreList.className = 'apps-manager-grid';
  backupSection.append(backupTitle, backupList);
  restoreSection.append(restoreTitle, restoreHelp, restoreForm, restoreList);
  shell.append(heading, intro, status, backupSection, restoreSection);
  root.append(shell);

  const renderBackupStaging = async () => {
    backupList.replaceChildren();
    const attempts = await pluginOperation('backup.core', 'list_staging', { id: job.id });
    if (!Array.isArray(attempts)) throw new Error('Backup recovery returned an invalid inventory.');
    if (!attempts.length) {
      backupList.append(
        ui.emptyState(
          'No interrupted backup was found',
          'Completed versions remain available in the Versions view.',
          { icon: 'archive' },
        ),
      );
      return 0;
    }
    for (const attempt of attempts) {
      const card = ui.card([], { className: 'backup-recovery-attempt' });
      const label = document.createElement('strong');
      label.textContent = `Version ${attempt.version}`;
      const detail = document.createElement('p');
      detail.className = 'hint';
      detail.textContent = attempt.verified
        ? 'All manifest entries and file hashes verify. This attempt can be published.'
        : 'This attempt is incomplete or failed integrity verification. It can only be discarded.';
      const actions = document.createElement('div');
      actions.className = 'app-manager-controls';
      const recover = async (action, button) => {
        const actionWord = action.toUpperCase();
        const confirmation = `RECOVER BACKUP ${job.id} VERSION ${attempt.version} ACTION ${actionWord}`;
        const typed = window.prompt(
          `Type this exact phrase to ${action} the staged backup:\n\n${confirmation}`,
        );
        if (typed !== confirmation) return;
        button.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_staging', {
            id: job.id,
            version: attempt.version,
            action,
            confirmation,
          });
          toast(
            action === 'publish' ? 'Interrupted backup published' : 'Interrupted backup discarded',
          );
          await renderBackupStaging();
        } catch (error) {
          status.textContent = errorMessage(error, 'Backup recovery failed.');
        } finally {
          button.disabled = false;
        }
      };
      if (attempt.verified) {
        const publish = ui.button('Publish verified version', { variant: 'primary' });
        publish.onclick = () => recover('publish', publish);
        actions.append(publish);
      }
      const discard = ui.button('Discard staged data', { variant: 'danger' });
      discard.onclick = () => recover('discard', discard);
      actions.append(discard);
      card.append(label, detail, actions);
      backupList.append(card);
    }
    return attempts.length;
  };

  const renderRestoreStaging = async (target) => {
    const path = target.trim();
    if (!path) {
      restoreList.replaceChildren();
      destination.focus();
      return 0;
    }
    restoreList.replaceChildren();
    const attempts = await pluginOperation('backup.core', 'list_restore_staging', {
      id: job.id,
      destination: path,
    });
    if (!Array.isArray(attempts))
      throw new Error('Restore recovery returned an invalid inventory.');
    if (!attempts.length) {
      restoreList.append(
        ui.emptyState(
          'No owned interrupted restore was found',
          'Unmarked staging folders are intentionally hidden and cannot be removed here.',
          { icon: 'archive' },
        ),
      );
      return 0;
    }
    for (const attempt of attempts) {
      const card = ui.card([], { className: 'backup-recovery-attempt' });
      const label = document.createElement('strong');
      label.textContent = `Restore ${attempt.restore_id}`;
      const detail = document.createElement('p');
      detail.className = 'hint';
      const stageState = attempt.staging_present
        ? attempt.staging_verified
          ? 'staged data verified'
          : 'staged data incomplete'
        : 'staging data already absent';
      const destinationState = attempt.destination_present
        ? attempt.destination_verified
          ? 'destination published and verified'
          : 'destination exists but does not verify'
        : 'destination not published';
      detail.textContent = `Version ${attempt.version} · ${attempt.destination} · ${stageState} · ${destinationState}`;
      const cleanup = ui.button('Clean up owned staging', { variant: 'danger' });
      cleanup.onclick = async () => {
        const confirmation = `DISCARD BACKUP RESTORE ${job.id} ${attempt.restore_id} ${path}`;
        const typed = window.prompt(
          `This removes only the recorded staging directory, never the destination. Type the exact phrase to continue:\n\n${confirmation}`,
        );
        if (typed !== confirmation) return;
        cleanup.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_restore_staging', {
            id: job.id,
            destination: path,
            restore_id: attempt.restore_id,
            confirmation,
          });
          toast('Interrupted restore staging cleaned up');
          await renderRestoreStaging(path);
        } catch (error) {
          status.textContent = errorMessage(error, 'Restore recovery failed.');
        } finally {
          cleanup.disabled = false;
        }
      };
      card.append(label, detail, cleanup);
      restoreList.append(card);
    }
    return attempts.length;
  };

  scan.onclick = async () => {
    scan.disabled = true;
    status.textContent = 'Inspecting interrupted backup attempts…';
    try {
      const count = await renderBackupStaging();
      status.textContent = `${count} interrupted backup attempt(s) found.`;
    } catch (error) {
      status.textContent = errorMessage(
        error,
        'Interrupted backup attempts could not be inspected.',
      );
    } finally {
      scan.disabled = false;
    }
  };
  restoreForm.onsubmit = async (event) => {
    event.preventDefault();
    restoreScan.disabled = true;
    status.textContent = 'Inspecting owned restore attempts…';
    try {
      const count = await renderRestoreStaging(destination.value);
      status.textContent = `${count} interrupted restore attempt(s) found for this destination.`;
    } catch (error) {
      status.textContent = errorMessage(error, 'Restore attempts could not be inspected.');
    } finally {
      restoreScan.disabled = false;
    }
  };
}
