// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import {
  applyAppsFormPrimitives,
  managerHeading,
  managerTextField,
} from '../apps/stack-membership.js';
import { renderUnifiedBackupRestoreWorkspace } from './unified-restore.js';
import { startRemovableBackupEventStream } from '../core/backup-events.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function validSftpRestoreDestination(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 512 ||
    /[\\\u0000-\u001f\u007f]/.test(value)
  ) {
    return false;
  }
  const relative = value.startsWith('files/') ? value.slice(6) : value;
  return (
    relative.length > 0 &&
    relative.split('/').every((part) => part && part !== '.' && part !== '..')
  );
}

export function validRemovablePlanIdentifier(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value);
}

export function validRemovableMountIdentifier(value) {
  return validRemovablePlanIdentifier(value);
}

export function validRemovableRelativePath(value, allowFilesPrefix = false) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 512 ||
    /[\\\u0000-\u001f\u007f]/.test(value)
  ) {
    return false;
  }
  const relative = allowFilesPrefix && value.startsWith('files/') ? value.slice(6) : value;
  return (
    relative.length > 0 &&
    !relative.startsWith('/') &&
    relative.split('/').every((part) => part && part !== '.' && part !== '..')
  );
}

export function removablePlanFromFields(fields, existing = null) {
  const id = String(fields.get('id') || '').trim();
  const name = String(fields.get('name') || '').trim();
  const mountId = String(fields.get('mount_id') || '').trim();
  const source = String(fields.get('source') || '').trim();
  const destination = String(fields.get('destination') || '').trim();
  const retentionText = String(fields.get('keep_versions') || '').trim();
  const retention = retentionText ? Number(retentionText) : null;
  if (!validRemovablePlanIdentifier(id)) {
    throw new Error('Use a plan identifier with letters, numbers, dots, dashes or underscores.');
  }
  if (existing && id !== existing.id) throw new Error('The plan identifier cannot be changed.');
  if (!name || name.length > 128) throw new Error('Plan name must contain 1 to 128 characters.');
  if (!validRemovableMountIdentifier(mountId)) {
    throw new Error('Enter the identifier of an existing storage mount.');
  }
  if (!validRemovableRelativePath(source, true)) {
    throw new Error('Source must be a relative managed path; use files/ for Files.');
  }
  if (!validRemovableRelativePath(destination)) {
    throw new Error('Destination must be a relative folder on the removable drive.');
  }
  if (retention !== null && (!Number.isInteger(retention) || retention < 1 || retention > 3650)) {
    throw new Error('Retention must be blank or a whole number from 1 to 3650.');
  }
  return {
    id,
    name,
    mount_id: mountId,
    source,
    destination,
    enabled: fields.get('enabled') === 'on',
    keep_versions: retention,
  };
}

export async function removableBackupPlanEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create removable-drive backup';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Choose a removable volume you are allowed to access. HomeKhelper writes only to an active mount and never mounts or formats a drive.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const mountField = document.createElement('label');
  mountField.className = 'field-label ui-field';
  mountField.append('Removable volume');
  const mountSelect = document.createElement('select');
  mountSelect.name = 'mount_id';
  mountSelect.required = true;
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = 'Select an authorized removable volume';
  mountSelect.append(placeholder);
  mountField.append(mountSelect);
  const mountHelp = document.createElement('small');
  mountHelp.className = 'field-hint';
  mountHelp.textContent =
    'Only mounted removable volumes permitted by your storage access rules appear here.';
  mountField.append(mountHelp);
  const mountLoadError = document.createElement('small');
  mountLoadError.className = 'login-error';
  mountLoadError.hidden = true;
  mountField.append(mountLoadError);
  form.append(
    managerTextField('Plan identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,95}',
      placeholder: 'usb-documents',
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    mountField,
    managerTextField('Managed source folder', 'source', existing?.source || '', {
      required: true,
      placeholder: 'files/documents',
    }),
    managerTextField('Destination folder on drive', 'destination', existing?.destination || '', {
      required: true,
      placeholder: 'homekhelper/documents',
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
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () =>
      renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save plan', { variant: 'primary', type: 'submit' });
  save.disabled = true;
  actions.append(cancel, save);
  form.append(enabled, feedback, actions);
  try {
    const mounts = await pluginOperation('backup.removable', 'available_mounts', {});
    for (const mount of Array.isArray(mounts) ? mounts : []) {
      if (!mount || !validRemovableMountIdentifier(mount.id)) continue;
      const option = document.createElement('option');
      option.value = mount.id;
      option.textContent = mount.id;
      mountSelect.append(option);
    }
    if (
      existing?.mount_id &&
      ![...mountSelect.children].some((option) => option.value === existing.mount_id)
    ) {
      const option = document.createElement('option');
      option.value = existing.mount_id;
      option.textContent = `${existing.mount_id} (currently unavailable)`;
      mountSelect.append(option);
    }
    mountSelect.value = existing?.mount_id || '';
    save.disabled = mountSelect.children.length <= 1;
    if (!save.disabled) mountLoadError.hidden = true;
    else {
      mountLoadError.textContent =
        'No authorized removable volume is mounted. Connect one and confirm its storage access first.';
      mountLoadError.hidden = false;
    }
  } catch (error) {
    mountLoadError.textContent = errorMessage(
      error,
      'Could not load authorized removable volumes.',
    );
    mountLoadError.hidden = false;
  }
  mountSelect.onchange = () => {
    save.disabled = !mountSelect.value;
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    let plan;
    try {
      plan = removablePlanFromFields(new FormData(form), existing);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Check the removable backup plan fields.');
      feedback.hidden = false;
      return;
    }
    if (
      plan.keep_versions !== null &&
      plan.keep_versions !== (existing?.keep_versions ?? null) &&
      !window.confirm(
        `Keep only the newest ${plan.keep_versions} versions? Older verified versions on the drive may be deleted after the next successful backup.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.removable', 'upsert', plan);
      toast(existing ? 'Removable backup plan updated' : 'Removable backup plan created');
      await renderRemovableBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The removable backup plan could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

export async function renderRemovableBackupsManager(root) {
  startRemovableBackupEventStream(root);
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = managerHeading(
    'Data protection',
    'Removable-drive backups',
    '+ Add backup plan',
    () => removableBackupPlanEditor(root),
  );
  const addPlan = heading.lastElementChild;
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  const refreshStatus = ui.button('Refresh status', {
    variant: 'ghost',
    icon: 'refresh',
    onClick: async () => {
      refreshStatus.disabled = true;
      await renderRemovableBackupsManager(root);
    },
  });
  headingActions.append(
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () =>
        renderUnifiedBackupRestoreWorkspace(root, () => renderRemovableBackupsManager(root)),
    }),
    refreshStatus,
    addPlan,
  );
  heading.replaceChildren(heading.firstElementChild, headingActions);
  shell.append(heading);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'The selected mount must already exist in Storage and be an active removable-device filesystem. HomeKhelper will not format or mount it. This view refreshes when Linux reports a drive change; use Refresh status if notifications are unavailable. Restores are verified and always go to a new managed folder.';
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  grid.setAttribute('aria-busy', 'true');
  grid.append(
    ui.emptyState('Loading backup plans', 'Checking configured removable-drive backups.', {
      icon: 'archive',
    }),
  );
  shell.append(intro, grid);
  root.append(shell);
  try {
    const plans = await pluginOperation('backup.removable', 'list', {});
    grid.replaceChildren();
    grid.setAttribute('aria-busy', 'false');
    if (!plans.length) {
      grid.append(
        ui.emptyState(
          'No removable-drive backup plans',
          'Add a plan using a mount ID already configured in Storage. The removable drive must be mounted and identified by Linux as removable.',
          { icon: 'archive' },
        ),
      );
    }
    for (const plan of plans) {
      const card = ui.card([], { className: 'app-manager-card' });
      const top = document.createElement('div');
      top.className = 'app-manager-top';
      const badge = document.createElement('div');
      badge.className = 'app-icon';
      badge.append(icon('archive'));
      const details = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = plan.name;
      const state = document.createElement('span');
      state.textContent = plan.enabled ? 'Enabled' : 'Disabled';
      details.append(name, state);
      top.append(badge, details);
      const summary = document.createElement('p');
      summary.className = 'manager-card-detail';
      summary.textContent = `Mount ${plan.mount_id} · ${plan.source} → ${plan.destination} · ${plan.keep_versions ?? 'all'} version(s)`;
      const status = document.createElement('p');
      status.className = 'hint';
      status.setAttribute('role', 'status');
      status.setAttribute('aria-live', 'polite');
      status.textContent =
        plan.mount_available === false
          ? 'Drive offline · connect the configured drive to run this backup.'
          : plan.mount_available === true
            ? plan.enabled
              ? 'Drive connected · ready for an on-demand backup.'
              : 'Drive connected · backup plan disabled.'
            : plan.enabled
              ? 'Drive status unavailable · refresh to check the connection.'
              : 'Disabled; no backup will run until enabled.';
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const run = ui.button('Run now', { variant: 'primary', icon: 'play' });
      let connectionStatusStale = false;
      run.disabled = !plan.enabled || plan.mount_available === false;
      run.onclick = async () => {
        if (!window.confirm(`Run ${plan.name} on the currently mounted removable drive?`)) return;
        run.disabled = true;
        status.textContent = 'Creating and verifying a new backup version…';
        try {
          const result = await pluginOperation('backup.removable', 'run', { id: plan.id });
          status.textContent = `Backup complete · version ${result.version} · ${result.files} file(s) · ${displayBytes(result.bytes)}.`;
          toast('Removable-drive backup completed');
        } catch (error) {
          status.textContent = errorMessage(error, 'The removable-drive backup did not complete.');
          if (
            /not an active removable filesystem mount|mount identity changed|destination changed|became unavailable/i.test(
              status.textContent,
            )
          ) {
            connectionStatusStale = true;
            status.textContent += ' Refresh status before trying again.';
          }
        } finally {
          run.disabled = !plan.enabled || plan.mount_available === false || connectionStatusStale;
        }
      };
      const versionsButton = ui.button('Versions', { variant: 'ghost', icon: 'archive' });
      const edit = ui.button('Edit', {
        variant: 'ghost',
        onClick: () => removableBackupPlanEditor(root, plan),
      });
      const toggle = ui.button(plan.enabled ? 'Disable' : 'Enable', { variant: 'ghost' });
      toggle.onclick = async () => {
        toggle.disabled = true;
        try {
          await pluginOperation('backup.removable', 'upsert', { ...plan, enabled: !plan.enabled });
          await renderRemovableBackupsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'The backup plan state could not be changed.'));
          toggle.disabled = false;
        }
      };
      const remove = ui.button('Remove', { variant: 'danger' });
      remove.onclick = async () => {
        if (!window.confirm(`Remove ${plan.name}? Stored versions on the drive will remain.`))
          return;
        remove.disabled = true;
        try {
          await pluginOperation('backup.removable', 'remove', { id: plan.id });
          toast('Backup plan removed; stored versions were kept');
          await renderRemovableBackupsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'The backup plan could not be removed.'));
          remove.disabled = false;
        }
      };
      const versions = document.createElement('section');
      versions.className = 'backup-s3-versions';
      versions.hidden = true;
      versionsButton.onclick = async () => {
        versionsButton.disabled = true;
        versions.hidden = false;
        versions.replaceChildren(
          ui.emptyState('Loading versions', 'Checking the mounted removable drive.', {
            icon: 'archive',
          }),
        );
        try {
          const records = await pluginOperation('backup.removable', 'list_versions', {
            id: plan.id,
          });
          versions.replaceChildren();
          if (!records.length) {
            versions.append(
              ui.emptyState('No versions found', 'Run a backup to create the first version.', {
                icon: 'archive',
              }),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const details = document.createElement('div');
            const label = document.createElement('strong');
            label.textContent = `Version ${record.version}`;
            details.append(label);
            const created = Number(record.version);
            if (Number.isSafeInteger(created) && created > 0) {
              const timestamp = document.createElement('span');
              timestamp.className = 'hint';
              timestamp.textContent = `Created ${new Date(created).toLocaleString()}`;
              details.append(timestamp);
            }
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify', { variant: 'ghost' });
            const verifyStatus = document.createElement('p');
            verifyStatus.className = 'hint backup-restore-feedback';
            verifyStatus.setAttribute('role', 'status');
            verifyStatus.setAttribute('aria-live', 'polite');
            verify.onclick = async () => {
              verify.disabled = true;
              verifyStatus.textContent = 'Checking all file hashes…';
              try {
                const result = await pluginOperation('backup.removable', 'verify', {
                  id: plan.id,
                  version: record.version,
                });
                verifyStatus.textContent = `Integrity verified · ${result.files_verified} file(s) · ${displayBytes(result.bytes_verified)}.`;
              } catch (error) {
                verifyStatus.textContent = errorMessage(error, 'This version did not verify.');
              } finally {
                verify.disabled = false;
              }
            };
            actions.append(verify);
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form backup-restore-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New restore folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.maxLength = 512;
            destination.required = true;
            destination.value = `${plan.source.startsWith('files/') ? 'files/' : ''}restore-${plan.id}-${record.version}`;
            destinationLabel.append(destination);
            const restoreStatus = document.createElement('p');
            restoreStatus.className = 'hint backup-restore-feedback';
            restoreStatus.setAttribute('role', 'status');
            restoreStatus.setAttribute('aria-live', 'polite');
            const restore = ui.button('Verify and restore', {
              variant: 'primary',
              type: 'submit',
            });
            restoreForm.append(destinationLabel, restoreStatus, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!validRemovableRelativePath(target, true)) {
                restoreStatus.textContent =
                  'Enter a normalized managed folder path without . or .. segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore version ${record.version} into “${target}”? Existing data will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              restoreStatus.textContent = 'Verifying the manifest and restoring files…';
              try {
                const result = await pluginOperation('backup.removable', 'restore', {
                  id: plan.id,
                  version: record.version,
                  destination: target,
                  overwrite: false,
                });
                restoreStatus.textContent = `Restored ${result.files_restored} file(s) into ${target}.`;
                toast(`Restored ${result.files_restored} file(s)`);
              } catch (error) {
                restoreStatus.textContent = errorMessage(
                  error,
                  'The removable backup could not be restored.',
                );
              } finally {
                restore.disabled = false;
              }
            };
            row.append(details, actions, verifyStatus, restoreForm);
            versions.append(row);
          }
        } catch (error) {
          versions.replaceChildren(
            ui.alert(errorMessage(error, 'Removable backup versions could not be loaded.'), {
              variant: 'danger',
              icon: 'warning',
            }),
          );
        } finally {
          versionsButton.disabled = false;
        }
      };
      controls.append(run, versionsButton, edit, toggle, remove);
      card.append(top, summary, status, controls, versions);
      grid.append(card);
    }
  } catch (error) {
    grid.replaceChildren(
      ui.alert(errorMessage(error, 'Removable-drive backup plans could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
    grid.setAttribute('aria-busy', 'false');
  }
}
