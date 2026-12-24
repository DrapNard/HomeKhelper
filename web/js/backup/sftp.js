// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { applyAppsFormPrimitives, managerTextField } from '../apps/stack-membership.js';
import { validSftpRestoreDestination } from './removable.js';
import { renderUnifiedBackupRestoreWorkspace } from './unified-restore.js';
import { ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function sftpBackupDestinationEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Add an SFTP destination';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Pin the server fingerprint obtained from a trusted source. This saves settings without connecting. Store the password or private key in SecretStore first; only its reference is entered here.';
  const secretCommand = document.createElement('code');
  secretCommand.className = 'backup-secret-command';
  secretCommand.textContent =
    'sudo -u homekhelper homectl secret put backup.sftp <key> --state-path /var/lib/homekhelper/homekhelper.db';
  const secretHint = document.createElement('p');
  secretHint.className = 'hint';
  secretHint.textContent =
    'Supply the secret through standard input; never put it in the command line.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'offsite',
      maxLength: 64,
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', {
      required: true,
      maxLength: 128,
    }),
    managerTextField('Server host', 'host', existing?.host || '', {
      required: true,
      placeholder: 'backup.example.net',
      maxLength: 253,
    }),
    managerTextField('Port', 'port', existing?.port ?? 22, {
      required: true,
      type: 'number',
      min: '1',
      max: '65535',
    }),
    managerTextField('Username', 'username', existing?.username || '', {
      required: true,
      maxLength: 128,
    }),
    managerTextField(
      'Remote backup folder',
      'remote_path',
      existing?.remote_path || '/backups/home',
      {
        required: true,
        maxLength: 512,
        placeholder: '/backups/home',
      },
    ),
    managerTextField(
      'Pinned OpenSSH SHA-256 fingerprint',
      'host_fingerprint',
      existing?.host_fingerprint || '',
      {
        required: true,
        pattern: 'SHA256:[A-Za-z0-9+/=]{1,64}',
        maxLength: 71,
        placeholder: 'SHA256:…',
      },
    ),
    managerTextField(
      'SecretStore key reference',
      'credential_secret_key',
      existing?.credential_secret_key || '',
      {
        required: true,
        pattern: '[A-Za-z0-9._-]+',
        maxLength: 128,
        placeholder: 'offsite-key',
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
    onClick: () => renderSftpBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save destination', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(enabled, secretCommand, secretHint, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.sftp', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        host: String(fields.get('host')).trim(),
        port: Number(fields.get('port')),
        username: String(fields.get('username')).trim(),
        remote_path: String(fields.get('remote_path')).trim(),
        host_fingerprint: String(fields.get('host_fingerprint')).trim(),
        credential_secret_key: String(fields.get('credential_secret_key')).trim(),
        enabled: fields.get('enabled') === 'on',
      });
      toast(existing ? 'SFTP destination updated' : 'SFTP destination added');
      await renderSftpBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The SFTP destination could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

export async function renderSftpBackupsManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'SFTP backup destinations';
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  headingActions.append(
    ui.button('+ Add destination', {
      variant: 'primary',
      icon: 'plus',
      onClick: () => sftpBackupDestinationEditor(root),
    }),
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () =>
        renderUnifiedBackupRestoreWorkspace(root, () => renderSftpBackupsManager(root)),
    }),
  );
  heading.replaceChildren(title, headingActions);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage pinned remote destinations and versions. Restore verifies the signed manifest and every downloaded file before publishing into a new managed folder. Existing data is never overwritten.';
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  grid.setAttribute('aria-busy', 'true');
  grid.append(
    ui.emptyState(
      'Loading SFTP destinations',
      'Fetching the destinations available to this account.',
      { icon: 'server' },
    ),
  );
  shell.append(heading, intro, grid);
  root.append(shell);
  try {
    const plans = await pluginOperation('backup.sftp', 'list', {});
    grid.replaceChildren();
    grid.setAttribute('aria-busy', 'false');
    if (!plans.length) {
      grid.append(
        ui.emptyState(
          'No SFTP destinations configured',
          'Add a destination in the SFTP settings before restoring a remote version.',
          { icon: 'server' },
        ),
      );
    }
    for (const plan of plans) {
      const card = ui.card([], { className: 'app-manager-card' });
      const top = document.createElement('div');
      top.className = 'app-manager-top';
      const badge = document.createElement('div');
      badge.className = 'app-icon';
      badge.textContent = 'SFTP';
      const summary = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = plan.name;
      const location = document.createElement('span');
      location.textContent = `${plan.username}@${plan.host}:${plan.port}${plan.remote_path}`;
      summary.append(name, location);
      top.append(badge, summary);
      const status = document.createElement('p');
      status.className = 'hint';
      status.setAttribute('role', 'status');
      status.setAttribute('aria-live', 'polite');
      status.textContent = plan.enabled
        ? 'Ready to list remote versions.'
        : 'This destination is disabled.';
      const versionsButton = ui.button('Load versions', { variant: 'ghost', icon: 'archive' });
      const versions = document.createElement('div');
      versions.className = 'backup-s3-versions';
      versions.hidden = true;
      const recoveryButton = ui.button('Interrupted transfers', {
        variant: 'ghost',
        icon: 'refresh',
      });
      const recoveryList = document.createElement('div');
      recoveryList.className = 'backup-sftp-recovery';
      recoveryList.hidden = true;
      const recoveryStatus = document.createElement('p');
      recoveryStatus.className = 'hint';
      recoveryStatus.setAttribute('role', 'status');
      recoveryStatus.setAttribute('aria-live', 'polite');
      const renderRecovery = async () => {
        recoveryList.replaceChildren();
        recoveryStatus.textContent = 'Checking for interrupted SFTP transfers…';
        const records = await pluginOperation('backup.sftp', 'staging_status', { id: plan.id });
        if (!Array.isArray(records))
          throw new Error('SFTP recovery returned an invalid inventory.');
        if (!records.length) {
          recoveryStatus.textContent = 'No interrupted transfer needs recovery.';
          recoveryList.append(
            ui.emptyState('No interrupted transfer', 'Completed remote versions are unchanged.', {
              icon: 'archive',
            }),
          );
          return;
        }
        recoveryStatus.textContent = `${records.length} interrupted transfer(s) need attention.`;
        for (const record of records) {
          if (record.plan_id !== plan.id || typeof record.version_id !== 'string') {
            throw new Error('SFTP recovery returned an invalid staging record.');
          }
          const recoveryCard = ui.card([], { className: 'backup-recovery-attempt' });
          const label = document.createElement('strong');
          label.textContent = `Transfer ${record.version_id}`;
          const detail = document.createElement('p');
          detail.className = 'hint';
          detail.textContent = `${record.entry_count} staged item(s) · ${record.status || 'recovery pending'}. This only removes the recorded temporary transfer; published versions are preserved.`;
          const recover = ui.button('Clean up partial transfer', { variant: 'danger' });
          recover.onclick = async () => {
            const confirmation = `recover-sftp-staging:${record.version_id}`;
            const typed = window.prompt(
              `Remove only this interrupted SFTP transfer? Published versions are preserved. Type the exact phrase to continue:\n\n${confirmation}`,
            );
            if (typed !== confirmation) return;
            recover.disabled = true;
            recoveryStatus.textContent = 'Removing the recorded temporary transfer…';
            try {
              await pluginOperation('backup.sftp', 'recover_staging', {
                id: plan.id,
                version_id: record.version_id,
                confirmation,
              });
              toast('Interrupted SFTP transfer cleaned up');
              await renderRecovery();
            } catch (error) {
              recoveryStatus.textContent = errorMessage(
                error,
                'The interrupted SFTP transfer could not be recovered.',
              );
            } finally {
              recover.disabled = false;
            }
          };
          recoveryCard.append(label, detail, recover);
          recoveryList.append(recoveryCard);
        }
      };
      recoveryButton.onclick = async () => {
        recoveryButton.disabled = true;
        recoveryList.hidden = false;
        try {
          await renderRecovery();
        } catch (error) {
          recoveryStatus.textContent = errorMessage(
            error,
            'Interrupted SFTP transfers could not be inspected.',
          );
          recoveryList.replaceChildren();
        } finally {
          recoveryButton.disabled = false;
        }
      };
      versionsButton.disabled = !plan.enabled;
      versionsButton.onclick = async () => {
        versionsButton.disabled = true;
        status.textContent = 'Loading remote versions…';
        versions.replaceChildren();
        try {
          const records = await pluginOperation('backup.sftp', 'versions', { id: plan.id });
          versions.hidden = false;
          status.textContent = `${records.length} remote version(s) found.`;
          if (!records.length) {
            versions.append(
              ui.emptyState(
                'No remote versions',
                'Run an SFTP backup to publish the first version.',
                { icon: 'archive' },
              ),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const label = document.createElement('strong');
            label.textContent = `Version ${record.id}`;
            const integrity = document.createElement('p');
            integrity.className = 'hint';
            integrity.textContent = `Manifest status: ${record.integrity || 'unverified'}. Restore checks the signed manifest and file contents.`;
            const verifyStatus = document.createElement('p');
            verifyStatus.className = 'hint';
            verifyStatus.setAttribute('role', 'status');
            verifyStatus.setAttribute('aria-live', 'polite');
            const controls = document.createElement('div');
            controls.className = 'app-manager-controls';
            const verify = ui.button('Verify manifest', { variant: 'ghost' });
            verify.onclick = async () => {
              verify.disabled = true;
              verifyStatus.textContent = 'Checking the signed manifest…';
              try {
                const result = await pluginOperation('backup.sftp', 'verify_manifest', {
                  id: plan.id,
                  version_id: record.id,
                });
                verifyStatus.textContent = `Signature valid · ${result.files} file(s) · ${displayBytes(result.bytes)}. Payload contents have not been checked.`;
              } catch (error) {
                verifyStatus.textContent = errorMessage(
                  error,
                  'The remote manifest could not be verified.',
                );
              } finally {
                verify.disabled = false;
              }
            };
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New restore folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.name = 'destination';
            destination.required = true;
            destination.maxLength = 512;
            destination.value = `files/restore-${plan.id}-${record.id.slice(-8)}`;
            destination.setAttribute(
              'aria-describedby',
              `sftp-restore-help-${plan.id}-${record.id}`,
            );
            destinationLabel.append(destination);
            const help = document.createElement('p');
            help.className = 'hint';
            help.id = `sftp-restore-help-${plan.id}-${record.id}`;
            help.textContent =
              'Use a new path under managed data, or prefix it with files/ to restore into Files. The parent folder must already exist.';
            const restoreFeedback = document.createElement('p');
            restoreFeedback.className = 'hint';
            restoreFeedback.setAttribute('role', 'status');
            restoreFeedback.setAttribute('aria-live', 'polite');
            const restore = ui.button('Verify and restore', { variant: 'primary', type: 'submit' });
            restoreForm.append(destinationLabel, help, restoreFeedback, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!validSftpRestoreDestination(target)) {
                restoreFeedback.textContent =
                  'Enter a normalized managed folder path without empty, . or .. path segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore this version into “${target}”? Existing data will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              restoreFeedback.textContent = 'Verifying the signed manifest and restoring files…';
              try {
                const result = await pluginOperation('backup.sftp', 'restore', {
                  id: plan.id,
                  version_id: record.id,
                  destination: target,
                });
                restoreFeedback.textContent = `Restored ${result.files_restored} file(s) into ${target}.`;
                toast(`Restored ${result.files_restored} file(s) into ${target}`);
              } catch (error) {
                restoreFeedback.textContent = errorMessage(
                  error,
                  'The remote version could not be restored.',
                );
              } finally {
                restore.disabled = false;
              }
            };
            controls.append(verify);
            row.append(label, integrity, controls, verifyStatus, restoreForm);
            versions.append(row);
          }
        } catch (error) {
          versions.hidden = false;
          status.textContent = errorMessage(error, 'Remote versions could not be loaded.');
        } finally {
          versionsButton.disabled = !plan.enabled;
        }
      };
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const edit = ui.button('Edit', {
        variant: 'ghost',
        onClick: () => sftpBackupDestinationEditor(root, plan),
      });
      const remove = ui.button('Remove', { variant: 'danger' });
      remove.onclick = async () => {
        if (
          !window.confirm(
            `Remove the saved settings for ${plan.name}? Remote backup versions and credentials will be left unchanged.`,
          )
        ) {
          return;
        }
        remove.disabled = true;
        try {
          await pluginOperation('backup.sftp', 'remove', { id: plan.id });
          toast('SFTP destination settings removed; remote versions were kept');
          await renderSftpBackupsManager(root);
        } catch (error) {
          status.textContent = errorMessage(error, 'The SFTP destination could not be removed.');
          remove.disabled = false;
        }
      };
      controls.append(versionsButton, recoveryButton, edit, remove);
      card.append(top, status, controls, versions, recoveryStatus, recoveryList);
      grid.append(card);
    }
  } catch (error) {
    grid.replaceChildren(
      ui.alert(errorMessage(error, 'SFTP destinations could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
    grid.setAttribute('aria-busy', 'false');
  }
}
