// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { applyAppsFormPrimitives, managerTextField } from '../apps/stack-membership.js';
import { renderBackupsManager } from './manager.js';
import { ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function validS3RestoreDestination(value) {
  if (typeof value !== 'string') return false;
  const name = value.startsWith('files/') ? value.slice(6) : value;
  return (
    name.length > 0 &&
    name.length <= 128 &&
    name !== '.' &&
    name !== '..' &&
    !/[\\/\u0000-\u001f\u007f]/.test(name)
  );
}

export function s3DestinationEditor(
  root,
  existing = null,
  refresh = () => renderBackupsManager(root),
) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Add an S3 destination';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Use an HTTPS endpoint and SecretStore key references. Credential values must be added with homectl and are never entered or displayed here.';
  const retentionHelp = document.createElement('p');
  retentionHelp.className = 'hint';
  retentionHelp.textContent =
    'Retention deletes older remote backup versions after a successful upload. Leave blank to keep every version.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'offsite',
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('HTTPS endpoint', 'endpoint', existing?.endpoint || '', {
      required: true,
      type: 'url',
      placeholder: 'https://s3.example.net',
    }),
    managerTextField('Region', 'region', existing?.region || 'us-east-1', { required: true }),
    managerTextField('Bucket', 'bucket', existing?.bucket || '', { required: true }),
    managerTextField('Object prefix (optional)', 'prefix', existing?.prefix || ''),
    managerTextField(
      'Access key SecretStore reference',
      'access_key_secret_key',
      existing?.access_key_secret_key || '',
      { required: true, placeholder: 'offsite-access' },
    ),
    managerTextField(
      'Secret key SecretStore reference',
      'secret_key_secret_key',
      existing?.secret_key_secret_key || '',
      { required: true, placeholder: 'offsite-secret' },
    ),
    managerTextField(
      'Maximum transfer size in bytes',
      'max_transfer_bytes',
      existing?.max_transfer_bytes ?? 8589934592,
      { required: true, type: 'number', min: '1', max: '68719476736' },
    ),
    managerTextField(
      'Completed versions to retain (optional)',
      'keep_versions',
      existing?.keep_versions ?? '',
      {
        type: 'number',
        min: '1',
        max: '10000',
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
    onClick: () => Promise.resolve(refresh()).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save destination', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(enabled, retentionHelp, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const retention = String(fields.get('keep_versions') || '').trim();
    if (
      retention &&
      Number(retention) !== (existing?.keep_versions ?? null) &&
      !window.confirm(
        `Keep only the newest ${retention} completed S3 versions? Older remote backup data will be deleted after successful uploads.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.s3', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        endpoint: String(fields.get('endpoint')).trim(),
        region: String(fields.get('region')).trim(),
        bucket: String(fields.get('bucket')).trim(),
        prefix: String(fields.get('prefix')).trim(),
        access_key_secret_key: String(fields.get('access_key_secret_key')).trim(),
        secret_key_secret_key: String(fields.get('secret_key_secret_key')).trim(),
        enabled: fields.get('enabled') === 'on',
        allow_insecure_loopback: false,
        max_transfer_bytes: Number(fields.get('max_transfer_bytes')),
        keep_versions: retention ? Number(retention) : null,
      });
      toast(existing ? 'S3 destination updated' : 'S3 destination added');
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The S3 destination could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

export async function renderS3BackupDestinations(
  shell,
  root,
  refresh = () => renderBackupsManager(root),
) {
  const section = document.createElement('section');
  section.className = 'backup-s3-section ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'S3-compatible destinations';
  const add = ui.button('+ Destination', {
    variant: 'primary',
    icon: 'plus',
    onClick: () => s3DestinationEditor(root, null, refresh),
  });
  heading.append(title, add);
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Remote versions are verified before restore. Restores always publish into a new managed folder; existing data is never overwritten.';
  section.append(heading, help);

  let destinations;
  try {
    destinations = await pluginOperation('backup.s3', 'list', {});
  } catch (error) {
    const failed = ui.alert(errorMessage(error, 'S3 destinations could not be loaded.'), {
      variant: 'danger',
      icon: 'warning',
    });
    section.append(failed);
    shell.append(section);
    return;
  }
  const grid = document.createElement('div');
  grid.className = 'apps-manager-grid';
  if (!destinations.length) {
    grid.append(
      ui.emptyState(
        'No S3 destinations configured',
        'Configure a destination and reference credentials already stored in SecretStore. Use homectl secret put backup.s3 <key> --state-path <daemon-db> with each value supplied on stdin.',
        { icon: 'server' },
      ),
    );
  }
  for (const destination of destinations) {
    const card = ui.card([], { className: 'app-manager-card' });
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const badge = document.createElement('div');
    badge.className = 'app-icon';
    badge.textContent = 'S3';
    const summary = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = destination.name;
    const location = document.createElement('span');
    location.textContent = `${destination.bucket}${destination.prefix ? ` · ${destination.prefix}` : ''}`;
    summary.append(name, location);
    top.append(badge, summary);
    const endpoint = document.createElement('p');
    endpoint.className = 'manager-card-detail';
    endpoint.textContent = destination.endpoint;
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const run = ui.button('Back up folder', { variant: 'primary', icon: 'upload' });
    run.onclick = async () => {
      const source = window
        .prompt(
          'Managed folder path to back up. Prefix with files/ to select from Files:',
          'files/documents',
        )
        ?.trim();
      if (!source) return;
      if (!window.confirm(`Create an S3 backup of managed folder “${source}” now?`)) return;
      run.disabled = true;
      try {
        const result = await pluginOperation('backup.s3', 'run', {
          id: destination.id,
          source,
        });
        toast(`S3 backup completed · ${result.files} file(s), ${displayBytes(result.bytes)}`);
      } catch (error) {
        toast(errorMessage(error, 'The S3 backup did not complete.'));
      } finally {
        run.disabled = false;
      }
    };
    const edit = ui.button('Edit', {
      variant: 'ghost',
      icon: 'settings',
      onClick: () => s3DestinationEditor(root, destination, refresh),
    });
    const remove = ui.button('Remove destination', { variant: 'danger' });
    remove.onclick = async () => {
      if (
        !window.confirm(
          `Remove the saved destination “${destination.name}”? This removes only HomeKhelper configuration and keeps every remote object.`,
        )
      ) {
        return;
      }
      remove.disabled = true;
      try {
        await pluginOperation('backup.s3', 'remove', { id: destination.id });
        toast('S3 destination removed; remote backups were kept');
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'The S3 destination could not be removed.'));
        remove.disabled = false;
      }
    };
    const versionsButton = ui.button('Versions', { variant: 'ghost', icon: 'archive' });
    const versions = document.createElement('div');
    versions.className = 'backup-s3-versions';
    versions.hidden = true;
    versionsButton.onclick = async () => {
      versions.hidden = false;
      const loading = document.createElement('p');
      loading.className = 'hint';
      loading.textContent = 'Loading remote versions…';
      versions.replaceChildren(loading);
      versionsButton.disabled = true;
      try {
        try {
          const records = await pluginOperation('backup.s3', 'versions', { id: destination.id });
          versions.replaceChildren();
          if (!records.length) {
            versions.append(
              ui.emptyState('No completed versions', 'Run a backup to create the first version.', {
                icon: 'archive',
              }),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const label = document.createElement('strong');
            label.textContent = `Version ${record.version}`;
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify', { variant: 'ghost' });
            verify.onclick = async () => {
              verify.disabled = true;
              try {
                const result = await pluginOperation('backup.s3', 'verify', {
                  id: destination.id,
                  version: record.version,
                });
                toast(
                  `Verified ${result.files_verified} file(s) · ${displayBytes(result.bytes_verified)}`,
                );
              } catch (error) {
                toast(errorMessage(error, 'The remote version failed verification.'));
              } finally {
                verify.disabled = false;
              }
            };
            const restore = ui.button('Restore', { variant: 'primary' });
            restore.onclick = async () => {
              const proposed = `files/restore-${destination.id}-${record.version.slice(0, 8)}`;
              const target = window
                .prompt(
                  'Restore into a new managed folder. Prefix with files/ to restore into Files:',
                  proposed,
                )
                ?.trim();
              if (!target) return;
              if (!validS3RestoreDestination(target)) {
                toast('Choose one folder name; use files/<name> to restore into Files.');
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore this version into “${target}”? Existing files will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              try {
                const result = await pluginOperation('backup.s3', 'restore', {
                  id: destination.id,
                  version: record.version,
                  destination: target,
                });
                toast(`Restored ${result.files_restored} file(s) into ${target}`);
              } catch (error) {
                toast(errorMessage(error, 'The remote version could not be restored.'));
              } finally {
                restore.disabled = false;
              }
            };
            actions.append(verify, restore);
            row.append(label, actions);
            versions.append(row);
          }
        } catch (error) {
          versions.replaceChildren(
            ui.alert(errorMessage(error, 'Remote versions could not be loaded.'), {
              variant: 'warning',
              icon: 'warning',
            }),
          );
        }
        try {
          const interrupted = await pluginOperation('backup.s3', 'staging_status', {
            id: destination.id,
          });
          if (interrupted.length) {
            const recovery = ui.card([], {
              className: 'backup-version-card backup-s3-staging-recovery',
            });
            const recoveryTitle = document.createElement('strong');
            recoveryTitle.textContent = 'Interrupted restores';
            recovery.append(recoveryTitle);
            for (const entry of interrupted) {
              const row = document.createElement('div');
              row.className = 'backup-s3-staging-row';
              const summary = document.createElement('p');
              summary.className = 'hint';
              summary.textContent =
                entry.state === 'staged'
                  ? `Partial restore · ${entry.version} · ${entry.destination}`
                  : `Staging data is missing · ${entry.version} · inspect ${entry.destination} before clearing this notice`;
              const discard = ui.button(
                entry.state === 'staged' ? 'Discard partial restore' : 'Clear recovery notice',
                { variant: 'ghost', icon: 'trash' },
              );
              discard.onclick = async () => {
                const prompt =
                  entry.state === 'staged'
                    ? `Discard the incomplete restore to “${entry.destination}”? Published data is never removed.`
                    : `The staging folder is gone. Inspect “${entry.destination}” first; clear only its recovery notice?`;
                if (!window.confirm(prompt)) return;
                discard.disabled = true;
                try {
                  await pluginOperation('backup.s3', 'discard_staging', {
                    id: destination.id,
                    staging_id: entry.staging_id,
                    confirmation: `DISCARD S3 RESTORE STAGING ${entry.staging_id}`,
                  });
                  row.remove();
                  toast(
                    entry.state === 'staged'
                      ? 'Partial restore discarded'
                      : 'Recovery notice cleared',
                  );
                } catch (error) {
                  toast(errorMessage(error, 'The interrupted restore could not be cleared.'));
                  discard.disabled = false;
                }
              };
              row.append(summary, discard);
              recovery.append(row);
            }
            versions.append(recovery);
          }
        } catch (error) {
          versions.append(
            ui.alert(errorMessage(error, 'Interrupted restore status could not be loaded.'), {
              variant: 'warning',
              icon: 'warning',
            }),
          );
        }
      } finally {
        versionsButton.disabled = false;
      }
    };
    controls.append(run, versionsButton, edit, remove);
    card.append(top, endpoint, controls, versions);
    grid.append(card);
  }
  section.append(grid);
  shell.append(section);
}
