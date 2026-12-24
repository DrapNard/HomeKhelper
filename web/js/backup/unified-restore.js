// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { renderBackupsManager } from './manager.js';
import { validSftpRestoreDestination } from './removable.js';
import { validS3RestoreDestination } from './s3.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { unifiedRestoreProviders } from '../shares/manager.js';
import { errorMessage, selectView, toast } from '../shell/router.js';

export function unifiedRestoreVersion(provider, record) {
  const value = record?.[provider.versionField];
  return typeof value === 'string' && value.length > 0 && value.length <= 256 ? value : null;
}

export function unifiedRestoreDestinationValid(provider, value) {
  const destination = String(value || '').trim();
  if (provider.destinationRule === 'files' && !destination.startsWith('files/')) return false;
  if (provider.destinationRule === 'single-folder') return validS3RestoreDestination(destination);
  return validSftpRestoreDestination(destination);
}

export function unifiedRestoreDefaultDestination(provider, plan, version) {
  const safePlan = String(plan.id || 'backup')
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .slice(0, 48);
  const safeVersion = String(version)
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .slice(-16);
  const prefix =
    provider.destinationRule === 'files' || plan.source?.startsWith('files/') ? 'files/' : '';
  return `${prefix}restore-${safePlan}-${safeVersion}`;
}

export async function renderUnifiedBackupRestoreWorkspace(
  root,
  onBack = () => renderBackupsManager(root),
) {
  root.replaceChildren();
  const shell = document.createElement('section');
  shell.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Restore center';
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => onBack().catch((error) => renderPluginError(root, error)),
  });
  const scan = ui.button('Scan available versions', { variant: 'primary', icon: 'refresh' });
  heading.append(title, back, scan);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Choose a provider and version, verify its contents, then restore into a new managed folder. SMB restores go to Files. Existing data is never replaced; access is checked again by the server for every operation.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Scanning runs only when requested and may contact remote backup providers.';
  const inventory = document.createElement('div');
  inventory.className = 'backup-restore-inventory apps-manager-grid';
  inventory.append(
    ui.emptyState(
      'Backup providers are ready to scan',
      'Select “Scan available versions” to query installed providers. A disconnected removable drive or unavailable remote destination will be shown with its own error.',
      { icon: 'archive' },
    ),
  );
  shell.append(heading, intro, status, inventory);
  root.append(shell);

  const providers = unifiedRestoreProviders.filter((provider) =>
    state.visiblePluginIds?.has(provider.id),
  );
  if (!providers.length) {
    scan.disabled = true;
    status.textContent = 'No backup provider is currently available to this account.';
    return;
  }

  scan.onclick = async () => {
    scan.disabled = true;
    status.textContent = 'Querying installed backup providers and their version inventories…';
    inventory.setAttribute('aria-busy', 'true');
    inventory.replaceChildren();
    try {
      const providerResults = await Promise.allSettled(
        providers.map(async (provider) => {
          const plans = await pluginOperation(provider.id, provider.list, {});
          if (!Array.isArray(plans))
            throw new Error('Provider returned an invalid plan inventory.');
          const planResults = await Promise.allSettled(
            plans.map(async (plan) => {
              if (provider.id === 'backup.removable' && plan.mount_available === false) {
                return { plan, versions: [] };
              }
              const versions = await pluginOperation(provider.id, provider.versions, {
                id: plan.id,
              });
              if (!Array.isArray(versions))
                throw new Error('Provider returned an invalid version inventory.');
              return { plan, versions };
            }),
          );
          return { provider, plans, planResults };
        }),
      );
      inventory.replaceChildren();
      inventory.setAttribute('aria-busy', 'false');
      let discovered = 0;
      let failures = 0;
      for (let index = 0; index < providerResults.length; index += 1) {
        const result = providerResults[index];
        const provider = providers[index];
        const card = ui.card([], { className: 'backup-restore-provider-card' });
        const providerTitle = document.createElement('h3');
        providerTitle.textContent = provider.label;
        card.append(providerTitle);
        if (result.status === 'rejected') {
          failures += 1;
          card.append(
            ui.alert(errorMessage(result.reason, `${provider.label} inventory is unavailable.`), {
              variant: 'danger',
              icon: 'warning',
            }),
          );
          inventory.append(card);
          continue;
        }
        if (!result.value.plans.length) {
          const empty = document.createElement('p');
          empty.className = 'hint';
          empty.textContent = 'No configured backup destinations or jobs.';
          card.append(empty);
        }
        for (const planResult of result.value.planResults) {
          if (planResult.status === 'rejected') continue;
          const { plan, versions } = planResult.value;
          const planSection = document.createElement('section');
          planSection.className = 'backup-restore-plan';
          const planTitle = document.createElement('h4');
          planTitle.textContent = plan.name || plan.id || provider.label;
          const planDetail = document.createElement('p');
          planDetail.className = 'hint';
          const planAvailability =
            provider.id === 'backup.removable'
              ? plan.mount_available === false
                ? 'drive offline'
                : plan.mount_available === true
                  ? 'drive connected'
                  : 'drive status unavailable'
              : plan.enabled === false
                ? 'disabled plan'
                : 'available';
          planDetail.textContent = `${provider.label} · ${planAvailability} · ${versions.length} version(s)`;
          planSection.append(planTitle, planDetail);
          if (provider.id === 'backup.smb') {
            const recovery = document.createElement('section');
            recovery.className = 'backup-recovery-section';
            const recoveryTitle = document.createElement('h5');
            recoveryTitle.textContent = 'Interrupted restores';
            const recoveryHelp = document.createElement('p');
            recoveryHelp.className = 'hint';
            recoveryHelp.textContent =
              'Inspect only the Files destination you enter. Cleanup removes a receipt-owned partial folder; a published destination is always preserved.';
            const recoveryForm = document.createElement('form');
            recoveryForm.className = 'manager-form';
            const recoveryDestinationLabel = document.createElement('label');
            recoveryDestinationLabel.className = 'ui-field';
            recoveryDestinationLabel.append(document.createTextNode('Files destination'));
            const recoveryDestination = document.createElement('input');
            recoveryDestination.className = 'ui-field-control';
            recoveryDestination.required = true;
            recoveryDestination.maxLength = 512;
            recoveryDestination.placeholder = 'files/restored-documents';
            recoveryDestinationLabel.append(recoveryDestination);
            const inspectRecovery = ui.button('Inspect', { variant: 'ghost', type: 'submit' });
            recoveryForm.append(recoveryDestinationLabel, inspectRecovery);
            const recoveryStatus = document.createElement('p');
            recoveryStatus.className = 'hint';
            recoveryStatus.setAttribute('role', 'status');
            recoveryStatus.setAttribute('aria-live', 'polite');
            const recoveryAttempts = document.createElement('div');
            recoveryAttempts.className = 'backup-recovery-list';
            recoveryForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = recoveryDestination.value.trim();
              if (!target.startsWith('files/') || !validSftpRestoreDestination(target)) {
                recoveryStatus.textContent =
                  'Enter a normalized Files destination such as files/restored-documents.';
                recoveryDestination.focus();
                return;
              }
              inspectRecovery.disabled = true;
              recoveryStatus.textContent = 'Inspecting owned SMB restore attempts…';
              recoveryAttempts.replaceChildren();
              try {
                const attempts = await pluginOperation('backup.smb', 'list_restore_staging', {
                  id: plan.id,
                  destination: target,
                });
                if (!Array.isArray(attempts))
                  throw new Error('SMB restore recovery returned an invalid inventory.');
                for (const attempt of attempts) {
                  if (
                    attempt.destination !== target ||
                    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                      attempt.restore_id,
                    )
                  ) {
                    throw new Error('SMB restore recovery returned an invalid ownership record.');
                  }
                  const attemptCard = ui.card([], { className: 'backup-recovery-attempt' });
                  const attemptTitle = document.createElement('strong');
                  attemptTitle.textContent = `Version ${attempt.version}`;
                  const attemptDetail = document.createElement('p');
                  attemptDetail.className = 'hint';
                  attemptDetail.textContent = `${attempt.staging_present ? 'partial staging remains' : 'staging is absent'} · ${attempt.destination_present ? 'published destination exists and will be preserved' : 'destination is not published'}`;
                  const cleanup = ui.button('Clean up staging', { variant: 'danger' });
                  cleanup.onclick = async () => {
                    const confirmation = `DISCARD SMB RESTORE ${plan.id} ${attempt.restore_id} ${target}`;
                    const typed = window.prompt(
                      `Remove only this receipt-owned temporary restore? Any published destination remains untouched. Type the exact phrase to continue:\n\n${confirmation}`,
                    );
                    if (typed !== confirmation) return;
                    cleanup.disabled = true;
                    recoveryStatus.textContent = 'Removing only the recorded SMB staging folder…';
                    try {
                      await pluginOperation('backup.smb', 'discard_restore_staging', {
                        id: plan.id,
                        destination: target,
                        restore_id: attempt.restore_id,
                        confirmation,
                      });
                      toast('Interrupted SMB restore staging cleaned up');
                      await recoveryForm.requestSubmit();
                    } catch (error) {
                      recoveryStatus.textContent = errorMessage(
                        error,
                        'SMB restore staging could not be cleaned up.',
                      );
                      cleanup.disabled = false;
                    }
                  };
                  attemptCard.append(attemptTitle, attemptDetail, cleanup);
                  recoveryAttempts.append(attemptCard);
                }
                recoveryStatus.textContent = attempts.length
                  ? `${attempts.length} owned restore attempt(s) found.`
                  : 'No interrupted SMB restore is recorded for this destination.';
              } catch (error) {
                recoveryStatus.textContent = errorMessage(
                  error,
                  'SMB restore recovery could not be inspected.',
                );
              } finally {
                inspectRecovery.disabled = false;
              }
            };
            recovery.append(
              recoveryTitle,
              recoveryHelp,
              recoveryForm,
              recoveryStatus,
              recoveryAttempts,
            );
            planSection.append(recovery);
          }
          if (!versions.length) {
            const none = document.createElement('p');
            none.className = 'hint';
            none.textContent =
              provider.id === 'backup.removable' && plan.mount_available === false
                ? 'Reconnect the configured removable drive to list and restore its versions.'
                : 'No completed versions were found.';
            planSection.append(none);
          }
          let invalidVersionRecords = 0;
          for (const record of versions) {
            const version = unifiedRestoreVersion(provider, record);
            if (!version) {
              invalidVersionRecords += 1;
              continue;
            }
            discovered += 1;
            const versionCard = ui.card([], {
              className: 'backup-version-card unified-backup-version',
            });
            const label = document.createElement('strong');
            label.textContent = `Version ${version}`;
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify integrity', { variant: 'ghost' });
            const integrityStatus = document.createElement('p');
            integrityStatus.className = 'hint';
            integrityStatus.setAttribute('role', 'status');
            integrityStatus.setAttribute('aria-live', 'polite');
            verify.onclick = async () => {
              verify.disabled = true;
              integrityStatus.textContent = 'Verifying this version…';
              try {
                const verifyVersion = await pluginOperation(provider.id, provider.verify, {
                  id: plan.id,
                  [provider.verifyField]: version,
                });
                if (provider.id === 'backup.sftp') {
                  integrityStatus.textContent = `Signed manifest verified · ${verifyVersion.files} file(s) · payload files are verified during restore.`;
                } else {
                  const files = verifyVersion.files_verified ?? verifyVersion.files;
                  integrityStatus.textContent =
                    files === undefined
                      ? 'Content integrity verified.'
                      : `Content integrity verified · ${files} file(s)${verifyVersion.bytes_verified || verifyVersion.bytes ? ` · ${displayBytes(verifyVersion.bytes_verified ?? verifyVersion.bytes)}` : ''}.`;
                }
              } catch (error) {
                integrityStatus.textContent = errorMessage(
                  error,
                  `${provider.label} verification failed.`,
                );
              } finally {
                verify.disabled = false;
              }
            };
            actions.append(verify);
            if (provider.contents) {
              const browse = ui.button('Browse manifest', { variant: 'ghost' });
              const contentsPanel = document.createElement('section');
              contentsPanel.className = 'backup-manifest-browser';
              contentsPanel.hidden = true;
              const contentsStatus = document.createElement('p');
              contentsStatus.className = 'hint';
              contentsStatus.setAttribute('role', 'status');
              contentsStatus.setAttribute('aria-live', 'polite');
              const contentsList = document.createElement('div');
              contentsList.className = 'backup-manifest-entries';
              const contentsMore = ui.button('Load more', { variant: 'ghost' });
              contentsMore.hidden = true;
              contentsPanel.append(contentsStatus, contentsList, contentsMore);
              let contentsPrefix = '';
              let contentsOffset = 0;
              const loadContents = async (prefix, offset = 0, append = false) => {
                contentsStatus.textContent = 'Loading backup manifest entries…';
                contentsMore.disabled = true;
                try {
                  const page = await pluginOperation(provider.id, provider.contents, {
                    id: plan.id,
                    version,
                    prefix,
                    offset,
                    limit: 50,
                  });
                  if (!page || !Array.isArray(page.entries) || page.prefix !== prefix) {
                    throw new Error('Backup provider returned an invalid content inventory.');
                  }
                  contentsPrefix = prefix;
                  if (!append) contentsList.replaceChildren();
                  if (!append && prefix) {
                    const parent = ui.button('Up one folder', { variant: 'ghost' });
                    parent.onclick = () =>
                      loadContents(prefix.split('/').slice(0, -1).join('/')).catch((error) => {
                        contentsStatus.textContent = errorMessage(
                          error,
                          'Backup manifest could not be loaded.',
                        );
                      });
                    contentsList.append(parent);
                  }
                  for (const entry of page.entries) {
                    if (
                      !entry ||
                      typeof entry.path !== 'string' ||
                      !entry.path ||
                      entry.path.startsWith('/') ||
                      entry.path
                        .split('/')
                        .some((part) => !part || part === '.' || part === '..') ||
                      !['file', 'directory'].includes(entry.kind)
                    ) {
                      throw new Error('Backup provider returned an unsafe manifest path.');
                    }
                    const row = document.createElement('div');
                    row.className = 'backup-manifest-entry';
                    if (entry.kind === 'directory') {
                      const openFolder = ui.button(entry.path.split('/').at(-1), {
                        variant: 'ghost',
                        icon: 'folder',
                      });
                      openFolder.onclick = () =>
                        loadContents(entry.path).catch((error) => {
                          contentsStatus.textContent = errorMessage(
                            error,
                            'Backup manifest could not be loaded.',
                          );
                        });
                      row.append(openFolder);
                    } else {
                      const name = document.createElement('span');
                      name.textContent = entry.path.split('/').at(-1);
                      const detail = document.createElement('span');
                      detail.className = 'hint';
                      detail.textContent =
                        entry.size === undefined ? 'File' : `${displayBytes(entry.size)} · File`;
                      row.append(name, detail);
                    }
                    contentsList.append(row);
                  }
                  contentsOffset = Number.isSafeInteger(page.next_offset)
                    ? page.next_offset
                    : offset + page.entries.length;
                  contentsMore.hidden = page.has_more !== true;
                  contentsStatus.textContent =
                    'Manifest names are shown without reading file contents. Verify integrity before restoring.';
                } catch (error) {
                  contentsStatus.textContent = errorMessage(
                    error,
                    'Backup manifest could not be loaded.',
                  );
                } finally {
                  contentsMore.disabled = false;
                }
              };
              browse.onclick = () => {
                contentsPanel.hidden = !contentsPanel.hidden;
                if (!contentsPanel.hidden && !contentsList.children.length) {
                  return loadContents('').catch(() => {});
                }
              };
              contentsMore.onclick = () =>
                loadContents(contentsPrefix, contentsOffset, true).catch(() => {});
              actions.append(browse);
              versionCard.append(contentsPanel);
            }
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form backup-restore-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New managed folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.required = true;
            destination.maxLength = 512;
            destination.value = unifiedRestoreDefaultDestination(provider, plan, version);
            destinationLabel.append(destination);
            const restoreStatus = document.createElement('p');
            restoreStatus.className = 'hint backup-restore-feedback';
            restoreStatus.setAttribute('role', 'status');
            restoreStatus.setAttribute('aria-live', 'polite');
            let restoredFilesPath = null;
            const openRestoredFolder = ui.button('Open in Files', {
              variant: 'ghost',
              icon: 'folder',
            });
            openRestoredFolder.hidden = true;
            openRestoredFolder.onclick = () => {
              if (!restoredFilesPath) return;
              state.fileBrowserPath = restoredFilesPath;
              selectView('files', 'Files');
            };
            const restore = ui.button('Restore to new folder', {
              variant: 'primary',
              type: 'submit',
            });
            restoreForm.append(destinationLabel, restoreStatus, openRestoredFolder, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!unifiedRestoreDestinationValid(provider, target)) {
                restoreStatus.textContent =
                  provider.destinationRule === 'files'
                    ? 'Enter a new Files path such as files/restored-data.'
                    : provider.destinationRule === 'single-folder'
                      ? 'Enter one new folder name, optionally prefixed with files/.'
                      : 'Enter a normalized relative managed folder path without . or .. segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore ${provider.label} version ${version} into “${target}”? Existing data will not be overwritten.`,
                )
              ) {
                return;
              }
              restore.disabled = true;
              restoreStatus.textContent = 'Verifying and restoring into a new managed folder…';
              try {
                const restored = await pluginOperation(provider.id, provider.restore, {
                  id: plan.id,
                  [provider.restoreField]: version,
                  destination: target,
                });
                restoreStatus.textContent = `Restored ${restored.files_restored ?? restored.files ?? 0} file(s) into ${target}.`;
                restoredFilesPath = target.startsWith('files/')
                  ? target.slice('files/'.length)
                  : null;
                openRestoredFolder.hidden = !restoredFilesPath;
              } catch (error) {
                restoredFilesPath = null;
                openRestoredFolder.hidden = true;
                restoreStatus.textContent = errorMessage(
                  error,
                  `${provider.label} restore failed.`,
                );
              } finally {
                restore.disabled = false;
              }
            };
            versionCard.append(label, actions, integrityStatus, restoreForm);
            planSection.append(versionCard);
          }
          if (invalidVersionRecords) {
            failures += 1;
            const invalidVersions = document.createElement('p');
            invalidVersions.className = 'login-error';
            invalidVersions.textContent = `${provider.label}: ${invalidVersionRecords} version record(s) had no valid version ID and were omitted.`;
            invalidVersions.setAttribute('role', 'status');
            planSection.append(invalidVersions);
          }
          card.append(planSection);
        }
        for (const planResult of result.value.planResults) {
          if (planResult.status === 'fulfilled') continue;
          failures += 1;
          const planError = document.createElement('p');
          planError.className = 'login-error';
          planError.textContent = `${provider.label}: ${errorMessage(planResult.reason, 'could not list versions for a configured plan.')}`;
          card.append(planError);
        }
        inventory.append(card);
      }
      status.textContent = `Inventory scan complete · ${providers.length} provider(s) checked · ${discovered} version(s) available · ${failures} provider, plan, or version issue(s) shown below.`;
    } catch (error) {
      inventory.replaceChildren(
        ui.alert(errorMessage(error, 'The backup inventory could not be displayed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
      status.textContent = 'The inventory scan stopped unexpectedly. You can try again.';
    } finally {
      inventory.setAttribute('aria-busy', 'false');
      scan.disabled = false;
    }
  };
}
