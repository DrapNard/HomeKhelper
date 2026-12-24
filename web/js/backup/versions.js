// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { renderBackupsManager } from './manager.js';
import { validSftpRestoreDestination } from './removable.js';
import {
  appVolumeRestoreRequest,
  appendSharedVolumeRestoreRecoveries,
  backupVersionRestoreRequest,
  loadPrivateAppVolumeRestoreTargets,
  loadSharedComposeVolumeRestoreTargets,
  sharedAppVolumeRestoreRequest,
} from './volume-restore.js';
import { key } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';

export async function backupVersionsEditor(root, job) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `${job.name} · versions`;
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root),
  });
  heading.append(title, back);
  editor.append(heading);
  try {
    const versions = await pluginOperation('backup.core', 'list_versions', { id: job.id });
    if (!versions.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No completed versions yet.';
      editor.append(empty);
    }
    for (const version of versions) {
      const row = ui.card([], { className: 'backup-version-card' });
      const label = document.createElement('strong');
      label.textContent = `Version ${version.version}`;
      const restoreForm = document.createElement('form');
      restoreForm.className = 'manager-form backup-restore-form';
      const destinationModes = document.createElement('fieldset');
      destinationModes.className = 'manager-fieldset';
      const destinationLegend = document.createElement('legend');
      destinationLegend.textContent = 'Restore destination';
      const modeName = `restore-mode-${job.id}-${version.version}`;
      const folderModeLabel = document.createElement('label');
      folderModeLabel.className = 'check-label';
      const folderMode = document.createElement('input');
      folderMode.type = 'radio';
      folderMode.name = modeName;
      folderMode.value = 'folder';
      folderMode.checked = true;
      folderModeLabel.append(folderMode, document.createTextNode(' Restore into a new folder'));
      const volumeModeLabel = document.createElement('label');
      volumeModeLabel.className = 'check-label';
      const volumeMode = document.createElement('input');
      volumeMode.type = 'radio';
      volumeMode.name = modeName;
      volumeMode.value = 'volume';
      volumeModeLabel.append(
        volumeMode,
        document.createTextNode(' Replace an existing private app volume'),
      );
      const sharedVolumeModeLabel = document.createElement('label');
      sharedVolumeModeLabel.className = 'check-label';
      const sharedVolumeMode = document.createElement('input');
      sharedVolumeMode.type = 'radio';
      sharedVolumeMode.name = modeName;
      sharedVolumeMode.value = 'shared-volume';
      sharedVolumeModeLabel.append(
        sharedVolumeMode,
        document.createTextNode(' Replace a shared Compose volume'),
      );
      destinationModes.append(
        destinationLegend,
        folderModeLabel,
        volumeModeLabel,
        sharedVolumeModeLabel,
      );
      const folderPanel = document.createElement('div');
      folderPanel.className = 'manager-form';
      const destinationLabel = document.createElement('label');
      destinationLabel.className = 'ui-field';
      destinationLabel.append(document.createTextNode('New restore folder'));
      const destination = document.createElement('input');
      destination.className = 'ui-field-control';
      destination.name = 'destination';
      destination.required = true;
      destination.maxLength = 512;
      destination.value = `${job.source.startsWith('files/') ? 'files/' : ''}restore-${job.id}-${version.version}`;
      const destinationHelp = document.createElement('span');
      destinationHelp.className = 'hint';
      destinationHelp.textContent =
        'Use a new managed folder. Prefix with files/ to restore into Files; existing data is never overwritten.';
      destinationLabel.append(destination, destinationHelp);
      folderPanel.append(destinationLabel);
      const volumePanel = document.createElement('section');
      volumePanel.className = 'manager-form';
      volumePanel.hidden = true;
      const volumeHelp = document.createElement('p');
      volumeHelp.className = 'hint';
      volumeHelp.textContent =
        'Only installed workloads with a known private volume on a registered Btrfs root are listed. Shared Compose volumes are excluded.';
      const volumeLabel = document.createElement('label');
      volumeLabel.className = 'ui-field';
      volumeLabel.append(document.createTextNode('Managed app volume'));
      const volumeSelect = document.createElement('select');
      volumeSelect.className = 'ui-field-control';
      volumeSelect.required = false;
      volumeSelect.disabled = true;
      volumeLabel.append(volumeSelect);
      const volumeStatus = document.createElement('p');
      volumeStatus.className = 'hint';
      volumeStatus.setAttribute('role', 'status');
      volumeStatus.setAttribute('aria-live', 'polite');
      const volumeWarning = document.createElement('p');
      volumeWarning.className = 'ui-alert ui-alert--warning';
      volumeWarning.setAttribute('role', 'alert');
      volumeWarning.hidden = true;
      const confirmationLabel = document.createElement('label');
      confirmationLabel.className = 'ui-field';
      confirmationLabel.append(document.createTextNode('Type the exact confirmation phrase'));
      const volumeConfirmation = document.createElement('input');
      volumeConfirmation.className = 'ui-field-control';
      volumeConfirmation.autocomplete = 'off';
      volumeConfirmation.spellcheck = false;
      volumeConfirmation.required = false;
      volumeConfirmation.disabled = true;
      confirmationLabel.append(volumeConfirmation);
      volumePanel.append(volumeHelp, volumeLabel, volumeWarning, confirmationLabel, volumeStatus);
      const volumeTargetByKey = new Map();
      let volumeTargetsPromise = null;
      const selectedVolumeTarget = () => volumeTargetByKey.get(volumeSelect.value) || null;
      const updateRestoreDisabled = () => {
        restore.disabled =
          (volumeMode.checked && volumeTargetByKey.size === 0) ||
          (sharedVolumeMode.checked && sharedVolumeTargetByKey.size === 0);
      };
      const refreshVolumeConfirmation = () => {
        const selected = selectedVolumeTarget();
        if (!selected) {
          volumeWarning.hidden = true;
          volumeConfirmation.value = '';
          return;
        }
        const request = appVolumeRestoreRequest(job.id, version.version, selected);
        volumeWarning.textContent = `Destructive: this replaces the existing Btrfs volume ${request.destination} using ${selected.runtime}. The current volume will be replaced after the verified restore is ready.`;
        volumeWarning.hidden = false;
        confirmationLabel.querySelector('span')?.remove();
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = `Type exactly: ${request.confirmation}`;
        confirmationLabel.append(hint);
      };
      const sharedVolumePanel = document.createElement('section');
      sharedVolumePanel.className = 'manager-form';
      sharedVolumePanel.hidden = true;
      const sharedVolumeHelp = document.createElement('p');
      sharedVolumeHelp.className = 'hint';
      sharedVolumeHelp.textContent =
        'Only installed Docker or Podman stacks with an available runtime and a shared volume on a registered Btrfs root are listed. The old volume is retained until you explicitly finalize the interrupted-restore recovery.';
      const sharedVolumeLabel = document.createElement('label');
      sharedVolumeLabel.className = 'ui-field';
      sharedVolumeLabel.append(document.createTextNode('Shared Compose volume'));
      const sharedVolumeSelect = document.createElement('select');
      sharedVolumeSelect.className = 'ui-field-control';
      sharedVolumeSelect.disabled = true;
      sharedVolumeLabel.append(sharedVolumeSelect);
      const sharedVolumeStatus = document.createElement('p');
      sharedVolumeStatus.className = 'hint';
      sharedVolumeStatus.setAttribute('role', 'status');
      sharedVolumeStatus.setAttribute('aria-live', 'polite');
      const sharedVolumeWarning = document.createElement('p');
      sharedVolumeWarning.className = 'ui-alert ui-alert--warning';
      sharedVolumeWarning.setAttribute('role', 'alert');
      sharedVolumeWarning.hidden = true;
      const sharedConfirmationLabel = document.createElement('label');
      sharedConfirmationLabel.className = 'ui-field';
      sharedConfirmationLabel.append(document.createTextNode('Type the exact confirmation phrase'));
      const sharedConfirmation = document.createElement('input');
      sharedConfirmation.className = 'ui-field-control';
      sharedConfirmation.autocomplete = 'off';
      sharedConfirmation.spellcheck = false;
      sharedConfirmation.disabled = true;
      sharedConfirmationLabel.append(sharedConfirmation);
      sharedVolumePanel.append(
        sharedVolumeHelp,
        sharedVolumeLabel,
        sharedVolumeWarning,
        sharedConfirmationLabel,
        sharedVolumeStatus,
      );
      const sharedVolumeTargetByKey = new Map();
      let sharedVolumeTargetsPromise = null;
      const selectedSharedVolumeTarget = () =>
        sharedVolumeTargetByKey.get(sharedVolumeSelect.value) || null;
      const refreshSharedVolumeConfirmation = () => {
        const selected = selectedSharedVolumeTarget();
        if (!selected) {
          sharedVolumeWarning.hidden = true;
          sharedConfirmation.value = '';
          sharedConfirmationLabel.querySelector('span')?.remove();
          return;
        }
        const request = sharedAppVolumeRestoreRequest(job.id, version.version, selected);
        sharedVolumeWarning.textContent = `Destructive: this replaces ${request.destination} (${selected.runtime}). The existing volume remains preserved until you explicitly finalize a successful restore.`;
        sharedVolumeWarning.hidden = false;
        sharedConfirmationLabel.querySelector('span')?.remove();
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = `Type exactly: ${request.confirmation}`;
        sharedConfirmationLabel.append(hint);
      };
      const loadSharedVolumeTargets = async () => {
        if (!sharedVolumeTargetsPromise) {
          sharedVolumeTargetsPromise = loadSharedComposeVolumeRestoreTargets();
        }
        sharedVolumeSelect.disabled = true;
        sharedVolumeStatus.textContent =
          'Checking installed stacks, available runtimes, and registered Btrfs roots…';
        try {
          const targets = await sharedVolumeTargetsPromise;
          sharedVolumeSelect.replaceChildren();
          sharedVolumeTargetByKey.clear();
          for (const target of targets) {
            const key = JSON.stringify([
              target.runtime,
              target.storageRootId,
              target.container,
              target.volume,
            ]);
            sharedVolumeTargetByKey.set(key, target);
            const option = document.createElement('option');
            option.value = key;
            option.textContent = `${target.stackName} · ${target.volume} · ${target.storageRootId} · ${target.runtime}`;
            sharedVolumeSelect.append(option);
          }
          if (targets.length) {
            sharedVolumeSelect.disabled = false;
            sharedVolumeSelect.required = sharedVolumeMode.checked;
            sharedConfirmation.disabled = false;
            sharedConfirmation.required = sharedVolumeMode.checked;
            sharedVolumeStatus.textContent = `${targets.length} shared Btrfs volume(s) available.`;
            refreshSharedVolumeConfirmation();
            updateRestoreDisabled();
          } else {
            sharedVolumeSelect.required = false;
            sharedVolumeStatus.textContent =
              'No authorized shared Compose volumes were found on registered Btrfs roots with an available Docker or Podman runtime.';
            sharedConfirmation.disabled = true;
            sharedConfirmation.required = false;
            sharedVolumeWarning.hidden = true;
            updateRestoreDisabled();
          }
        } catch (error) {
          sharedVolumeStatus.textContent = errorMessage(
            error,
            'Could not list shared Btrfs Compose volumes.',
          );
          sharedVolumeSelect.required = false;
          sharedConfirmation.disabled = true;
          sharedConfirmation.required = false;
          sharedVolumeWarning.hidden = true;
          updateRestoreDisabled();
        }
      };
      sharedVolumeSelect.addEventListener('change', refreshSharedVolumeConfirmation);
      const loadVolumeTargets = async () => {
        if (!volumeTargetsPromise) volumeTargetsPromise = loadPrivateAppVolumeRestoreTargets();
        volumeSelect.disabled = true;
        volumeStatus.textContent = 'Loading registered Btrfs roots and installed workloads…';
        try {
          const targets = await volumeTargetsPromise;
          volumeSelect.replaceChildren();
          volumeTargetByKey.clear();
          for (const target of targets) {
            const key = JSON.stringify([
              target.runtime,
              target.storageRootId,
              target.container,
              target.volume,
            ]);
            volumeTargetByKey.set(key, target);
            const option = document.createElement('option');
            option.value = key;
            option.textContent = `${target.appName} · ${target.container}/${target.volume} · ${target.storageRootId} · ${target.runtime}`;
            volumeSelect.append(option);
          }
          if (targets.length) {
            volumeSelect.disabled = false;
            volumeSelect.required = volumeMode.checked;
            volumeConfirmation.disabled = false;
            volumeConfirmation.required = volumeMode.checked;
            volumeStatus.textContent = `${targets.length} private managed volume(s) available.`;
            refreshVolumeConfirmation();
            updateRestoreDisabled();
          } else {
            volumeStatus.textContent =
              'No authorized private Btrfs app volumes were found on registered roots. Shared Compose volumes are not supported for direct restore.';
            volumeConfirmation.disabled = true;
            volumeConfirmation.required = false;
            volumeWarning.hidden = true;
            updateRestoreDisabled();
          }
        } catch (error) {
          volumeStatus.textContent = errorMessage(
            error,
            'Could not list managed private Btrfs volumes.',
          );
          volumeConfirmation.disabled = true;
          volumeConfirmation.required = false;
          volumeWarning.hidden = true;
          updateRestoreDisabled();
        }
      };
      volumeSelect.addEventListener('change', refreshVolumeConfirmation);
      const updateDestinationMode = () => {
        const useVolume = volumeMode.checked;
        const useSharedVolume = sharedVolumeMode.checked;
        volumePanel.hidden = !useVolume;
        sharedVolumePanel.hidden = !useSharedVolume;
        folderPanel.hidden = useVolume || useSharedVolume;
        destination.disabled = useVolume || useSharedVolume;
        destination.required = !useVolume && !useSharedVolume;
        volumeSelect.required = useVolume && volumeTargetByKey.size > 0;
        volumeConfirmation.required = useVolume && volumeTargetByKey.size > 0;
        sharedVolumeSelect.required = useSharedVolume && sharedVolumeTargetByKey.size > 0;
        sharedConfirmation.required = useSharedVolume && sharedVolumeTargetByKey.size > 0;
        updateRestoreDisabled();
        if (useVolume) loadVolumeTargets();
        if (useSharedVolume) loadSharedVolumeTargets();
      };
      folderMode.addEventListener('change', updateDestinationMode);
      volumeMode.addEventListener('change', updateDestinationMode);
      sharedVolumeMode.addEventListener('change', updateDestinationMode);
      const restoreFeedback = document.createElement('p');
      restoreFeedback.className = 'hint backup-restore-feedback';
      restoreFeedback.setAttribute('role', 'status');
      restoreFeedback.setAttribute('aria-live', 'polite');
      const restore = ui.button('Verify and restore', {
        variant: 'primary',
        type: 'submit',
      });
      restoreForm.append(
        destinationModes,
        folderPanel,
        volumePanel,
        sharedVolumePanel,
        restoreFeedback,
        restore,
      );
      restoreForm.onsubmit = async (event) => {
        event.preventDefault();
        if (!restoreForm.reportValidity()) return;
        const useVolume = volumeMode.checked;
        const useSharedVolume = sharedVolumeMode.checked;
        let request;
        let confirmationPrompt;
        if (useSharedVolume) {
          const selected = selectedSharedVolumeTarget();
          if (!selected || selected.shared_scope !== selected.container) {
            restoreFeedback.textContent = 'Choose a known shared Btrfs Compose volume.';
            sharedVolumeSelect.focus();
            return;
          }
          request = sharedAppVolumeRestoreRequest(job.id, version.version, selected);
          if (sharedConfirmation.value.trim() !== request.confirmation) {
            restoreFeedback.textContent = `The confirmation must exactly match: ${request.confirmation}`;
            sharedConfirmation.focus();
            return;
          }
          confirmationPrompt = `Replace ${request.destination} on ${selected.runtime} with backup ${version.version}? The previous volume will be retained until you separately finalize the recovery.`;
        } else if (useVolume) {
          const selected = selectedVolumeTarget();
          if (!selected || selected.shared_scope) {
            restoreFeedback.textContent = 'Choose a known private managed Btrfs volume.';
            volumeSelect.focus();
            return;
          }
          request = backupVersionRestoreRequest(job.id, version.version, 'volume', '', selected);
          if (volumeConfirmation.value.trim() !== request.confirmation) {
            restoreFeedback.textContent = `The confirmation must exactly match: ${request.confirmation}`;
            volumeConfirmation.focus();
            return;
          }
          confirmationPrompt = `Replace the existing Btrfs volume ${request.destination} on ${selected.runtime} with backup ${version.version}? This destructive restore replaces the current volume contents.`;
        } else {
          const target = destination.value.trim();
          if (!validSftpRestoreDestination(target)) {
            restoreFeedback.textContent =
              'Enter a normalized managed folder path without empty, . or .. path segments.';
            destination.focus();
            return;
          }
          request = backupVersionRestoreRequest(job.id, version.version, 'folder', target, null);
          confirmationPrompt = `Verify and restore version ${version.version} into “${target}”? Existing data will not be overwritten.`;
        }
        if (!window.confirm(confirmationPrompt)) return;
        restore.disabled = true;
        restoreFeedback.textContent = 'Verifying the backup and restoring files…';
        try {
          const result = await pluginOperation('backup.core', 'restore', request);
          const targetLabel = request.destination;
          restoreFeedback.textContent = useSharedVolume
            ? `Restored ${result.files} file(s) into ${targetLabel}; the preserved original remains available until you explicitly finalize recovery.`
            : useVolume
              ? `Restored ${result.files} file(s) into ${targetLabel}; the private app volume was replaced.`
              : `Restored ${result.files} file(s) into ${targetLabel}.`;
          toast(`Restored into ${targetLabel}`);
        } catch (error) {
          restoreFeedback.textContent = errorMessage(error, 'The version could not be restored.');
        } finally {
          updateRestoreDisabled();
        }
      };
      row.append(label, restoreForm);
      editor.append(row);
    }
    const stagingSection = document.createElement('section');
    stagingSection.className = 'backup-staging-section';
    const stagingTitle = document.createElement('h3');
    stagingTitle.textContent = 'Interrupted backups';
    const stagingHelp = document.createElement('p');
    stagingHelp.className = 'hint';
    stagingHelp.textContent =
      'A verified attempt can be published as a backup version. An incomplete attempt can be discarded; the source files remain in place.';
    stagingSection.append(stagingTitle, stagingHelp);
    const stagedBackups = await pluginOperation('backup.core', 'list_staging', { id: job.id });
    if (!stagedBackups.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No interrupted backup attempts.';
      stagingSection.append(empty);
    }
    for (const staged of stagedBackups) {
      const row = ui.card([], { className: 'backup-version-card' });
      const summary = document.createElement('div');
      const label = document.createElement('strong');
      label.textContent = `Staged version ${staged.version}`;
      const integrity = document.createElement('span');
      integrity.className = 'hint';
      integrity.textContent = staged.verified
        ? 'Complete · integrity verified'
        : 'Incomplete · cannot be published';
      summary.append(label, integrity);
      const recover = ui.button(staged.verified ? 'Publish version' : 'Discard partial', {
        variant: staged.verified ? 'primary' : 'danger',
      });
      recover.onclick = async () => {
        const action = staged.verified ? 'publish' : 'discard';
        const confirmation = `RECOVER BACKUP ${job.id} VERSION ${staged.version} ACTION ${action.toUpperCase()}`;
        const prompt = staged.verified
          ? `Verify and publish staged version ${staged.version}? Existing versions will not be replaced.`
          : `Discard incomplete staged version ${staged.version}? Source files remain in place.`;
        if (!window.confirm(prompt)) return;
        recover.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_staging', {
            id: job.id,
            version: staged.version,
            action,
            confirmation,
          });
          toast(staged.verified ? 'Verified backup version published' : 'Partial backup discarded');
          await backupVersionsEditor(root, job);
        } catch (error) {
          toast(errorMessage(error, 'The interrupted backup could not be recovered.'));
          recover.disabled = false;
        }
      };
      row.append(summary, recover);
      stagingSection.append(row);
    }
    editor.append(stagingSection);
    await appendSharedVolumeRestoreRecoveries(editor, job);
  } catch (error) {
    const failed = document.createElement('p');
    failed.className = 'login-error';
    failed.setAttribute('role', 'alert');
    failed.textContent = errorMessage(error, 'Could not load backup versions.');
    editor.append(failed);
  }
  root.append(editor);
}
