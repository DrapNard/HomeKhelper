// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { accessSubjects, subjectLabel } from '../admin/acl.js';
import { refreshServerDirectory } from '../admin/directory-tables.js';
import { renderPluginError } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { managerTextField } from '../apps/stack-membership.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { attachPathPickerButton } from '../files/picker.js';
import { saveAccessRulesForSubject } from '../home/app-dialog.js';
import { renderSharesManager } from './manager.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export async function shareEditor(root, existing = null) {
  const canAssignAccess = state.currentSubject?.roles?.includes('administrator') === true;
  if (canAssignAccess) await refreshServerDirectory();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create a share';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'A share points to an existing folder below the managed share root. Saving a definition never deletes files.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'family-media',
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('Managed folder', 'path', existing?.path || '', {
      required: true,
      placeholder: 'family-media',
    }),
  );
  attachPathPickerButton(form.elements.path, {
    mode: 'folder',
    rootMode: 'managed',
    title: 'Select managed folder to share',
    formatValue: (picked) => picked.relativePath || picked.path,
  });
  const protocolLabel = document.createElement('label');
  protocolLabel.className = 'field-label ui-field';
  protocolLabel.textContent = 'Protocol';
  const protocol = document.createElement('select');
  protocol.name = 'protocol';
  protocol.className = 'ui-field-control';
  for (const value of ['smb', 'nfs', 'webdav']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value.toUpperCase();
    option.selected = (existing?.protocol || 'smb') === value;
    protocol.append(option);
  }
  protocolLabel.append(protocol);
  const readOnly = document.createElement('label');
  readOnly.className = 'checkbox-label';
  const readOnlyInput = document.createElement('input');
  readOnlyInput.type = 'checkbox';
  readOnlyInput.name = 'read_only';
  readOnlyInput.checked = existing?.read_only ?? false;
  readOnly.append(readOnlyInput, ' Read-only');
  const allowedUsers = managerTextField(
    'Allowed Samba users',
    'allowed_users',
    (existing?.allowed_users || []).join(', '),
    { multiline: true, placeholder: 'family, media-admin' },
  );
  allowedUsers.hidden = protocol.value !== 'smb';
  const providerSetup = document.createElement('div');
  providerSetup.className = 'share-provider-setup';
  providerSetup.setAttribute('role', 'status');
  providerSetup.setAttribute('aria-live', 'polite');
  let providerReady = protocol.value === 'webdav';
  let providerCheckSequence = 0;
  async function refreshProviderRequirement() {
    const sequence = ++providerCheckSequence;
    const provider = protocol.value;
    allowedUsers.hidden = provider !== 'smb';
    providerSetup.replaceChildren();
    if (provider === 'webdav') {
      providerReady = true;
      return;
    }
    providerReady = false;
    const requirement =
      provider === 'smb'
        ? { packageSet: 'samba', packageName: 'samba', title: 'Samba' }
        : { packageSet: 'nfs_server', packageName: 'nfs-kernel-server', title: 'NFS server' };
    const status = document.createElement('p');
    status.className = 'hint';
    status.textContent = `Checking whether ${requirement.title} is installed…`;
    providerSetup.append(status);
    try {
      const results = await pluginOperation('system.core', 'packages.status', {
        package_sets: [requirement.packageSet],
      });
      if (sequence !== providerCheckSequence) return;
      const missing = Array.isArray(results?.[0]?.missing) ? results[0].missing : [];
      if (missing.length === 0) {
        providerReady = true;
        status.textContent = `${requirement.title} is installed and ready.`;
        return;
      }
      status.textContent = `${requirement.title} is required before this share can be applied.`;
      const preview = document.createElement('div');
      preview.className = 'share-provider-preview';
      const packageLine = document.createElement('p');
      packageLine.className = 'hint';
      packageLine.textContent = `Package to install: ${requirement.packageName}`;
      preview.append(packageLine);
      const packageDetail = document.createElement('p');
      packageDetail.className = 'hint';
      try {
        const candidates = await pluginOperation('system.core', 'packages.list', {
          query: requirement.packageName,
          offset: 0,
          limit: 10,
        });
        if (sequence !== providerCheckSequence) return;
        const candidate = Array.isArray(candidates)
          ? candidates.find((item) => item?.name === requirement.packageName)
          : null;
        packageDetail.textContent = candidate
          ? `${candidate.description || 'Available in the configured APT sources.'} APT will resolve required dependencies.`
          : 'APT will verify package availability and resolve dependencies when you install it.';
      } catch {
        if (sequence !== providerCheckSequence) return;
        packageDetail.textContent =
          'APT will verify package availability and resolve dependencies when you install it.';
      }
      preview.append(packageDetail);
      const packageWarning = document.createElement('p');
      packageWarning.className = 'hint';
      packageWarning.textContent =
        'Installation requires administrator confirmation. Package scripts may start system services; live APT output will appear below.';
      preview.append(packageWarning);
      const install = ui.button(`Install ${requirement.title}`, { variant: 'secondary' });
      const log = document.createElement('pre');
      log.className = 'package-operation-log';
      log.hidden = true;
      const installFeedback = document.createElement('div');
      installFeedback.setAttribute('role', 'status');
      installFeedback.setAttribute('aria-live', 'polite');
      install.onclick = async () => {
        if (
          !window.confirm(
            `Install ${requirement.packageName} with APT? APT may install dependencies, and package scripts may start system services. Administrator confirmation is required.`,
          )
        )
          return;
        install.disabled = true;
        log.hidden = false;
        log.textContent = 'Starting APT…';
        installFeedback.replaceChildren();
        const operationId = crypto.randomUUID();
        const operationPromise = pluginOperation('system.core', 'packages.install_names', {
          operation_id: operationId,
          packages: [requirement.packageName],
          confirmation: `INSTALL HOMEKHELPER DEBIAN PACKAGES ${requirement.packageName}`,
        });
        let finished = false;
        let operationError = null;
        operationPromise.then(
          () => {
            finished = true;
          },
          (error) => {
            operationError = error;
            finished = true;
          },
        );
        try {
          while (!finished) {
            try {
              const result = await pluginOperation('system.core', 'packages.log', {
                operation_id: operationId,
              });
              if (typeof result?.output === 'string') {
                log.textContent = result.output || 'Waiting for APT output…';
                log.scrollTop = log.scrollHeight;
              }
            } catch {
              // The helper creates the log as the operation begins; brief misses are expected.
            }
            if (!finished) await new Promise((resolve) => window.setTimeout(resolve, 600));
          }
          await operationPromise;
          if (operationError) throw operationError;
          if (sequence !== providerCheckSequence) return;
          const verification = await pluginOperation('system.core', 'packages.status', {
            package_sets: [requirement.packageSet],
          });
          if (sequence !== providerCheckSequence) return;
          if (Array.isArray(verification?.[0]?.missing) && verification[0].missing.length > 0) {
            throw new Error(
              `${requirement.title} installation finished, but the provider is still missing: ${verification[0].missing.join(', ')}`,
            );
          }
          providerReady = true;
          installFeedback.replaceChildren(
            ui.alert(`${requirement.title} is installed. You can now save this share.`, {
              variant: 'success',
              icon: 'check',
            }),
          );
          install.remove();
          status.textContent = `${requirement.title} is installed and ready.`;
        } catch (error) {
          if (sequence !== providerCheckSequence) return;
          installFeedback.replaceChildren(
            ui.alert(errorMessage(error, `Could not install ${requirement.title}.`), {
              variant: 'danger',
              icon: 'warning',
            }),
          );
          install.disabled = false;
        }
      };
      providerSetup.append(preview, install, installFeedback, log);
    } catch (error) {
      if (sequence !== providerCheckSequence) return;
      providerReady = false;
      status.textContent = errorMessage(error, `Could not verify ${requirement.title}.`);
    }
  }
  protocol.addEventListener('change', () => {
    refreshProviderRequirement();
  });
  form.append(
    protocolLabel,
    readOnly,
    managerTextField(
      'Allowed clients',
      'allowed_clients',
      (existing?.allowed_clients || []).join(', '),
      {
        multiline: true,
        placeholder: '100.64.0.0/10, 192.168.1.20',
      },
    ),
    allowedUsers,
  );
  form.append(providerSetup);
  refreshProviderRequirement();
  if (canAssignAccess) {
    const access = document.createElement('fieldset');
    access.className = 'manager-fieldset';
    const legend = document.createElement('legend');
    legend.textContent = 'HomeKhelper access';
    const help = document.createElement('p');
    help.className = 'hint';
    help.textContent =
      'Grant this person or group permission to see the share in HomeKhelper. SMB credentials remain a separate transport login.';
    const subjectLabel = document.createElement('label');
    subjectLabel.className = 'ui-field';
    subjectLabel.append(document.createTextNode('Person or group'));
    const subject = document.createElement('select');
    subject.className = 'ui-field-control';
    subject.name = 'access_subject';
    subject.add(new Option('Set access later', ''));
    for (const candidate of accessSubjects()) {
      subject.add(new Option(candidate.label, `${candidate.kind}:${candidate.value}`));
    }
    subjectLabel.append(subject);
    access.append(legend, help, subjectLabel);
    form.append(access);
  }
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderSharesManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save share', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const allowedClients = String(fields.get('allowed_clients') || '')
      .split(/[\s,]+/)
      .map((client) => client.trim())
      .filter(Boolean);
    const allowedSambaUsers = String(fields.get('allowed_users') || '')
      .split(/[\s,]+/)
      .map((username) => username.trim())
      .filter(Boolean);
    save.disabled = true;
    feedback.hidden = true;
    let shareSaved = false;
    try {
      if (!providerReady) {
        feedback.textContent =
          'Install the required share provider above, then save the share again.';
        feedback.hidden = false;
        save.disabled = false;
        return;
      }
      const shareId = String(fields.get('id')).trim();
      await pluginOperation('shares.core', 'upsert', {
        id: shareId,
        name: String(fields.get('name')).trim(),
        path: String(fields.get('path')).trim(),
        protocol: fields.get('protocol'),
        read_only: fields.get('read_only') === 'on',
        allowed_clients: allowedClients,
        allowed_users: fields.get('protocol') === 'smb' ? allowedSambaUsers : [],
      });
      shareSaved = true;
      const accessSubject = fields.get('access_subject');
      if (accessSubject) {
        const separator = accessSubject.indexOf(':');
        const selected = {
          kind: accessSubject.slice(0, separator),
          value: accessSubject.slice(separator + 1),
        };
        await saveAccessRulesForSubject(selected, [
          { resource: 'plugin:shares.core', action: 'plugin.view' },
          { resource: `share:${shareId}`, action: 'share.view' },
        ]);
      }
      toast('Share definition saved');
      await renderSharesManager(root);
    } catch (error) {
      feedback.textContent = shareSaved
        ? `The share was saved, but its access rule could not be completed: ${errorMessage(error, 'access assignment failed.')}`
        : errorMessage(error, 'The share could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}
