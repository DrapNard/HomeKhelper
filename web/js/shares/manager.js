// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { managerHeading, managerTextField } from '../apps/stack-membership.js';
import { key, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { shareEditor } from './editor.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderSharesManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  shell.append(
    managerHeading('Network storage', 'Shares', '+ Create share', () =>
      shareEditor(root).catch((error) =>
        toast(errorMessage(error, 'Could not load share access options.')),
      ),
    ),
  );
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Configure SMB, NFS, or WebDAV definitions for managed folders. A deployed privileged provider applies transport configuration; this page never writes system files directly.';
  shell.append(intro);
  const shares = await pluginOperation('shares.core', 'list', {});
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  if (!shares.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-app';
    empty.textContent = 'No shares are configured.';
    grid.append(empty);
  }
  for (const share of shares) {
    const card = document.createElement('article');
    card.className = 'ui-card ui-card--interactive ui-animate-in app-manager-card';
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = String(share.protocol || '?')
      .slice(0, 1)
      .toUpperCase();
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = share.name;
    const state = document.createElement('span');
    state.textContent = `${String(share.protocol).toUpperCase()} · ${share.read_only ? 'Read-only' : 'Read/write'} · ${share.path}`;
    details.append(name, state);
    top.append(icon, details);
    const clients = document.createElement('p');
    clients.className = 'manager-card-detail';
    clients.textContent = share.allowed_clients?.length
      ? `Allowed clients: ${share.allowed_clients.join(', ')}`
      : 'No client restriction configured.';
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const edit = ui.button('Edit', {
      variant: 'ghost',
      onClick: () =>
        shareEditor(root, share).catch((error) =>
          toast(errorMessage(error, 'Could not load share access options.')),
        ),
    });
    const remove = ui.button('Remove', { variant: 'danger' });
    remove.onclick = async () => {
      if (
        !(await ui.confirm(
          'Remove share',
          `Remove the ${share.name} definition? Its files are kept.`,
          { confirmLabel: 'Remove share', danger: true },
        ))
      )
        return;
      remove.disabled = true;
      try {
        await pluginOperation('shares.core', 'remove', { id: share.id });
        toast('Share definition removed');
        await renderSharesManager(root);
      } catch (error) {
        toast(errorMessage(error, 'The share could not be removed.'));
        remove.disabled = false;
      }
    };
    controls.append(edit, remove);
    card.append(top, clients, controls);
    grid.append(card);
  }
  shell.append(grid);

  const accountSection = document.createElement('section');
  accountSection.className = 'ui-card ui-animate-in manager-editor';
  const accountTitle = document.createElement('h3');
  accountTitle.textContent = 'Samba accounts';
  const accountHelp = document.createElement('p');
  accountHelp.className = 'workspace-intro';
  accountHelp.textContent =
    'Accounts map to existing local users. Set new passwords in SecretStore with homectl, then apply or rotate by key. Disabling blocks the Samba login while keeping the Unix account and files.';
  accountSection.append(accountTitle, accountHelp);
  try {
    const accounts = await pluginOperation('shares.core', 'list_samba_accounts', {});
    const accountForm = document.createElement('form');
    accountForm.className = 'manager-form';
    accountForm.append(
      managerTextField('Local username', 'username', '', {
        required: true,
        pattern: '[A-Za-z0-9_][A-Za-z0-9._-]{0,63}',
        placeholder: 'family',
      }),
      managerTextField('SecretStore key', 'password_secret_key', '', {
        required: true,
        pattern: '[A-Za-z0-9._-]{1,128}',
        placeholder: 'family-samba-password',
      }),
    );
    const configure = ui.button('Save account plan', { variant: 'primary', type: 'submit' });
    const accountFeedback = document.createElement('p');
    accountFeedback.className = 'login-error';
    accountFeedback.setAttribute('role', 'alert');
    accountFeedback.hidden = true;
    accountForm.append(configure);
    accountForm.append(accountFeedback);
    accountForm.onsubmit = async (event) => {
      event.preventDefault();
      const fields = new FormData(accountForm);
      configure.disabled = true;
      accountFeedback.hidden = true;
      try {
        await pluginOperation('shares.core', 'upsert_samba_account', {
          username: String(fields.get('username')).trim(),
          password_secret_key: String(fields.get('password_secret_key')).trim(),
        });
        toast('Samba account plan saved');
        await renderSharesManager(root);
      } catch (error) {
        accountFeedback.textContent = errorMessage(error, 'The Samba account could not be saved.');
        accountFeedback.hidden = false;
        configure.disabled = false;
      }
    };
    accountSection.append(accountForm);
    if (accounts.length) {
      const accountList = document.createElement('div');
      accountList.className = 'apps-manager-grid';
      for (const account of accounts) {
        const card = document.createElement('article');
        card.className = 'ui-card app-manager-card';
        const username = document.createElement('strong');
        username.textContent = account.username;
        const description = document.createElement('p');
        description.className = 'manager-card-detail';
        description.textContent = `${account.enabled === false ? 'Disabled' : 'Enabled'} · SecretStore key: ${account.password_secret_key}`;
        const actions = document.createElement('div');
        actions.className = 'app-manager-controls';
        const provision = ui.button('Create or apply password', { variant: 'ghost' });
        provision.onclick = async () => {
          provision.disabled = true;
          try {
            await pluginOperation('shares.core', 'provision_samba_account', {
              username: account.username,
            });
            toast('Samba account password applied');
          } catch (error) {
            toast(errorMessage(error, 'The Samba account could not be provisioned.'));
          } finally {
            provision.disabled = false;
          }
        };
        const rotate = ui.button('Change password reference', { variant: 'ghost' });
        const rotateForm = document.createElement('form');
        rotateForm.className = 'manager-form';
        rotateForm.hidden = true;
        const rotateHelp = document.createElement('p');
        rotateHelp.className = 'hint';
        rotateHelp.textContent =
          'Store the new password in SecretStore first, then enter its key here. The password value is never entered in this page.';
        const rotateField = managerTextField('New SecretStore key', 'password_secret_key', '', {
          required: true,
          pattern: '[A-Za-z0-9._-]{1,128}',
          placeholder: 'family-samba-password-next',
        });
        const rotateFeedback = document.createElement('p');
        rotateFeedback.className = 'login-error';
        rotateFeedback.setAttribute('role', 'alert');
        rotateFeedback.hidden = true;
        const rotateActions = document.createElement('div');
        rotateActions.className = 'app-manager-controls';
        const saveRotation = ui.button('Apply new reference', {
          variant: 'primary',
          type: 'submit',
        });
        const cancelRotation = ui.button('Cancel', {
          variant: 'ghost',
          onClick: () => {
            rotateForm.reset();
            rotateFeedback.hidden = true;
            rotateForm.hidden = true;
          },
        });
        rotateActions.append(saveRotation, cancelRotation);
        rotateForm.append(rotateHelp, rotateField, rotateFeedback, rotateActions);
        rotate.onclick = () => {
          rotateForm.hidden = !rotateForm.hidden;
          rotateFeedback.hidden = true;
        };
        rotateForm.onsubmit = async (event) => {
          event.preventDefault();
          const fields = new FormData(rotateForm);
          const key = String(fields.get('password_secret_key') || '').trim();
          if (!/^[A-Za-z0-9._-]{1,128}$/.test(key)) {
            rotateFeedback.textContent = 'Enter a valid SecretStore key.';
            rotateFeedback.hidden = false;
            return;
          }
          saveRotation.disabled = true;
          rotateFeedback.hidden = true;
          try {
            const rotation = await pluginOperation('shares.core', 'rotate_samba_account', {
              username: account.username,
              password_secret_key: key,
            });
            toast(
              rotation.old_secret_cleanup_pending
                ? `Samba password rotated; previous SecretStore key ${account.password_secret_key} still needs cleanup.`
                : 'Samba password rotated',
            );
            await renderSharesManager(root);
          } catch (error) {
            rotateFeedback.textContent = errorMessage(
              error,
              'The Samba password could not be rotated.',
            );
            rotateFeedback.hidden = false;
            saveRotation.disabled = false;
          }
        };
        const toggle = ui.button(account.enabled === false ? 'Enable login' : 'Disable login', {
          variant: account.enabled === false ? 'primary' : 'ghost',
        });
        toggle.onclick = async () => {
          const nextEnabled = account.enabled === false;
          if (
            !nextEnabled &&
            !window.confirm(
              `Disable ${account.username}'s Samba login? Their local account and files will remain.`,
            )
          ) {
            return;
          }
          toggle.disabled = true;
          try {
            await pluginOperation('shares.core', 'set_samba_account_enabled', {
              username: account.username,
              enabled: nextEnabled,
            });
            toast(nextEnabled ? 'Samba login enabled' : 'Samba login disabled');
            await renderSharesManager(root);
          } catch (error) {
            toast(errorMessage(error, 'The Samba login state could not be changed.'));
            toggle.disabled = false;
          }
        };
        const remove = ui.button('Remove Samba login', { variant: 'danger' });
        remove.onclick = async () => {
          const confirmation = `remove-samba-account:${account.username}`;
          if (
            !window.confirm(
              `Remove ${account.username} from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.`,
            )
          ) {
            return;
          }
          remove.disabled = true;
          try {
            await pluginOperation('shares.core', 'remove_samba_account', {
              username: account.username,
              confirmation,
            });
            toast('Samba login removed');
            await renderSharesManager(root);
          } catch (error) {
            toast(errorMessage(error, 'The Samba account could not be removed.'));
            remove.disabled = false;
          }
        };
        actions.append(provision, rotate, toggle, remove);
        card.append(username, description, actions, rotateForm);
        accountList.append(card);
      }
      accountSection.append(accountList);
    } else {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No Samba account plans are configured.';
      accountSection.append(empty);
    }
  } catch (error) {
    if (error.status !== 403) throw error;
    accountSection.hidden = true;
  }
  shell.append(accountSection);
  root.append(shell);
}

export const unifiedRestoreProviders = [
  {
    id: 'backup.core',
    label: 'Local',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    contents: 'list_contents',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'managed',
  },
  {
    id: 'backup.sftp',
    label: 'SFTP',
    list: 'list',
    versions: 'versions',
    verify: 'verify_manifest',
    restore: 'restore',
    versionField: 'id',
    verifyField: 'version_id',
    restoreField: 'version_id',
    destinationRule: 'managed',
  },
  {
    id: 'backup.smb',
    label: 'SMB',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'files',
  },
  {
    id: 'backup.s3',
    label: 'S3-compatible',
    list: 'list',
    versions: 'versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'single-folder',
  },
  {
    id: 'backup.removable',
    label: 'Removable drive',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'managed',
  },
];
