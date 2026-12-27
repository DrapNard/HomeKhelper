// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { accessSubjects } from '../admin/acl.js';
import { renderPluginError } from '../admin/management-sections.js';
import { managerTextField } from '../apps/stack-membership.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import {
  closeFileContextMenu,
  managedFileActions,
  managedFileOpeners,
  openFileRenameDialog,
  openManagedFileWith,
} from './actions.js';
import { renderFileBrowser } from './browser.js';
import { downloadManagedFile, fileOperation } from './core.js';
import { renderOpenVsCodeSession, startOpenVsCodeSession } from './openvscode.js';
import { openFileProperties, renderFileEditor } from './properties-editor.js';
import { errorMessage, toast } from '../shell/router.js';
import { fileFavoritesStorageKey } from '../shell/session.js';
import { save } from '../shell/session.js';
import { menuFocusDestination } from '../shell/workspace-tabs.js';

export function attachFileLongPressContextMenu(row, openMenu) {
  let timer = null;
  let startX = 0;
  let startY = 0;
  let activeLongPressPointer = null;
  let suppressClick = false;
  let suppressNativeContextMenu = false;
  let contextMenuReset = null;

  const cancel = () => {
    if (timer !== null) window.clearTimeout(timer);
    timer = null;
  };

  row.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'mouse' || event.button !== 0 || event.isPrimary === false) return;
    cancel();
    activeLongPressPointer = event.pointerType;
    startX = event.clientX;
    startY = event.clientY;
    timer = window.setTimeout(() => {
      timer = null;
      suppressClick = true;
      suppressNativeContextMenu = true;
      contextMenuReset = window.setTimeout(() => {
        suppressNativeContextMenu = false;
        contextMenuReset = null;
      }, 900);
      openMenu({ preventDefault() {}, clientX: startX, clientY: startY });
    }, 550);
  });
  row.addEventListener('pointermove', (event) => {
    if (timer !== null && Math.hypot(event.clientX - startX, event.clientY - startY) > 10) {
      cancel();
    }
  });
  row.addEventListener('pointerup', (event) => {
    cancel();
    if (event.pointerType === activeLongPressPointer) activeLongPressPointer = null;
  });
  row.addEventListener('pointercancel', (event) => {
    cancel();
    if (event.pointerType === activeLongPressPointer) activeLongPressPointer = null;
  });
  row.addEventListener('contextmenu', (event) => {
    // Mobile browsers can dispatch contextmenu before the 550 ms fallback timer. Handle that
    // native event here so the row's oncontextmenu handler and timer cannot open two menus.
    if (activeLongPressPointer && timer !== null) {
      cancel();
      suppressClick = true;
      event.preventDefault();
      event.stopImmediatePropagation();
      openMenu(event);
      return;
    }
    if (timer !== null) cancel();
    if (!suppressNativeContextMenu) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    suppressNativeContextMenu = false;
    if (contextMenuReset !== null) window.clearTimeout(contextMenuReset);
    contextMenuReset = null;
  });

  return () => {
    if (!suppressClick) return false;
    suppressClick = false;
    return true;
  };
}

export function openFileContextMenu(event, root, entry, path, invoker = null) {
  event.preventDefault();
  const menu = document.querySelector('#file-context-menu');
  state.fileContextInvoker = invoker;
  menu.setAttribute('aria-label', `Actions for ${entry.name}`);
  menu.replaceChildren();
  const action = (label, callback, dangerous = false, disabled = false) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    button.className = dangerous ? 'danger-button' : '';
    button.disabled = disabled;
    button.textContent = label;
    button.onclick = () => {
      closeFileContextMenu();
      callback();
    };
    menu.append(button);
  };
  action(entry.directory ? 'Open folder' : 'Open file', () => {
    if (entry.directory) {
      state.fileBrowserPath = path;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    } else {
      renderFileEditor(root, path, entry.name).catch((error) => renderPluginError(root, error));
    }
  });
  action('Rename', () => openFileRenameDialog(root, path, entry.name));
  if (!entry.directory) {
    action('Download', () =>
      downloadManagedFile(path, entry.name).catch((error) =>
        toast(errorMessage(error, 'Could not download this file.')),
      ),
    );
    if (state.openVsCodeSessionState?.id && state.openVsCodeSessionState.path === path) {
      action('Manage OpenVSCode session', () => renderOpenVsCodeSession(root, path));
    } else if (state.openVsCodeReadiness.ready) {
      action('Edit a private copy in OpenVSCode', () =>
        startOpenVsCodeSession(root, path).catch((error) =>
          toast(errorMessage(error, 'Could not start OpenVSCode.')),
        ),
      );
    } else {
      const unavailableReason =
        {
          checking: 'Checking OpenVSCode availability…',
          not_configured: 'OpenVSCode is not configured',
          permission_required: 'OpenVSCode is not enabled for this account',
          unavailable: 'OpenVSCode readiness is unavailable',
        }[state.openVsCodeReadiness.reason] || 'OpenVSCode is not ready';
      action(unavailableReason, () => {}, false, true);
    }
  }
  const currentVolumeRoot = state.activeVolumeRoot || null;
  const currentVolumeLabel = state.activeVolumeLabel || null;
  const favIndex = (Array.isArray(state.fileFavorites) ? state.fileFavorites : []).findIndex(
    (candidate) =>
      candidate &&
      (typeof candidate === 'string' ? candidate : candidate.path) === path &&
      (typeof candidate === 'string' ? null : candidate.volumeRoot || null) === currentVolumeRoot,
  );
  const favorite = favIndex >= 0;
  action(favorite ? 'Remove from favorites' : 'Add to favorites', () => {
    const existing = Array.isArray(state.fileFavorites) ? state.fileFavorites : [];
    state.fileFavorites = favorite
      ? existing.filter(
          (candidate) =>
            !candidate ||
            (typeof candidate === 'string' ? candidate : candidate.path) !== path ||
            (typeof candidate === 'string' ? null : candidate.volumeRoot || null) !==
              currentVolumeRoot,
        )
      : [
          ...existing,
          {
            path,
            name: entry.name,
            directory: Boolean(entry.directory),
            volumeRoot: currentVolumeRoot,
            volumeLabel: currentVolumeLabel,
          },
        ];
    try {
      localStorage.setItem(fileFavoritesStorageKey(), JSON.stringify(state.fileFavorites));
    } catch {
      // Ignore storage quota / privacy restrictions.
    }
    toast(favorite ? 'Removed from favorites' : 'Added to favorites');
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
  });
  action('Copy managed path', async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(`/${path}`);
      toast('Managed path copied');
    } catch {
      toast(`Managed path: /${path}`);
    }
  });
  for (const [plugin, opener] of managedFileOpeners(entry.name)) {
    action(`Open with ${opener.title}`, () =>
      openManagedFileWith(root, path, plugin, opener).catch((error) =>
        renderPluginError(root, error),
      ),
    );
  }
  for (const [plugin, contribution] of managedFileActions(entry)) {
    action(contribution.title, async () => {
      try {
        const result = await json(
          `/api/v1/plugins/${encodeURIComponent(plugin)}/operations/${encodeURIComponent(contribution.operation)}`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path }),
          },
        );
        if (contribution.download_result_field) {
          const downloadPath = result[contribution.download_result_field];
          if (typeof downloadPath !== 'string' || !downloadPath || downloadPath.startsWith('/')) {
            throw new Error('The plugin returned an invalid managed download path.');
          }
          const downloadName = downloadPath.split('/').pop();
          if (!downloadName || downloadName === '.' || downloadName === '..') {
            throw new Error('The plugin returned an invalid managed download filename.');
          }
          await downloadManagedFile(downloadPath, downloadName);
        }
        toast(
          result.created
            ? `Created ${result.created}`
            : result.extracted_to
              ? `Extracted to ${result.extracted_to}`
              : `${contribution.title} completed`,
        );
        await renderFileBrowser(root);
      } catch (error) {
        toast(errorMessage(error, `${contribution.title} failed.`));
      }
    });
  }
  action('Share…', () => openManagedFileShareDialog(path, entry));
  if (entry.directory) {
    action('Customize color & icon…', () => openFileProperties(path, entry));
    action('Backup…', () => {
      state.activeFilesPane = 'backup';
      void renderFileBrowser(root, 'backup');
    });
  }
  action('Properties & permissions', () => openFileProperties(path, entry));
  action(
    'Delete',
    async () => {
      if (
        !(await ui.confirm('Delete item', `Delete ${entry.name}? This cannot be undone.`, {
          confirmLabel: 'Delete',
          danger: true,
        }))
      )
        return;
      try {
        await fileOperation('remove', { path });
        toast('Item deleted');
        await renderFileBrowser(root);
      } catch (error) {
        toast(errorMessage(error, 'Could not delete this item.'));
      }
    },
    true,
  );
  positionFileContextMenu(menu, event.clientX, event.clientY);
  menu.onkeydown = (keyEvent) => {
    if (keyEvent.key === 'Escape') {
      keyEvent.preventDefault();
      keyEvent.stopPropagation();
      const invokerToRestore = state.fileContextInvoker;
      closeFileContextMenu();
      if (invokerToRestore?.isConnected) invokerToRestore.focus();
      return;
    }
    const items = [...menu.querySelectorAll('[role="menuitem"]:not(:disabled)')];
    const index = items.indexOf(document.activeElement);
    const destination = menuFocusDestination(index, items.length, keyEvent.key);
    if (destination === undefined) return;
    keyEvent.preventDefault();
    items[destination].focus();
  };
  menu.querySelector('button')?.focus();
}

export function openManagedFileShareDialog(path, entry) {
  document.querySelector('#managed-file-share-dialog')?.remove();
  const dialog = document.createElement('dialog');
  dialog.id = 'managed-file-share-dialog';
  dialog.className = 'ui-dialog managed-file-share-dialog';
  dialog.setAttribute('aria-label', `Share ${entry.name}`);
  const form = document.createElement('form');
  form.className = 'manager-form';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `Share ${entry.name}`;
  const close = ui.button('Close', { variant: 'ghost', onClick: () => dialog.close() });
  heading.append(title, close);
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Choose who can access this managed item. Access is enforced by the server ACL; existing deny rules still take precedence.';
  const name = managerTextField('Share name', 'share_name', entry.name, {
    required: true,
    maxLength: 64,
    pattern: '[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}',
  });
  const accessLabel = document.createElement('label');
  accessLabel.className = 'ui-field';
  accessLabel.append(document.createTextNode('Access level'));
  const access = document.createElement('select');
  access.className = 'ui-field-control';
  access.add(new Option('View and download', 'read'));
  access.add(new Option('View, download and edit', 'write'));
  accessLabel.append(access);
  const people = document.createElement('fieldset');
  people.className = 'manager-fieldset managed-share-recipients';
  const legend = document.createElement('legend');
  legend.textContent = 'People and groups';
  people.append(legend);
  if (!state.serverUsers.length && !state.serverGroups.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No users or groups are available to share with.';
    people.append(empty);
  }
  for (const subject of accessSubjects()) {
    const label = document.createElement('label');
    label.className = 'setting-row setting-row--control';
    const text = document.createElement('span');
    text.textContent = subject.label;
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.name = 'recipient';
    checkbox.dataset.kind = subject.kind;
    checkbox.dataset.subject = subject.value;
    label.append(text, checkbox);
    people.append(label);
  }
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => dialog.close() });
  const save = ui.button('Save access', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(heading, help, name, accessLabel, people, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const selected = [...form.querySelectorAll('input[name="recipient"]:checked')];
    if (!selected.length) {
      feedback.textContent = 'Choose at least one person or group.';
      feedback.hidden = false;
      return;
    }
    const label = String(new FormData(form).get('share_name') || '').trim();
    const resource = `file:/${path}${entry.directory ? '/*' : ''}`;
    const actionsToGrant =
      access.value === 'write' ? ['files.read', 'files.write'] : ['files.read'];
    const slug = label
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40);
    save.disabled = true;
    feedback.hidden = true;
    let created = [];
    try {
      const currentRules = await json('/api/v1/policy/rules');
      const rules = [];
      for (const checkbox of selected) {
        const kind = checkbox.dataset.kind;
        const value = checkbox.dataset.subject;
        for (const actionName of actionsToGrant) {
          const exists = currentRules.some((rule) => {
            const subjectEntries = Object.entries(rule.subject || {});
            return (
              subjectEntries.length === 1 &&
              subjectEntries[0][0] === kind &&
              subjectEntries[0][1] === value &&
              rule.resource === resource &&
              rule.action === actionName &&
              rule.effect === 'allow'
            );
          });
          if (exists) continue;
          rules.push({
            id: `share-${slug}-${kind}-${crypto.randomUUID().replaceAll('-', '').slice(0, 12)}-${actionName.replace('.', '-')}`.slice(
              0,
              128,
            ),
            priority: 100,
            subject: { [kind]: value },
            resource,
            action: actionName,
            effect: 'allow',
          });
        }
      }
      for (const rule of rules) {
        await json('/api/v1/policy/rules', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(rule),
        });
        created.push(rule.id);
      }
      dialog.close();
      toast(`Access for “${label}” saved`);
    } catch (error) {
      for (const id of created.reverse()) {
        try {
          await json(`/api/v1/policy/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
        } catch {
          // Keep the original error visible; a policy administrator can inspect partial ACLs.
        }
      }
      feedback.textContent = errorMessage(
        error,
        'Access could not be saved. You may need permission to manage ACLs.',
      );
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  dialog.append(form);
  document.body.append(dialog);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.showModal();
}

export function positionFileContextMenu(menu, clientX, clientY) {
  menu.hidden = false;
  // Measure the fully rendered menu instead of assuming every file has the same number of
  // actions. A long menu near the bottom of a phone viewport must remain entirely reachable.
  const bounds = menu.getBoundingClientRect();
  const margin = 8;
  const maxX = Math.max(margin, window.innerWidth - bounds.width - margin);
  const maxY = Math.max(margin, window.innerHeight - bounds.height - margin);
  menu.style.left = `${Math.max(margin, Math.min(clientX, maxX))}px`;
  menu.style.top = `${Math.max(margin, Math.min(clientY, maxY))}px`;
}

export function policyPatternMatches(pattern, resource) {
  const wildcard = pattern.indexOf('*');
  if (wildcard < 0) return pattern === resource;
  const prefix = pattern.slice(0, wildcard);
  const suffix = pattern.slice(wildcard + 1);
  return resource.startsWith(prefix) && resource.endsWith(suffix);
}

export function filePolicyRuleApplies(rule, resource, directory) {
  if (policyPatternMatches(rule.resource, resource)) return true;
  if (!directory) return false;
  const subtreePrefix = `${resource}/`;
  return (
    rule.resource.startsWith(subtreePrefix) ||
    policyPatternMatches(rule.resource, `${subtreePrefix}__homekhelper_permission_probe__`)
  );
}
