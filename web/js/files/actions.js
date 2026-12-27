// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { hostFilesystemElevationActive } from '../admin/security.js';
import { json } from '../core/api.js';
import { hostAccessTokenKey, state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { renderFileBrowser } from './browser.js';
import { fileOperation } from './core.js';
import { appendOperationResult } from '../plugins/components.js';
import { errorMessage, toast } from '../shell/router.js';

export function filePath(parent, name) {
  return parent ? `${parent}/${name}` : name;
}

export function fileBreadcrumb(root, path) {
  const nav = document.createElement('nav');
  nav.className = 'file-breadcrumb';
  const home = ui.button(state.activeVolumeLabel || 'Managed files', {
    variant: 'ghost',
    icon: state.activeVolumeRoot ? 'storage' : 'folder',
    onClick: () => {
      state.fileBrowserPath = '';
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    },
  });
  nav.append(home);
  let accumulated = '';
  for (const part of path.split('/').filter(Boolean)) {
    accumulated = filePath(accumulated, part);
    const separator = document.createElement('span');
    separator.textContent = '/';
    const crumb = ui.button(part, { variant: 'ghost' });
    const destination = accumulated;
    crumb.onclick = () => {
      state.fileBrowserPath = destination;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    nav.append(separator, crumb);
  }
  const input = document.createElement('input');
  input.type = 'text';
  input.value = path;
  input.placeholder = 'Type a folder path…';
  input.setAttribute('aria-label', 'Managed folder path');
  const navigate = () => {
    const target = input.value.trim().replace(/^\/+|\/+$/g, '');
    if (target.split('/').some((part) => part === '..')) {
      input.setAttribute('aria-invalid', 'true');
      toast('Parent-directory paths are not allowed.');
      input.focus();
      return;
    }
    input.removeAttribute('aria-invalid');
    state.fileBrowserPath = target;
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
  };
  input.onkeydown = (event) => {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    navigate();
  };
  const go = ui.button('Go', { variant: 'ghost' });
  go.classList.add('file-path-go');
  go.setAttribute('aria-label', 'Open managed folder path');
  go.onclick = navigate;
  nav.append(input, go);
  return nav;
}

export function fileCreationForm(root, kind) {
  const form = document.createElement('form');
  form.className = 'file-create-form';
  const input = document.createElement('input');
  input.required = true;
  input.autofocus = true;
  input.maxLength = 255;
  input.placeholder = kind === 'folder' ? 'Folder name' : 'File name, e.g. notes.txt';
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => form.remove() });
  const submit = ui.button(kind === 'folder' ? 'Create folder' : 'Create file', {
    variant: 'primary',
    type: 'submit',
    icon: kind === 'folder' ? 'folder' : 'file',
  });
  form.append(input, cancel, submit);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const name = input.value.trim();
    if (!name || name.includes('/') || name === '.' || name === '..') {
      toast('Choose a single safe file or folder name.');
      return;
    }
    submit.disabled = true;
    try {
      const path = filePath(state.fileBrowserPath, name);
      if (kind === 'folder') await fileOperation('mkdir', { path });
      else await fileOperation('write_text', { path, content: '' });
      toast(kind === 'folder' ? 'Folder created' : 'Empty text file created');
      await renderFileBrowser(root);
    } catch (error) {
      toast(errorMessage(error, 'Could not create this item.'));
      submit.disabled = false;
    }
  };
  return form;
}

export function openFileRenameDialog(root, path, name) {
  const dialog = document.querySelector('#rename-file-dialog');
  dialog.renameRoot = root;
  dialog.dataset.path = path;
  document.querySelector('#rename-file-error').hidden = true;
  document.querySelector('#rename-file-name').value = name;
  dialog.showModal();
  document.querySelector('#rename-file-name').focus();
}

export function closeFileContextMenu() {
  const menu = document.querySelector('#file-context-menu');
  menu.hidden = true;
  menu.replaceChildren();
  menu.onkeydown = null;
  menu.removeAttribute('aria-label');
  state.fileContextInvoker = null;
}

export function managedFileOpeners(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  if (!extension) return [];
  return state.pluginUi.filter(
    ([, item]) =>
      item.type === 'file_opener' &&
      item.targets?.includes('managed') &&
      item.extensions?.some((value) => value.replace(/^\./, '').toLowerCase() === extension),
  );
}

export function hostFileOpeners(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  if (!extension) return [];
  return state.pluginUi.filter(
    ([, item]) =>
      item.type === 'file_opener' &&
      item.targets?.includes('host') &&
      item.extensions?.some((value) => value.replace(/^\./, '').toLocaleLowerCase() === extension),
  );
}

export function managedFileActions(entry) {
  const extension = entry.name.includes('.') ? entry.name.split('.').pop().toLocaleLowerCase() : '';
  return state.pluginUi.filter(
    ([, item]) =>
      item.type === 'file_action' &&
      item.targets?.includes('managed') &&
      (entry.directory ? item.directories : item.extensions?.includes(extension)),
  );
}

export async function openManagedFileWith(root, path, openerPlugin, opener) {
  const editor = root.querySelector('#file-editor');
  editor.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = opener.title;
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close';
  close.onclick = () => editor.replaceChildren();
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.textContent = 'Opening…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path }),
      },
    );
    if (
      result &&
      typeof result === 'object' &&
      !Array.isArray(result) &&
      Object.hasOwn(result, 'component_tree')
    ) {
      appendOperationResult(output, result, openerPlugin);
    } else {
      const data = document.createElement('pre');
      data.textContent = JSON.stringify(result, null, 2);
      output.replaceChildren(data);
    }
  } catch (error) {
    output.textContent = errorMessage(error, 'The selected file opener could not open this file.');
  }
}

export async function openHostFileWith(path, name, openerPlugin, opener) {
  if (!hostFilesystemElevationActive()) {
    toast('Unlock system files before opening this item.');
    return;
  }
  const editor = document.querySelector('#file-editor-dialog');
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'hint';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.setAttribute('role', 'status');
  output.setAttribute('aria-live', 'polite');
  output.textContent = 'Preparing a protected preview…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
        },
        body: JSON.stringify({ path }),
      },
    );
    appendOperationResult(output, result, openerPlugin);
    output.setAttribute('role', 'region');
    output.removeAttribute('aria-live');
  } catch (error) {
    output.textContent = errorMessage(error, 'The system file could not be previewed.');
  }
}

export function wireActions() {
  document.querySelectorAll('[data-action="close-rename-file"]').forEach((button) => {
    button.onclick = () => document.querySelector('#rename-file-dialog').close();
  });

  document.querySelector('#rename-file-form').onsubmit = async (event) => {
    event.preventDefault();
    const dialog = document.querySelector('#rename-file-dialog');
    const error = document.querySelector('#rename-file-error');
    const name = document.querySelector('#rename-file-name').value.trim();
    error.hidden = true;
    if (!name || name.includes('/') || name === '.' || name === '..') {
      error.textContent = 'Choose a single safe file or folder name.';
      error.hidden = false;
      return;
    }
    const source = dialog.dataset.path;
    const parent = source.split('/').slice(0, -1).join('/');
    try {
      await fileOperation('rename', { path: source, destination: filePath(parent, name) });
      dialog.close();
      toast('Item renamed');
      await renderFileBrowser(dialog.renameRoot);
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Could not rename this item.');
      error.hidden = false;
    }
  };
}
