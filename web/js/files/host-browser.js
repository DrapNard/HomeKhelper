// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { clearHostFilesystemElevation, hostFilesystemElevationActive } from '../admin/security.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { hostFileOpeners, openHostFileWith } from './actions.js';
import { hostFileOperation, hostFilesystemElevationRejected } from './core.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function hostFileBreadcrumb(root, path) {
  const nav = document.createElement('nav');
  nav.className = 'file-breadcrumb';
  const home = ui.button('Host', {
    variant: 'ghost',
    icon: 'server',
    onClick: () => {
      state.hostFileBrowserPath = '/';
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    },
  });
  nav.append(home);
  let accumulated = '';
  for (const part of path.split('/').filter(Boolean)) {
    accumulated += `/${part}`;
    const separator = document.createElement('span');
    separator.textContent = '/';
    const crumb = ui.button(part, { variant: 'ghost' });
    const destination = accumulated;
    crumb.onclick = () => {
      state.hostFileBrowserPath = destination;
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    nav.append(separator, crumb);
  }
  const edit = document.createElement('button');
  edit.type = 'button';
  edit.className = 'file-path-edit ui-button ui-button--ghost';
  edit.textContent = 'Edit path';
  edit.onclick = () => {
    const input = document.createElement('input');
    input.type = 'text';
    input.value = path;
    input.placeholder = 'Folder path, e.g. documents/projects';
    input.setAttribute('aria-label', 'Host folder path');
    const apply = () => {
      const target = input.value.trim().replace(/^\/+|\/+$/g, '');
      if (target.split('/').some((part) => part === '..')) {
        toast('Parent-directory paths are not allowed.');
        return;
      }
      state.hostFileBrowserPath = target ? `/${target}` : '/';
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    input.onkeydown = (event) => {
      if (event.key === 'Enter') apply();
      if (event.key === 'Escape') renderHostFileBrowser(root);
    };
    nav.replaceChildren(input);
    input.focus();
    input.select();
  };
  nav.append(edit);
  return nav;
}

export async function renderHostFileBrowser(root) {
  const elevated = hostFilesystemElevationActive();
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = 'Protected host filesystem · administrator elevation';
  const h2 = document.createElement('h2');
  h2.textContent = 'System files';
  const warning = document.createElement('p');
  warning.className = 'hint';
  warning.textContent =
    'Server ACLs control which paths are visible. Every operation requires administrator elevation; kernel pseudo-filesystems are intentionally unavailable.';
  title.append(eyebrow, h2, warning);
  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  const file = ui.button('Create file', {
    variant: 'primary',
    icon: 'file',
    onClick: () => actions.after(hostTextFileCreationForm(root)),
  });
  if (elevated) actions.append(file);
  heading.append(title, actions);
  shell.append(heading, hostFileBreadcrumb(root, state.hostFileBrowserPath));
  if (!elevated) {
    const locked = ui.card([], { className: 'file-access-card ui-animate-in' });
    const heading = document.createElement('h3');
    heading.textContent = 'Protected system files are locked';
    const detail = document.createElement('p');
    detail.textContent =
      'Confirm your administrator password and, if required by server policy, a passkey to browse protected host files.';
    const unlock = ui.button('Unlock system files', {
      variant: 'primary',
      icon: 'warning',
      onClick: () => {
        document.querySelector('#host-access-error').hidden = true;
        document.querySelector('#host-access-form').reset();
        document.querySelector('#host-access-dialog').showModal();
      },
    });
    locked.append(heading, detail, unlock);
    shell.append(locked);
    root.append(shell);
    return;
  }
  const list = document.createElement('section');
  list.className = 'file-list';
  let result;
  try {
    result = await hostFileOperation('list', { path: state.hostFileBrowserPath });
  } catch (error) {
    if (!hostFilesystemElevationRejected(error)) throw error;
    clearHostFilesystemElevation();
    toast('Protected host access expired. Confirm your password again to continue.');
    await renderHostFileBrowser(root);
    return;
  }
  const entries = result.entries || [];
  entries.sort((left, right) => {
    if (left.kind !== right.kind) return left.kind === 'directory' ? -1 : 1;
    return left.name.localeCompare(right.name);
  });
  if (!entries.length) {
    const empty = ui.emptyState(
      'No visible entries',
      'This directory is empty, unavailable, or has no visible entries.',
      { icon: 'folder' },
    );
    list.append(empty);
  }
  for (const entry of entries) {
    const openers = entry.kind === 'file' ? hostFileOpeners(entry.name) : [];
    const textFile = entry.kind === 'file' && hostTextFileSupported(entry.name);
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
    row.title = entry.directory
      ? `Open folder ${entry.name}`
      : textFile
        ? `Edit ${entry.name} with the protected text editor`
        : openers.length
          ? `Preview ${entry.name} with ${openers[0][1].title}`
          : `No installed previewer supports ${entry.name}`;
    row.disabled = entry.kind !== 'directory' && !textFile && openers.length === 0;
    const iconWrap = document.createElement('span');
    iconWrap.className = 'file-row-icon';
    iconWrap.append(icon(entry.kind === 'directory' ? 'folder' : 'file'));
    const label = document.createElement('span');
    label.textContent = entry.name;
    const detail = document.createElement('small');
    detail.textContent = entry.kind === 'directory' ? 'Folder' : entry.kind;
    row.append(iconWrap, label, detail);
    row.onclick = () => {
      if (entry.kind === 'directory') {
        state.hostFileBrowserPath = entry.path;
        renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
      } else if (textFile) {
        openHostTextFile(root, entry.path, entry.name);
      } else if (openers.length) {
        openHostFileWith(entry.path, entry.name, openers[0][0], openers[0][1]);
      }
    };
    list.append(row);
  }
  shell.append(list);
  root.append(shell);
}

export const hostTextFileExtensions = new Set([
  'c',
  'cfg',
  'conf',
  'csv',
  'css',
  'env',
  'go',
  'h',
  'html',
  'ini',
  'js',
  'json',
  'log',
  'list',
  'md',
  'properties',
  'py',
  'rs',
  'service',
  'sh',
  'sql',
  'toml',
  'ts',
  'txt',
  'xml',
  'yaml',
  'yml',
]);

export const hostTextFileNames = new Set([
  '.bashrc',
  '.gitconfig',
  '.profile',
  '.zshrc',
  'fstab',
  'group',
  'hosts',
  'hostname',
  'passwd',
  'resolv.conf',
]);

export function hostTextFileSupported(name) {
  const normalizedName = name.toLocaleLowerCase();
  const extension = normalizedName.includes('.') ? normalizedName.split('.').pop() : '';
  return hostTextFileNames.has(normalizedName) || hostTextFileExtensions.has(extension);
}

export async function openHostTextFile(root, path, name) {
  if (!hostFilesystemElevationActive()) {
    toast('Unlock system files before opening this item.');
    return;
  }

  const dialog = document.querySelector('#file-editor-dialog');
  dialog.replaceChildren();
  const content = document.createElement('div');
  content.className = 'file-editor-content';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  const close = ui.button('Close', { variant: 'ghost' });
  heading.append(title, close);

  const location = document.createElement('p');
  location.className = 'hint';
  location.textContent = `Protected system file · ${path}`;
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.textContent =
    'Changes are written to the system file after administrator elevation. Review the contents before saving.';
  const editor = document.createElement('textarea');
  editor.className = 'host-file-editor-textarea';
  editor.maxLength = 128 * 1024;
  editor.spellcheck = false;
  editor.disabled = true;
  editor.setAttribute('aria-label', `Text contents of ${path}`);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.textContent = 'Loading protected text file…';
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  const save = ui.button('Save changes', { variant: 'primary' });
  save.disabled = true;
  actions.append(status, save);
  content.append(heading, location, warning, editor, actions);
  dialog.append(content);
  dialog.setAttribute('aria-labelledby', title.id);
  dialog.showModal();

  let dirty = false;
  dialog.oncancel = (event) => {
    if (dirty && !window.confirm('Discard unsaved changes to this system file?')) {
      event.preventDefault();
    }
  };
  close.onclick = () => {
    if (dirty && !window.confirm('Discard unsaved changes to this system file?')) return;
    dialog.close();
  };
  editor.oninput = () => {
    dirty = true;
    status.textContent = 'Unsaved changes';
  };

  try {
    const result = await hostFileOperation('read_text', { path });
    editor.value = result.content;
    editor.disabled = false;
    save.disabled = false;
    dirty = false;
    status.textContent = `${result.bytes} bytes · Loaded as UTF-8 text`;
    editor.focus();
  } catch (error) {
    editor.disabled = true;
    save.disabled = true;
    status.textContent = errorMessage(error, 'This file cannot be opened as UTF-8 text.');
    if (hostFilesystemElevationRejected(error)) {
      clearHostFilesystemElevation();
      toast('Protected host access expired. Confirm your password again to continue.');
      dialog.close();
      await renderHostFileBrowser(root);
    }
    return;
  }

  save.onclick = async () => {
    save.disabled = true;
    try {
      const result = await hostFileOperation('write_text', { path, content: editor.value });
      dirty = false;
      status.textContent = `${result.bytes} bytes saved`;
      toast('System file saved');
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not save this system file.');
      if (hostFilesystemElevationRejected(error)) {
        clearHostFilesystemElevation();
        toast('Protected host access expired. Confirm your password again to continue.');
        dialog.close();
        await renderHostFileBrowser(root);
      }
    } finally {
      save.disabled = false;
    }
  };
}

export function hostTextFileCreationForm(root) {
  const form = document.createElement('form');
  form.className = 'file-create-form';
  const nameLabel = document.createElement('label');
  nameLabel.className = 'field-label';
  nameLabel.append(document.createTextNode('File name'));
  const name = document.createElement('input');
  name.type = 'text';
  name.name = 'filename';
  name.required = true;
  name.maxLength = 255;
  name.placeholder = 'File name';
  nameLabel.append(name);
  const contentLabel = document.createElement('label');
  contentLabel.className = 'field-label';
  contentLabel.append(document.createTextNode('File contents'));
  const content = document.createElement('textarea');
  content.name = 'content';
  content.required = true;
  content.maxLength = 512 * 1024;
  content.placeholder = 'Text file contents';
  contentLabel.append(content);
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => form.remove() });
  const submit = ui.button('Write file', { variant: 'primary', type: 'submit', icon: 'file' });
  form.append(nameLabel, contentLabel, cancel, submit);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const filename = name.value.trim();
    if (!filename || filename.includes('/') || filename === '.' || filename === '..') {
      toast('Choose a single safe file name.');
      return;
    }
    submit.disabled = true;
    const path =
      state.hostFileBrowserPath === '/'
        ? `/${filename}`
        : `${state.hostFileBrowserPath}/${filename}`;
    try {
      const result = await hostFileOperation('write_text', { path, content: content.value });
      toast(`${result.bytes} bytes written to ${path}`);
      await renderHostFileBrowser(root);
    } catch (error) {
      toast(errorMessage(error, 'Could not write this system file.'));
      submit.disabled = false;
    }
  };
  return form;
}
