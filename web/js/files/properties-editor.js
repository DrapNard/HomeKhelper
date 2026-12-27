// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { openRuleDialog, subjectLabel } from '../admin/acl.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { closeFileContextMenu, managedFileOpeners, openFileRenameDialog } from './actions.js';
import { renderFileBrowser } from './browser.js';
import { filePolicyRuleApplies } from './context-menu.js';
import { displayBytes, fileOperation } from './core.js';
import {
  managedMediaDescriptor,
  renderManagedCsvPreview,
  renderManagedMediaPreview,
  renderManagedOfficePreview,
  renderOfficeDocumentDownload,
} from './preview.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export async function openFileProperties(path, entry) {
  const dialog = document.querySelector('#file-properties-dialog');
  const title = document.querySelector('#file-properties-title');
  const resource = `file:/${path}`;
  const scopedResource = entry.directory ? `${resource}/*` : resource;
  title.textContent = entry.name;
  document.querySelector('#file-properties-path').textContent =
    `${entry.directory ? 'Folder' : 'File'} · /${path} · ${entry.directory ? '—' : displayBytes(entry.bytes ?? 0)} · ${entry.modified_unix ? new Date(entry.modified_unix * 1000).toLocaleString() : 'modified date unavailable'}${entry.readonly ? ' · read-only' : ''}`;
  const root = document.querySelector('#file-properties-rules');
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Loading applicable access rules…';
  root.replaceChildren(status);
  dialog.showModal();
  try {
    const rules = await json('/api/v1/policy/rules');
    const applicable = rules.filter((rule) =>
      filePolicyRuleApplies(rule, resource, entry.directory),
    );
    status.textContent = applicable.length
      ? `${applicable.length} access rule${applicable.length === 1 ? '' : 's'} apply to this item.`
      : 'No exact or inherited managed-file rules are configured.';
    for (const rule of applicable) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      row.setAttribute('role', 'group');
      const text = document.createElement('span');
      text.textContent = `${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.action}`;
      row.setAttribute(
        'aria-label',
        `Access rule ${rule.id}: ${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.action}`,
      );
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'link-button';
      remove.textContent = 'Remove';
      remove.setAttribute(
        'aria-label',
        `Remove ${rule.effect} ${rule.action} rule for ${subjectLabel(rule.subject)} on ${entry.name}`,
      );
      remove.onclick = async () => {
        remove.disabled = true;
        try {
          await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {
            method: 'DELETE',
          });
          dialog.close();
          await openFileProperties(path, entry);
          toast('Permission rule removed');
        } catch (error) {
          remove.disabled = false;
          const feedback = document.createElement('p');
          feedback.className = 'ui-alert ui-alert--danger';
          feedback.setAttribute('role', 'alert');
          feedback.tabIndex = -1;
          feedback.textContent = errorMessage(error, 'Permission rule could not be removed.');
          root.append(feedback);
          feedback.focus();
          toast(feedback.textContent);
        }
      };
      row.append(text, remove);
      root.append(row);
    }
    const addPermissionRule = (action, label) => {
      const add = document.createElement('button');
      add.type = 'button';
      add.className = 'soft-button';
      add.textContent = label;
      add.setAttribute('aria-label', `${label} for ${entry.name}`);
      add.onclick = () => {
        dialog.close();
        const pathId = path.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 60) || 'root';
        openRuleDialog({
          id: `file-${pathId}-${crypto.randomUUID().replaceAll('-', '')}`,
          resource: scopedResource,
          action,
        });
      };
      root.append(add);
    };
    addPermissionRule('files.read', 'Add read access');
    addPermissionRule('files.write', 'Add write access');
    if (entry.directory) {
      const appearBox = document.createElement('div');
      appearBox.className = 'folder-appearance-box';
      const appearTitle = document.createElement('strong');
      appearTitle.textContent = 'Folder appearance (Windows / macOS / Linux)';
      const colorRow = document.createElement('div');
      colorRow.className = 'folder-appearance-row';
      const colorInput = document.createElement('input');
      colorInput.type = 'color';
      colorInput.value = entry.folder_color || '#7c6bff';
      colorInput.setAttribute('aria-label', 'Folder color');
      const iconSelect = ui.selectField(
        'Folder icon',
        'folder-appearance-icon',
        [
          ['folder', 'Default folder'],
          ['archive', 'Archive / Backups'],
          ['image', 'Photos / Media'],
          ['document', 'Documents'],
          ['code', 'Code / Projects'],
          ['storage', 'Storage / Data'],
          ['shield', 'Private / Security'],
          ['users', 'Shared'],
        ],
        { value: entry.folder_icon || 'folder' },
      );
      const applyBtn = ui.button('Apply appearance', {
        variant: 'secondary',
        size: 'small',
        onClick: async () => {
          try {
            await fileOperation('set_folder_appearance', {
              path,
              color: colorInput.value,
              icon: iconSelect.querySelector('select').value,
            });
            toast('Folder appearance updated (.directory & desktop.ini)');
            dialog.close();
            const page = document.querySelector('#plugin-page');
            if (page) void renderFileBrowser(page, 'file');
          } catch (err) {
            toast(errorMessage(err, 'Could not update folder appearance.'));
          }
        },
      });
      const resetBtn = ui.button('Reset', {
        variant: 'ghost',
        size: 'small',
        onClick: async () => {
          try {
            await fileOperation('set_folder_appearance', { path, color: '', icon: '' });
            toast('Folder appearance reset');
            dialog.close();
            const page = document.querySelector('#plugin-page');
            if (page) void renderFileBrowser(page, 'file');
          } catch (err) {
            toast(errorMessage(err, 'Could not reset folder appearance.'));
          }
        },
      });
      colorRow.append(colorInput, iconSelect, applyBtn, resetBtn);
      appearBox.append(appearTitle, colorRow);
      root.append(appearBox);
    }
    const backupBtn = ui.button(entry.directory ? 'Backup this folder' : 'Backup this file', {
      variant: 'secondary',
      icon: 'archive',
      onClick: () => {
        dialog.close();
        state.activeFilesPane = 'backup';
        const page = document.querySelector('#plugin-page');
        if (page) void renderFileBrowser(page, 'backup');
      },
    });
    root.append(backupBtn);
  } catch (error) {
    status.className = 'ui-alert ui-alert--warning';
    status.setAttribute('role', 'alert');
    status.setAttribute('aria-live', 'assertive');
    status.tabIndex = -1;
    status.textContent =
      error.status === 403
        ? 'You can view this item, but only administrators can inspect or change its permission rules.'
        : errorMessage(error, 'Could not load access rules.');
    status.focus();
  }
}

export async function renderFileEditor(root, path, name) {
  const editor = document.querySelector('#file-editor-dialog');
  editor.mediaPreviewToken = undefined;
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  if (['csv', 'tsv'].includes(extension)) {
    await renderManagedCsvPreview(editor, path, name, extension === 'tsv' ? '\t' : ',');
    return;
  }
  const officeOpener = managedFileOpeners(name).find(([pluginId]) => pluginId === 'office.preview');
  if (officeOpener) {
    await renderManagedOfficePreview(editor, path, name, officeOpener[0], officeOpener[1]);
    return;
  }
  if (['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp'].includes(extension)) {
    renderOfficeDocumentDownload(editor, path, name);
    return;
  }
  const media = managedMediaDescriptor(name);
  if (media) {
    await renderManagedMediaPreview(editor, path, name, media);
    return;
  }
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = name;
  title.id = 'file-editor-title';
  editor.setAttribute('aria-labelledby', title.id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close editor';
  close.onclick = () => editor.close();
  const content = document.createElement('textarea');
  content.className = 'file-editor-content';
  content.spellcheck = false;
  content.setAttribute('aria-label', `Editor for ${name}`);
  const language = name.includes('.') ? name.split('.').pop().toUpperCase() : 'TEXT';
  const editorMeta = document.createElement('span');
  editorMeta.className = 'editor-language';
  editorMeta.textContent = language;
  heading.append(title, editorMeta, close);
  const lineNumbers = document.createElement('pre');
  lineNumbers.className = 'file-editor-lines';
  lineNumbers.setAttribute('aria-hidden', 'true');
  const surface = document.createElement('div');
  surface.className = 'file-editor-surface';
  surface.append(lineNumbers, content);
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  const save = document.createElement('button');
  save.type = 'button';
  save.className = 'soft-button';
  save.textContent = 'Save changes';
  const rename = document.createElement('button');
  rename.type = 'button';
  rename.className = 'link-button';
  rename.textContent = 'Rename';
  rename.onclick = () => openFileRenameDialog(root, path, name);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'link-button danger-button';
  remove.textContent = 'Delete file';
  const status = document.createElement('span');
  status.className = 'hint';
  actions.append(status, rename, remove, save);
  editor.append(heading, surface, actions);
  const renderLineNumbers = () => {
    const count = Math.max(1, content.value.split('\n').length);
    lineNumbers.textContent = Array.from({ length: count }, (_, index) => index + 1).join('\n');
  };
  content.oninput = () => {
    renderLineNumbers();
    status.textContent = 'Unsaved changes';
  };
  content.onscroll = () => {
    lineNumbers.scrollTop = content.scrollTop;
  };
  try {
    const result = await fileOperation('read_text', { path });
    content.value = result.content;
    renderLineNumbers();
    status.textContent = 'Loaded from the managed data root';
  } catch (error) {
    content.disabled = true;
    save.disabled = true;
    status.textContent = errorMessage(error, 'This file cannot be opened as UTF-8 text.');
  }
  save.onclick = async () => {
    save.disabled = true;
    try {
      const result = await fileOperation('write_text', { path, content: content.value });
      status.textContent = `${result.bytes} bytes saved`;
      toast('File saved');
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not save this file.');
    } finally {
      save.disabled = false;
    }
  };
  content.onkeydown = (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
      event.preventDefault();
      save.click();
    }
  };
  remove.onclick = async () => {
    if (!window.confirm(`Delete ${name}? This cannot be undone.`)) return;
    remove.disabled = true;
    try {
      await fileOperation('remove', { path });
      toast('File deleted');
      await renderFileBrowser(root);
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not delete this file.');
      remove.disabled = false;
    }
  };
}

export function wirePropertiesEditor() {
  document.addEventListener('click', (event) => {
    if (!event.target.closest('#file-context-menu')) closeFileContextMenu();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeFileContextMenu();
  });
}
