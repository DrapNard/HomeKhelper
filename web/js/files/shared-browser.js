import { renderPluginError } from '../admin/management-sections.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes } from './core.js';
import { errorMessage, toast } from '../shell/router.js';

function sharedBreadcrumb(root, basePath, currentPath, label, onNavigate) {
  const nav = document.createElement('nav');
  nav.className = 'file-breadcrumb';
  const rootBtn = ui.button(label || basePath, {
    variant: 'ghost',
    icon: 'folder',
    onClick: () => onNavigate(basePath),
  });
  nav.append(rootBtn);
  const rel =
    currentPath === basePath
      ? ''
      : currentPath.startsWith(`${basePath === '/' ? '' : basePath}/`)
        ? currentPath.slice((basePath === '/' ? '' : basePath).length + 1)
        : '';
  let acc = basePath === '/' ? '' : basePath;
  for (const part of rel.split('/').filter(Boolean)) {
    acc += `/${part}`;
    const sep = document.createElement('span');
    sep.textContent = '/';
    const dest = acc;
    const btn = ui.button(part, {
      variant: 'ghost',
      onClick: () => onNavigate(dest),
    });
    nav.append(sep, btn);
  }
  return nav;
}

export async function renderSharedFileBrowser(root) {
  const basePath = state.sharedFileBrowserRoot || '/';
  const currentPath = state.sharedFileBrowserPath || basePath;
  const label = state.sharedFileBrowserLabel || basePath;
  const readOnly = state.sharedFileBrowserReadOnly === true;

  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';

  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = readOnly ? 'Shared space · Read-only' : 'Shared space · ACL access';
  const h2 = document.createElement('h2');
  h2.textContent = label;
  const pathHint = document.createElement('p');
  pathHint.className = 'hint';
  pathHint.textContent = currentPath;
  title.append(eyebrow, h2, pathHint);

  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  if (!readOnly) {
    actions.append(
      ui.button('New folder', {
        variant: 'secondary',
        icon: 'folder',
        onClick: async () => {
          const name = window.prompt('Folder name');
          if (!name || !name.trim() || name.includes('/') || name === '.' || name === '..') return;
          const dest = currentPath === '/' ? `/${name.trim()}` : `${currentPath}/${name.trim()}`;
          try {
            await json('/api/v1/files/shared/mkdir', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ path: dest }),
            });
            await renderSharedFileBrowser(root);
          } catch (err) {
            toast(errorMessage(err, 'Could not create folder.'));
          }
        },
      }),
      ui.button('New file', {
        variant: 'primary',
        icon: 'file',
        onClick: async () => {
          const name = window.prompt('File name');
          if (!name || !name.trim() || name.includes('/') || name === '.' || name === '..') return;
          const dest = currentPath === '/' ? `/${name.trim()}` : `${currentPath}/${name.trim()}`;
          try {
            await json('/api/v1/files/shared/write_text', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ path: dest, content: '' }),
            });
            await renderSharedFileBrowser(root);
          } catch (err) {
            toast(errorMessage(err, 'Could not create file.'));
          }
        },
      }),
    );
  }
  heading.append(title, actions);
  shell.append(
    heading,
    sharedBreadcrumb(root, basePath, currentPath, label, (dest) => {
      state.sharedFileBrowserPath = dest;
      renderSharedFileBrowser(root).catch((err) => renderPluginError(root, err));
    }),
  );

  const list = document.createElement('section');
  list.className = 'file-list';
  let entries = [];
  try {
    entries = await json('/api/v1/files/shared/list', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: currentPath }),
    });
  } catch (err) {
    const empty = document.createElement('p');
    empty.className = 'empty-state';
    empty.textContent = errorMessage(err, 'Unable to list this shared folder.');
    shell.append(empty);
    root.append(shell);
    return;
  }

  if (!Array.isArray(entries) || !entries.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-state';
    empty.textContent = 'This folder is empty.';
    list.append(empty);
  } else {
    for (const entry of entries) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'file-row';
      const iconWrap = document.createElement('span');
      iconWrap.className = 'file-row-icon';
      iconWrap.append(icon(entry.directory ? 'folder' : 'file'));
      const nameSpan = document.createElement('span');
      nameSpan.textContent = entry.name;
      const meta = document.createElement('small');
      meta.textContent = entry.directory ? 'Folder' : displayBytes(entry.size_bytes || 0);
      row.onclick = async () => {
        if (entry.directory) {
          state.sharedFileBrowserPath = entry.path;
          await renderSharedFileBrowser(root);
          return;
        }
        try {
          const data = await json('/api/v1/files/shared/read_text', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path: entry.path }),
          });
          const editor = ui.card([], { className: 'file-editor-card' });
          const header = document.createElement('h3');
          header.textContent = entry.name;
          const textarea = document.createElement('textarea');
          textarea.className = 'ui-field-control';
          textarea.rows = 14;
          textarea.value = data.content || '';
          textarea.readOnly = readOnly;
          const rowActions = document.createElement('div');
          rowActions.className = 'dialog-actions';
          if (!readOnly) {
            rowActions.append(
              ui.button('Save', {
                variant: 'primary',
                onClick: async () => {
                  try {
                    await json('/api/v1/files/shared/write_text', {
                      method: 'POST',
                      headers: { 'content-type': 'application/json' },
                      body: JSON.stringify({ path: entry.path, content: textarea.value }),
                    });
                    toast(`Saved ${entry.name}`);
                  } catch (err) {
                    toast(errorMessage(err, 'Save failed.'));
                  }
                },
              }),
            );
          }
          rowActions.append(
            ui.button('Close', {
              variant: 'ghost',
              onClick: () => editor.remove(),
            }),
          );
          editor.append(header, textarea, rowActions);
          shell.append(editor);
        } catch (err) {
          toast(errorMessage(err, 'Preview unavailable; use Download.'));
        }
      };
      row.append(iconWrap, nameSpan, meta);
      if (!entry.directory) {
        const dl = document.createElement('a');
        dl.className = 'ui-button ui-button--ghost ui-button--small file-row-menu-btn';
        dl.href = `/api/v1/files/shared/download?path=${encodeURIComponent(entry.path)}`;
        dl.textContent = 'Download';
        dl.onclick = (event) => event.stopPropagation();
        row.append(dl);
      }
      list.append(row);
    }
  }
  shell.append(list);
  root.append(shell);
}
