import { renderPluginError } from '../admin/management-sections.js';
import { json } from '../core/api.js';
import { openContextMenu } from '../core/context-menu-kit.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes, fileIconName } from './core.js';
import { errorMessage, toast } from '../shell/router.js';

function sharedBreadcrumb(basePath, currentPath, label, onNavigate) {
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

function openSharedFolderAppearanceDialog(root, entry) {
  document.querySelector('#shared-folder-appearance-dialog')?.remove();
  const dialog = document.createElement('dialog');
  dialog.id = 'shared-folder-appearance-dialog';
  dialog.className = 'ui-dialog';
  const form = document.createElement('form');
  form.className = 'manager-form';

  const heading = document.createElement('h3');
  heading.textContent = `Folder appearance · ${entry.name}`;

  const colorLabel = document.createElement('label');
  colorLabel.textContent = 'Folder color';
  const colorInput = document.createElement('input');
  colorInput.type = 'color';
  colorInput.className = 'ui-field-control';
  colorInput.value = entry.folder_color || '#7c6bff';
  colorLabel.append(colorInput);

  const iconLabel = document.createElement('label');
  iconLabel.textContent = 'Folder icon';
  const iconSelect = document.createElement('select');
  iconSelect.className = 'ui-field-control';
  for (const [val, label] of [
    ['folder', 'Default folder'],
    ['apps', 'Apps'],
    ['archive', 'Archive'],
    ['document', 'Documents'],
    ['download', 'Downloads'],
    ['network', 'Network'],
    ['server', 'Server'],
    ['storage', 'Storage'],
  ]) {
    const opt = document.createElement('option');
    opt.value = val;
    opt.textContent = label;
    iconSelect.append(opt);
  }
  iconSelect.value = entry.folder_icon || 'folder';
  iconLabel.append(iconSelect);

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  actions.append(
    ui.button('Apply', {
      type: 'submit',
      variant: 'primary',
    }),
    ui.button('Reset', {
      variant: 'ghost',
      onClick: async () => {
        try {
          await json('/api/v1/files/shared/set_folder_appearance', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path: entry.path, color: '', icon: '' }),
          });
          dialog.close();
          toast('Folder appearance reset');
          await renderSharedFileBrowser(root);
        } catch (err) {
          toast(errorMessage(err, 'Could not reset folder appearance.'));
        }
      },
    }),
    ui.button('Cancel', {
      variant: 'ghost',
      onClick: () => dialog.close(),
    }),
  );

  form.onsubmit = async (e) => {
    e.preventDefault();
    try {
      await json('/api/v1/files/shared/set_folder_appearance', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          path: entry.path,
          color: colorInput.value,
          icon: iconSelect.value,
        }),
      });
      dialog.close();
      toast('Folder appearance updated (.directory & desktop.ini)');
      await renderSharedFileBrowser(root);
    } catch (err) {
      toast(errorMessage(err, 'Could not update folder appearance.'));
    }
  };

  form.append(heading, colorLabel, iconLabel, actions);
  dialog.append(form);
  document.body.append(dialog);
  dialog.showModal();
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
  eyebrow.textContent = readOnly ? 'Volume · Read-only' : 'Volume · Files';
  const h2 = document.createElement('h2');
  h2.textContent = label;
  const pathHint = document.createElement('p');
  pathHint.className = 'hint';
  pathHint.textContent = currentPath;
  title.append(eyebrow, h2, pathHint);

  const list = document.createElement('section');
  list.className = `file-list file-view-${state.fileBrowserView || 'list'}`;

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

  const search = document.createElement('label');
  search.className = 'file-search';
  search.append(icon('search'));
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Filter this folder';
  searchInput.value = state.fileBrowserQuery || '';
  searchInput.setAttribute('aria-label', 'Filter files in this folder');
  searchInput.oninput = () => {
    state.fileBrowserQuery = searchInput.value;
    const query = state.fileBrowserQuery.trim().toLocaleLowerCase();
    for (const row of list.querySelectorAll('.file-row')) {
      row.hidden = query !== '' && !row.dataset.fileName?.toLocaleLowerCase().includes(query);
    }
  };
  search.append(searchInput);

  const viewControls = document.createElement('details');
  viewControls.className = 'file-view-controls';
  const summary = document.createElement('summary');
  summary.append(icon('sliders'), document.createTextNode('View options'));
  viewControls.append(summary);
  const menu = document.createElement('div');
  menu.className = 'file-view-menu';
  for (const [view, viewLabel] of [
    ['list', 'List'],
    ['grid', 'Grid'],
    ['compact', 'Compact'],
  ]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `ui-button ui-button--ghost${state.fileBrowserView === view ? ' active' : ''}`;
    button.textContent = viewLabel;
    button.onclick = () => {
      state.fileBrowserView = view;
      renderSharedFileBrowser(root).catch((err) => renderPluginError(root, err));
    };
    menu.append(button);
  }
  const hiddenToggle = document.createElement('label');
  hiddenToggle.className = 'file-hidden-toggle';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.checked = Boolean(state.fileShowHidden);
  checkbox.onchange = () => {
    state.fileShowHidden = checkbox.checked;
    renderSharedFileBrowser(root).catch((err) => renderPluginError(root, err));
  };
  hiddenToggle.append(checkbox, document.createTextNode('Show hidden files'));
  menu.append(hiddenToggle);
  viewControls.append(menu);
  actions.append(search, viewControls);

  heading.append(title, actions);
  shell.append(
    heading,
    sharedBreadcrumb(basePath, currentPath, label, (dest) => {
      state.sharedFileBrowserPath = dest;
      renderSharedFileBrowser(root).catch((err) => renderPluginError(root, err));
    }),
  );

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
    empty.textContent = errorMessage(err, 'Unable to list this folder.');
    shell.append(empty);
    root.append(shell);
    return;
  }

  const visibleEntries = (Array.isArray(entries) ? entries : [])
    .filter(
      (entry) =>
        state.fileShowHidden ||
        (!entry.name.startsWith('.') && entry.name.toLowerCase() !== 'desktop.ini'),
    )
    .sort((a, b) => {
      if (a.directory !== b.directory) return a.directory ? -1 : 1;
      const sortField = state.fileSort?.field || 'name';
      const dir = state.fileSort?.ascending === false ? -1 : 1;
      if (sortField === 'size') return ((a.size_bytes || 0) - (b.size_bytes || 0)) * dir;
      if (sortField === 'modified') return ((a.modified_unix || 0) - (b.modified_unix || 0)) * dir;
      return a.name.localeCompare(b.name) * dir;
    });

  const sortBar = document.createElement('div');
  sortBar.className = 'file-sort-bar';
  for (const [field, fieldLabel] of [
    ['name', 'Name'],
    ['size', 'Size'],
    ['modified', 'Modified'],
  ]) {
    const sortBtn = document.createElement('button');
    sortBtn.type = 'button';
    sortBtn.className = 'ui-button ui-button--ghost ui-button--small';
    const active = (state.fileSort?.field || 'name') === field;
    const asc = state.fileSort?.ascending !== false;
    sortBtn.textContent = `${fieldLabel}${active ? (asc ? ' ↑' : ' ↓') : ''}`;
    sortBtn.onclick = () => {
      state.fileSort = { field, ascending: active ? !asc : true };
      renderSharedFileBrowser(root).catch((err) => renderPluginError(root, err));
    };
    sortBar.append(sortBtn);
  }
  shell.append(sortBar);

  if (!visibleEntries.length) {
    list.append(
      ui.emptyState('This folder is empty', 'Create a folder or file to get started.', {
        icon: 'folder',
      }),
    );
  } else {
    const openEntry = async (entry) => {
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

    const showEntryMenu = (event, entry, anchorEl) => {
      const items = [
        {
          label: 'Open',
          icon: entry.directory ? 'folder' : 'file',
          onSelect: () => openEntry(entry),
        },
      ];
      if (!entry.directory) {
        items.push({
          label: 'Download',
          icon: 'download',
          onSelect: () => {
            window.location.assign(
              `/api/v1/files/shared/download?path=${encodeURIComponent(entry.path)}`,
            );
          },
        });
      }
      if (!readOnly) {
        if (entry.directory) {
          items.push({
            label: 'Folder color & icon',
            icon: 'sliders',
            onSelect: () => openSharedFolderAppearanceDialog(root, entry),
          });
        }
        items.push({
          label: 'Rename',
          icon: 'edit',
          onSelect: async () => {
            const nextName = window.prompt('New name', entry.name);
            if (!nextName || !nextName.trim() || nextName.includes('/') || nextName === entry.name)
              return;
            const parent = entry.path.slice(0, entry.path.lastIndexOf('/')) || '';
            const dest = `${parent}/${nextName.trim()}`;
            try {
              await json('/api/v1/files/shared/rename', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ path: entry.path, new_path: dest }),
              });
              await renderSharedFileBrowser(root);
            } catch (err) {
              toast(errorMessage(err, 'Rename failed.'));
            }
          },
        });
        items.push({
          label: 'Delete',
          icon: 'trash',
          danger: true,
          onSelect: async () => {
            if (!window.confirm(`Delete ${entry.name}?`)) return;
            try {
              await json('/api/v1/files/shared/delete', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ path: entry.path }),
              });
              await renderSharedFileBrowser(root);
            } catch (err) {
              toast(errorMessage(err, 'Delete failed.'));
            }
          },
        });
      }
      openContextMenu({
        x: event.clientX,
        y: event.clientY,
        title: entry.name,
        anchorEl,
        items,
      });
    };

    for (const entry of visibleEntries) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'file-row';
      row.dataset.fileName = entry.name;
      const iconWrap = document.createElement('span');
      iconWrap.className = 'file-row-icon';
      iconWrap.append(
        icon(
          entry.directory && entry.folder_icon
            ? entry.folder_icon
            : fileIconName({ name: entry.name, directory: entry.directory }),
        ),
      );
      if (entry.directory && entry.folder_color) {
        iconWrap.style.color = entry.folder_color;
      }
      const nameSpan = document.createElement('span');
      nameSpan.textContent = entry.name;
      const meta = document.createElement('small');
      meta.textContent = entry.directory
        ? 'Folder'
        : `${displayBytes(entry.size_bytes || 0)} · ${entry.modified_unix ? new Date(entry.modified_unix * 1000).toLocaleDateString() : 'Unknown date'}`;

      const rowMenuBtn = ui.button('Actions', {
        variant: 'ghost',
        size: 'small',
        onClick: (event) => {
          event.stopPropagation();
          const rect = rowMenuBtn.getBoundingClientRect();
          showEntryMenu({ clientX: rect.left, clientY: rect.bottom + 4 }, entry, rowMenuBtn);
        },
      });
      rowMenuBtn.classList.add('file-row-menu-btn');
      rowMenuBtn.setAttribute('aria-label', `Actions for ${entry.name}`);

      row.onclick = () => void openEntry(entry);
      row.oncontextmenu = (event) => {
        event.preventDefault();
        showEntryMenu(event, entry, row);
      };
      row.append(iconWrap, nameSpan, meta, rowMenuBtn);
      list.append(row);
    }
  }
  shell.append(list);
  root.append(shell);
}
