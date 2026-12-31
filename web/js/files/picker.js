import { json, optionalJson } from '../core/api.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes, fileIconName } from './core.js';
import { buildVolumeSubvolTree } from './explorer-ui.js';
import { errorMessage, toast } from '../shell/router.js';

function joinHostPath(base, rel) {
  const cleanRel = String(rel || '').replace(/^\/+|\/+$/g, '');
  if (!cleanRel) return base || '/';
  if (!base || base === '/') return `/${cleanRel}`;
  return `${base.replace(/\/+$/, '')}/${cleanRel}`;
}

export function openFilePicker({
  mode = 'folder',
  rootMode = 'spaces',
  title = mode === 'file' ? 'Choose a file' : 'Choose a folder or volume',
  initialPath = '',
} = {}) {
  return new Promise((resolve) => {
    document.querySelector('#hk-file-picker-dialog')?.remove();
    const dialog = document.createElement('dialog');
    dialog.id = 'hk-file-picker-dialog';
    dialog.className = 'ui-dialog';
    dialog.setAttribute('aria-label', title);

    const card = document.createElement('div');
    card.className = 'manager-form';
    card.style.minWidth = 'min(640px, 88vw)';

    const header = document.createElement('div');
    header.className = 'section-title';
    const heading = document.createElement('h2');
    heading.textContent = title;
    const closeBtn = ui.button('Cancel', {
      variant: 'ghost',
      size: 'small',
      onClick: () => {
        dialog.close();
        dialog.remove();
        resolve(null);
      },
    });
    header.append(heading, closeBtn);

    const navBar = document.createElement('div');
    navBar.className = 'file-breadcrumb';

    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.className = 'ui-field-control';
    searchInput.placeholder = 'Filter items…';
    searchInput.setAttribute('aria-label', 'Filter picker items');

    const list = document.createElement('div');
    list.className = 'file-list';
    list.style.maxHeight = '340px';
    list.style.overflowY = 'auto';

    const footer = document.createElement('div');
    footer.className = 'dialog-actions';
    const selectedHint = document.createElement('span');
    selectedHint.className = 'hint';
    selectedHint.style.marginRight = 'auto';
    const selectBtn = ui.button(mode === 'file' ? 'Select file' : 'Select this location', {
      variant: 'primary',
    });
    footer.append(selectedHint, selectBtn);

    card.append(header, navBar, searchInput, list, footer);
    dialog.append(card);
    document.body.append(dialog);
    dialog.oncancel = (e) => {
      e.preventDefault();
      dialog.close();
      dialog.remove();
      resolve(null);
    };

    let currentStage = rootMode === 'managed' ? 'managed' : 'roots';
    let currentVolumeRoot = rootMode === 'managed' ? null : null;
    let currentVolumeLabel = rootMode === 'managed' ? 'Managed data' : null;
    let currentRelPath =
      rootMode === 'managed' ? String(initialPath || '').replace(/^\/+|\/+$/g, '') : '';
    let selectedEntry = null;
    let cachedSpaces = null;

    const currentFullPath = () => {
      if (currentStage === 'managed') return currentRelPath;
      if (!currentVolumeRoot) return '';
      return joinHostPath(currentVolumeRoot, currentRelPath);
    };

    const finishWith = (result) => {
      dialog.close();
      dialog.remove();
      resolve(result);
    };

    selectBtn.onclick = () => {
      if (mode === 'file') {
        if (!selectedEntry || selectedEntry.directory) {
          toast('Please select a file.');
          return;
        }
        const path =
          currentStage === 'managed'
            ? selectedEntry.relPath
            : joinHostPath(currentVolumeRoot, selectedEntry.relPath);
        finishWith({
          path,
          relativePath: selectedEntry.relPath,
          volumeRoot: currentVolumeRoot,
          label: selectedEntry.name,
          directory: false,
        });
        return;
      }
      if (selectedEntry && selectedEntry.directory) {
        const path =
          selectedEntry.hostPath ||
          (currentStage === 'managed'
            ? selectedEntry.relPath
            : joinHostPath(currentVolumeRoot, selectedEntry.relPath));
        finishWith({
          path,
          relativePath: selectedEntry.relPath ?? '',
          volumeRoot: selectedEntry.volumeRoot ?? currentVolumeRoot,
          label: selectedEntry.name,
          directory: true,
        });
        return;
      }
      const path = currentFullPath();
      if (!path && currentStage === 'roots') {
        toast('Choose a volume, subvolume, or folder first.');
        return;
      }
      finishWith({
        path,
        relativePath: currentRelPath,
        volumeRoot: currentVolumeRoot,
        label: currentVolumeLabel || path,
        directory: true,
      });
    };

    const updateSelectState = () => {
      const target =
        mode === 'file'
          ? selectedEntry && !selectedEntry.directory
            ? selectedEntry.name
            : 'No file selected'
          : selectedEntry?.directory
            ? selectedEntry.hostPath || selectedEntry.name
            : currentFullPath() ||
              (currentStage === 'managed' ? 'Managed data root' : 'Select a volume or folder');
      selectedHint.textContent = target;
      selectBtn.disabled =
        mode === 'file'
          ? !(selectedEntry && !selectedEntry.directory)
          : currentStage === 'roots' && !selectedEntry;
    };

    const renderNav = () => {
      navBar.replaceChildren();
      if (rootMode !== 'managed') {
        navBar.append(
          ui.button('This PC', {
            variant: 'ghost',
            size: 'small',
            icon: 'server',
            onClick: () => {
              currentStage = 'roots';
              currentVolumeRoot = null;
              currentVolumeLabel = null;
              currentRelPath = '';
              selectedEntry = null;
              void renderList();
            },
          }),
        );
      }
      if (currentStage === 'managed' || currentVolumeRoot) {
        const rootBtn = ui.button(currentVolumeLabel || 'Managed data', {
          variant: 'ghost',
          size: 'small',
          icon: currentStage === 'managed' ? 'folder' : 'storage',
          onClick: () => {
            currentRelPath = '';
            selectedEntry = null;
            void renderList();
          },
        });
        navBar.append(rootBtn);
        let acc = '';
        for (const part of currentRelPath.split('/').filter(Boolean)) {
          acc = acc ? `${acc}/${part}` : part;
          const dest = acc;
          const sep = document.createElement('span');
          sep.textContent = '/';
          navBar.append(
            sep,
            ui.button(part, {
              variant: 'ghost',
              size: 'small',
              onClick: () => {
                currentRelPath = dest;
                selectedEntry = null;
                void renderList();
              },
            }),
          );
        }
      }
    };

    const renderList = async () => {
      renderNav();
      updateSelectState();
      list.replaceChildren();
      const query = searchInput.value.trim().toLowerCase();

      if (currentStage === 'roots') {
        if (!cachedSpaces) {
          cachedSpaces = await optionalJson('/api/v1/files/spaces', {
            is_admin: false,
            devices: [],
            filesystems: [],
            folders: [],
          });
        }
        const devList = Array.isArray(cachedSpaces.devices) ? cachedSpaces.devices : [];
        const fsList = Array.isArray(cachedSpaces.filesystems) ? cachedSpaces.filesystems : [];
        const folders = Array.isArray(cachedSpaces.folders) ? cachedSpaces.folders : [];
        const tree = buildVolumeSubvolTree(fsList, devList);

        const addRow = (label, iconName, detail, onClick, onDblClick) => {
          if (
            query &&
            !label.toLowerCase().includes(query) &&
            !detail.toLowerCase().includes(query)
          ) {
            return;
          }
          const row = document.createElement('button');
          row.type = 'button';
          row.className = 'file-row';
          const iconWrap = document.createElement('span');
          iconWrap.className = 'file-row-icon';
          iconWrap.append(icon(iconName));
          const nameSpan = document.createElement('span');
          nameSpan.textContent = label;
          const meta = document.createElement('small');
          meta.textContent = detail;
          row.append(iconWrap, nameSpan, meta);
          row.onclick = onClick;
          row.ondblclick = onDblClick || onClick;
          list.append(row);
        };

        for (const disk of tree) {
          const subs =
            Array.isArray(disk._subvols) && disk._subvols.length ? disk._subvols : [disk];
          for (const sub of subs) {
            const mp = sub.mount_path || sub.mountpoint || sub._mp;
            if (!mp) continue;
            const subLabel =
              subs.length > 1
                ? `${disk.label || disk.id} · ${sub.subvolume_name || sub.label || mp}`
                : disk.label || sub.label || mp;
            const detail =
              Number(sub.total_bytes) > 0
                ? `${mp} · ${displayBytes(sub.free_bytes ?? 0)} free`
                : mp;
            addRow(
              subLabel,
              disk.icon || 'storage',
              detail,
              () => {
                selectedEntry = {
                  directory: true,
                  name: subLabel,
                  hostPath: mp,
                  volumeRoot: mp,
                  relPath: '',
                };
                updateSelectState();
              },
              () => {
                currentStage = 'volume';
                currentVolumeRoot = mp;
                currentVolumeLabel = sub.subvolume_name || sub.label || mp;
                currentRelPath = '';
                selectedEntry = null;
                void renderList();
              },
            );
          }
        }
        for (const folder of folders) {
          addRow(
            folder.name,
            'folder',
            folder.path,
            () => {
              selectedEntry = {
                directory: true,
                name: folder.name,
                hostPath: folder.path,
                volumeRoot: folder.path,
                relPath: '',
              };
              updateSelectState();
            },
            () => {
              currentStage = 'volume';
              currentVolumeRoot = folder.path;
              currentVolumeLabel = folder.name;
              currentRelPath = '';
              selectedEntry = null;
              void renderList();
            },
          );
        }
        return;
      }

      let entries = [];
      try {
        if (currentStage === 'managed') {
          entries = await json('/api/v1/plugins/files.core/operations/list', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path: currentRelPath }),
          });
        } else {
          entries = await json('/api/v1/files/shared/list', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path: joinHostPath(currentVolumeRoot, currentRelPath) }),
          });
        }
      } catch (err) {
        list.append(
          ui.emptyState('Unavailable', errorMessage(err, 'Could not list this folder.'), {
            icon: 'warning',
          }),
        );
        return;
      }

      const visible = (Array.isArray(entries) ? entries : [])
        .filter((e) => !e.name.startsWith('.') && e.name.toLowerCase() !== 'desktop.ini')
        .filter((e) => mode !== 'folder' || e.directory)
        .filter((e) => !query || e.name.toLowerCase().includes(query))
        .sort((a, b) => Number(b.directory) - Number(a.directory) || a.name.localeCompare(b.name));

      if (!visible.length) {
        list.append(
          ui.emptyState('Empty', 'No matching items in this folder.', { icon: 'folder' }),
        );
        return;
      }

      for (const entry of visible) {
        const relPath = currentRelPath ? `${currentRelPath}/${entry.name}` : entry.name;
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'file-row';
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
        meta.textContent = entry.directory ? 'Folder' : displayBytes(entry.bytes || 0);
        row.append(iconWrap, nameSpan, meta);
        row.onclick = () => {
          selectedEntry = {
            ...entry,
            relPath,
            hostPath:
              currentStage === 'managed' ? relPath : joinHostPath(currentVolumeRoot, relPath),
          };
          updateSelectState();
        };
        row.ondblclick = () => {
          if (entry.directory) {
            currentRelPath = relPath;
            selectedEntry = null;
            void renderList();
          } else if (mode === 'file') {
            selectedEntry = { ...entry, relPath };
            selectBtn.click();
          }
        };
        list.append(row);
      }
    };

    searchInput.oninput = () => void renderList();
    dialog.showModal();
    void renderList();
  });
}

export function attachPathPickerButton(
  input,
  {
    mode = 'folder',
    rootMode = 'spaces',
    title = 'Browse files & volumes',
    formatValue = null,
  } = {},
) {
  if (!input || input.dataset.pathPickerAttached === 'true') return null;
  input.dataset.pathPickerAttached = 'true';
  const btn = ui.button('Browse…', {
    variant: 'ghost',
    size: 'small',
    icon: 'folder',
    onClick: async () => {
      const picked = await openFilePicker({ mode, rootMode, title, initialPath: input.value });
      if (!picked) return;
      input.value = formatValue ? formatValue(picked) : picked.path;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    },
  });
  input.after(btn);
  return btn;
}
