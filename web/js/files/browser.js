// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { optionalJson } from '../core/api.js';
import { openContextMenu } from '../core/context-menu-kit.js';
import { fileTabStates, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import {
  buildVolumeSubvolTree,
  createSidebarDeviceTreeNode,
  getRecentExplorerItems,
  openVolumePropertiesDialog,
  recordRecentExplorerItem,
  renderExplorerHome,
} from './explorer-ui.js';
import {
  pluginPages,
  pluginSectionForEntry,
  renderPluginCategoryWorkspace,
  workspaceGroupForPlugin,
} from '../plugins/nav.js';
import { renderPluginWorkspace } from '../plugins/workspace.js';
import {
  fileBreadcrumb,
  fileCreationForm,
  filePath,
  managedFileOpeners,
  openFileRenameDialog,
} from './actions.js';
import { attachFileLongPressContextMenu, openFileContextMenu } from './context-menu.js';
import {
  displayBytes,
  droppedManagedFiles,
  fileIconName,
  fileOperation,
  uploadManagedFiles,
} from './core.js';
import { renderFileEditor } from './properties-editor.js';
import { errorMessage, toast } from '../shell/router.js';
import { fileFavoritesStorageKey } from '../shell/session.js';

export async function renderFileBrowser(root, activePane = state.activeFilesPane || 'home') {
  state.activeFilesPane = activePane;
  if (state.fileBrowserPath || state.fileBrowserQuery) state.activeFilesPane = 'file';
  root.classList.add('file-workspace-page');
  fileTabStates.set(state.activeView, {
    path: state.fileBrowserPath,
    query: state.fileBrowserQuery,
    view: state.fileBrowserView,
  });
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  if (state.fileBrowserPath) {
    const up = ui.button('Up', {
      variant: 'ghost',
      icon: 'arrowUp',
      onClick: () => {
        state.fileBrowserPath = state.fileBrowserPath.split('/').slice(0, -1).join('/');
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      },
    });
    actions.append(up);
  }
  const folder = ui.button('Create folder', {
    variant: 'ghost',
    icon: 'folder',
    onClick: () => actions.after(fileCreationForm(root, 'folder')),
  });
  const file = ui.button('Create file', {
    variant: 'primary',
    icon: 'file',
    onClick: () => actions.after(fileCreationForm(root, 'file')),
  });
  const upload = ui.button('Upload files', { variant: 'ghost', icon: 'upload' });
  const picker = document.createElement('input');
  picker.type = 'file';
  picker.multiple = true;
  picker.hidden = true;
  picker.onchange = () => uploadManagedFiles(root, picker.files);
  upload.onclick = () => picker.click();
  const folderUpload = ui.button('Upload folder', { variant: 'ghost', icon: 'upload' });
  const folderPicker = document.createElement('input');
  folderPicker.type = 'file';
  folderPicker.multiple = true;
  folderPicker.hidden = true;
  folderPicker.setAttribute('webkitdirectory', '');
  folderPicker.setAttribute('directory', '');
  folderPicker.onchange = () => uploadManagedFiles(root, folderPicker.files);
  folderUpload.onclick = () => folderPicker.click();
  actions.append(folder, file, upload, folderUpload, picker, folderPicker);
  const search = document.createElement('label');
  search.className = 'file-search';
  search.append(icon('search'));
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Filter this folder';
  searchInput.value = state.fileBrowserQuery;
  searchInput.setAttribute('aria-label', 'Filter files in this folder');
  searchInput.oninput = () => {
    state.fileBrowserQuery = searchInput.value;
    fileTabStates.set(state.activeView, {
      path: state.fileBrowserPath,
      query: state.fileBrowserQuery,
      view: state.fileBrowserView,
    });
    const query = state.fileBrowserQuery.trim().toLocaleLowerCase();
    const rows = [...list.querySelectorAll('.file-row')];
    let visibleRows = 0;
    for (const row of rows) {
      row.hidden = query !== '' && !row.dataset.fileName?.toLocaleLowerCase().includes(query);
      if (!row.hidden) visibleRows += 1;
    }
    const existingEmpty = list.querySelector('.ui-empty-state:not(.file-search-empty)');
    if (existingEmpty) existingEmpty.hidden = query !== '';
    let noMatches = list.querySelector('.file-search-empty');
    if (!noMatches) {
      noMatches = ui.emptyState(
        'No files match this filter',
        'Try another search, or clear the filter to show every item.',
        { icon: 'search' },
      );
      noMatches.classList.add('file-search-empty');
      list.append(noMatches);
    }
    noMatches.hidden = query === '' || visibleRows > 0;
  };
  search.append(searchInput);
  const viewControls = document.createElement('details');
  viewControls.className = 'file-view-controls';
  const summary = document.createElement('summary');
  summary.append(icon('sliders'), document.createTextNode('View options'));
  viewControls.append(summary);
  const menu = document.createElement('div');
  menu.className = 'file-view-menu';
  for (const [view, label] of [
    ['list', 'List'],
    ['grid', 'Grid'],
    ['compact', 'Compact'],
  ]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `ui-button ui-button--ghost${state.fileBrowserView === view ? ' active' : ''}`;
    button.textContent = label;
    button.onclick = () => {
      state.fileBrowserView = view;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    menu.append(button);
  }
  const hidden = document.createElement('label');
  hidden.className = 'file-hidden-toggle';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.checked = state.fileShowHidden;
  checkbox.onchange = () => {
    state.fileShowHidden = checkbox.checked;
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
  };
  hidden.append(checkbox, document.createTextNode('Show hidden files'));
  menu.append(hidden);
  viewControls.append(menu);
  const toolbar = document.createElement('div');
  toolbar.className = 'file-toolbar';
  toolbar.append(search, viewControls, actions);
  heading.append(toolbar);
  shell.append(heading);
  const workspace = document.createElement('div');
  workspace.className = 'file-workspace';
  const list = document.createElement('section');
  list.className = `file-list file-view-${state.fileBrowserView}`;
  list.ondragover = (event) => {
    event.preventDefault();
    list.classList.add('file-drop-target');
  };
  list.ondragleave = () => list.classList.remove('file-drop-target');
  list.ondrop = async (event) => {
    event.preventDefault();
    list.classList.remove('file-drop-target');
    try {
      uploadManagedFiles(root, await droppedManagedFiles(event.dataTransfer));
    } catch (error) {
      toast(errorMessage(error, 'Could not read dropped items.'));
    }
  };
  let entries = [];
  let listError = null;
  if (state.activeFilesPane === 'file') {
    try {
      entries = await fileOperation('list', { path: state.fileBrowserPath });
    } catch (error) {
      listError = error;
    }
  }
  const query = state.fileBrowserQuery.trim().toLocaleLowerCase();
  const visibleEntries = entries.filter(
    (entry) =>
      state.fileShowHidden ||
      (!entry.name.startsWith('.') && entry.name.toLowerCase() !== 'desktop.ini'),
  );
  const matchingEntries = visibleEntries.filter(
    (entry) => !query || entry.name.toLocaleLowerCase().includes(query),
  );
  visibleEntries.sort((left, right) => {
    if (left.directory !== right.directory) return left.directory ? -1 : 1;
    const direction = state.fileSort.ascending ? 1 : -1;
    if (state.fileSort.field === 'date')
      return direction * ((left.modified_unix || 0) - (right.modified_unix || 0));
    if (state.fileSort.field === 'size')
      return direction * ((left.bytes || 0) - (right.bytes || 0));
    if (state.fileSort.field === 'type') {
      const type = (entry) => (entry.directory ? 'folder' : entry.name.split('.').pop() || 'file');
      return direction * type(left).localeCompare(type(right));
    }
    return direction * left.name.localeCompare(right.name);
  });
  if (state.fileBrowserView === 'compact') {
    const columns = document.createElement('div');
    columns.className = 'file-compact-columns';
    for (const [field, label] of [
      ['name', 'Name'],
      ['date', 'Date'],
      ['type', 'Type'],
      ['size', 'Size'],
    ]) {
      const sort = document.createElement('button');
      sort.type = 'button';
      sort.textContent = `${label}${state.fileSort.field === field ? (state.fileSort.ascending ? ' ↑' : ' ↓') : ''}`;
      sort.onclick = () => {
        state.fileSort = {
          field,
          ascending: state.fileSort.field === field ? !state.fileSort.ascending : true,
        };
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      };
      columns.append(sort);
    }
    list.append(columns);
  }
  if (listError) {
    const empty = ui.emptyState(
      'Folder unavailable',
      errorMessage(listError, 'This folder could not be opened.'),
      { icon: 'warning' },
    );
    const matchingFav = (Array.isArray(state.fileFavorites) ? state.fileFavorites : []).find(
      (candidate) =>
        candidate &&
        (typeof candidate === 'string' ? candidate : candidate.path) === state.fileBrowserPath &&
        (typeof candidate === 'string' ? null : candidate.volumeRoot || null) ===
          (state.activeVolumeRoot || null),
    );
    if (matchingFav) {
      empty.append(
        ui.button('Remove from favorites', {
          variant: 'secondary',
          size: 'small',
          onClick: () => {
            state.fileFavorites = state.fileFavorites.filter((c) => c !== matchingFav);
            try {
              localStorage.setItem(fileFavoritesStorageKey(), JSON.stringify(state.fileFavorites));
            } catch {
              // Ignore storage restrictions.
            }
            state.activeVolumeRoot = null;
            state.activeVolumeLabel = null;
            state.fileBrowserPath = '';
            state.activeFilesPane = 'home';
            toast('Removed from favorites');
            renderFileBrowser(root, 'home').catch((error) => renderPluginError(root, error));
          },
        }),
      );
    }
    list.append(empty);
  } else if (!visibleEntries.length) {
    const empty = ui.emptyState(
      'This folder is empty',
      'Create a file or folder, upload items, or drop them here.',
      { icon: 'folder' },
    );
    list.append(empty);
  } else if (!matchingEntries.length && query) {
    const empty = ui.emptyState(
      'No files match this filter',
      'Try another search, or clear the filter to show every item.',
      { icon: 'search' },
    );
    empty.classList.add('file-search-empty');
    list.append(empty);
  }
  for (const entry of visibleEntries) {
    const path = filePath(state.fileBrowserPath, entry.name);
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
    row.dataset.fileName = entry.name;
    row.hidden = query !== '' && !entry.name.toLocaleLowerCase().includes(query);
    row.setAttribute('aria-haspopup', 'menu');
    row.setAttribute('aria-keyshortcuts', 'Shift+F10 ContextMenu');
    row.title = `Open ${entry.name}; press Shift+F10 for actions`;
    const iconWrap = document.createElement('span');
    iconWrap.className = 'file-row-icon';
    iconWrap.append(
      icon(entry.directory && entry.folder_icon ? entry.folder_icon : fileIconName(entry)),
    );
    if (entry.directory && entry.folder_color) {
      iconWrap.style.color = entry.folder_color;
    }
    const label = document.createElement('span');
    label.textContent = entry.name;
    const detail = document.createElement('small');
    const openers = entry.directory ? [] : managedFileOpeners(entry.name);
    detail.textContent = entry.directory
      ? 'Folder'
      : `${displayBytes(entry.bytes)} · ${entry.modified_unix ? new Date(entry.modified_unix * 1000).toLocaleDateString() : 'Unknown date'}${openers.length ? ` · ${openers[0][1].title} available` : ''}`;
    if (openers.length) detail.classList.add('file-opener-available');
    const rowMenuBtn = ui.button('Actions', {
      variant: 'ghost',
      size: 'small',
      onClick: (event) => {
        event.stopPropagation();
        const rect = rowMenuBtn.getBoundingClientRect();
        openFileContextMenu(
          {
            preventDefault() {},
            clientX: rect.left,
            clientY: rect.bottom + 4,
          },
          root,
          entry,
          path,
          rowMenuBtn,
        );
      },
    });
    rowMenuBtn.classList.add('file-row-menu-btn');
    rowMenuBtn.setAttribute('aria-label', `Actions for ${entry.name}`);
    row.append(iconWrap, label, detail, rowMenuBtn);
    const consumeLongPressClick = attachFileLongPressContextMenu(row, (event) =>
      openFileContextMenu(event, root, entry, path, row),
    );
    row.onclick = () => {
      if (consumeLongPressClick()) return;
      recordRecentExplorerItem({ path, name: entry.name, directory: Boolean(entry.directory) });
      if (entry.directory) {
        state.activeFilesPane = 'file';
        state.fileBrowserPath = path;
        renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
      } else {
        renderFileEditor(root, path, entry.name).catch((error) => renderPluginError(root, error));
      }
    };
    row.oncontextmenu = (event) => openFileContextMenu(event, root, entry, path, row);
    row.onkeydown = (event) => {
      if (event.key === 'F2') {
        event.preventDefault();
        openFileRenameDialog(root, path, entry.name);
        return;
      }
      if (event.key === 'Delete') {
        event.preventDefault();
        void (async () => {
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
        })();
        return;
      }
      if (event.key !== 'ContextMenu' && !(event.shiftKey && event.key === 'F10')) return;
      event.preventDefault();
      const bounds = row.getBoundingClientRect();
      openFileContextMenu(
        {
          preventDefault() {},
          clientX: bounds.left + Math.min(bounds.width, 120),
          clientY: bounds.top + Math.min(bounds.height, 28),
        },
        root,
        entry,
        path,
        row,
      );
    };
    list.append(row);
  }
  const places = document.createElement('aside');
  places.className = 'file-places';
  places.setAttribute('aria-label', 'File places and tools');
  const paneHost = document.createElement('div');
  paneHost.className = 'file-pane-host';

  const setActivePlace = (targetButton) => {
    for (const candidate of places.querySelectorAll('.file-place')) {
      const isCurrent = candidate === targetButton;
      candidate.classList.toggle('active', isCurrent);
      candidate.setAttribute('aria-current', isCurrent ? 'page' : 'false');
    }
  };

  const pathbar = fileBreadcrumb(root, state.fileBrowserPath);
  pathbar.classList.add('file-pathbar');
  pathbar.hidden = state.activeFilesPane !== 'file';

  const openInlineSection = (paneId, triggerButton, loader) => {
    state.activeFilesPane = paneId;
    setActivePlace(triggerButton);
    heading.hidden = paneId !== 'file';
    pathbar.hidden = paneId !== 'file';
    const sectionRoot = document.createElement('section');
    sectionRoot.className = 'file-inline-section';
    paneHost.replaceChildren(sectionRoot);
    loader(sectionRoot);
    document.querySelector('#main-content')?.scrollTo({ top: 0 });
    paneHost.scrollTo({ top: 0 });
    window.scrollTo({ top: 0 });
  };

  const placesTitle = document.createElement('strong');
  placesTitle.textContent = 'Places';
  places.append(placesTitle);

  const place = (
    label,
    destination,
    iconName = 'folder',
    directory = true,
    fullPath = destination,
    volumeRoot = null,
    volumeLabel = null,
  ) => {
    const button = document.createElement('button');
    button.type = 'button';
    const isActive =
      directory &&
      state.activeFilesPane === 'file' &&
      state.fileBrowserPath === destination &&
      (state.activeVolumeRoot || null) === (volumeRoot || null);
    button.className = `file-place${isActive ? ' active' : ''}`;
    if (isActive) button.setAttribute('aria-current', 'page');
    button.append(icon(iconName), document.createTextNode(label));
    button.onclick = () => {
      state.activeVolumeRoot = volumeRoot || null;
      state.activeVolumeLabel = volumeLabel || null;
      if (directory) {
        state.activeFilesPane = 'file';
        state.fileBrowserPath = destination;
        if (destination)
          recordRecentExplorerItem({ path: destination, name: label, directory: true });
        renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
      } else {
        state.activeFilesPane = 'file';
        state.fileBrowserPath = fullPath.includes('/')
          ? fullPath.slice(0, fullPath.lastIndexOf('/'))
          : '';
        recordRecentExplorerItem({ path: fullPath, name: label, directory: false });
        renderFileBrowser(root, 'file')
          .then(() => renderFileEditor(root, fullPath, label))
          .catch((error) => renderPluginError(root, error));
      }
    };
    button.oncontextmenu = (event) => {
      if (!volumeRoot && !destination) return;
      openContextMenu(
        event,
        [
          {
            label: 'Remove from favorites',
            icon: 'trash',
            danger: true,
            onSelect: () => {
              state.fileFavorites = (
                Array.isArray(state.fileFavorites) ? state.fileFavorites : []
              ).filter(
                (candidate) =>
                  !candidate ||
                  (typeof candidate === 'string' ? candidate : candidate.path) !== destination ||
                  (typeof candidate === 'string' ? null : candidate.volumeRoot || null) !==
                    (volumeRoot || null),
              );
              try {
                localStorage.setItem(
                  fileFavoritesStorageKey(),
                  JSON.stringify(state.fileFavorites),
                );
              } catch {
                // Ignore storage restrictions.
              }
              toast('Removed from favorites');
              renderFileBrowser(root).catch((error) => renderPluginError(root, error));
            },
          },
        ],
        { label, invoker: button },
      );
    };
    places.append(button);
  };
  const homeBtn = document.createElement('button');
  homeBtn.type = 'button';
  homeBtn.className = `file-place${state.activeFilesPane === 'home' ? ' active' : ''}`;
  if (state.activeFilesPane === 'home') homeBtn.setAttribute('aria-current', 'page');
  homeBtn.append(icon('home'), document.createTextNode('Home'));
  homeBtn.onclick = () => {
    state.activeVolumeRoot = null;
    state.activeVolumeLabel = null;
    state.fileBrowserPath = '';
    state.fileBrowserQuery = '';
    state.activeFilesPane = 'home';
    renderFileBrowser(root, 'home').catch((error) => renderPluginError(root, error));
  };
  const isAdmin = state.currentSubject?.roles?.includes('administrator') === true;
  const canAccessManaged = isAdmin || state.visiblePluginIds?.has('files.core') === true;
  places.append(homeBtn);
  if (canAccessManaged) {
    const managedBtn = document.createElement('button');
    managedBtn.type = 'button';
    managedBtn.className = `file-place${state.activeFilesPane === 'file' && !state.activeVolumeRoot ? ' active' : ''}`;
    managedBtn.append(icon('folder'), document.createTextNode('Managed data'));
    managedBtn.onclick = () => {
      state.activeVolumeRoot = null;
      state.activeVolumeLabel = null;
      state.fileBrowserPath = '';
      state.activeFilesPane = 'file';
      renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
    };
    places.append(managedBtn);
  }
  for (const favorite of Array.isArray(state.fileFavorites) ? state.fileFavorites : []) {
    if (!favorite) continue;
    const favPath = typeof favorite === 'string' ? favorite : favorite.path;
    if (typeof favPath !== 'string') continue;
    const favName =
      typeof favorite === 'string'
        ? favPath.split('/').pop() || favPath
        : favorite.name || favPath.split('/').pop() || favPath;
    const isDir = typeof favorite === 'string' ? true : favorite.directory !== false;
    const favVolumeRoot = typeof favorite === 'string' ? null : favorite.volumeRoot || null;
    const favVolumeLabel = typeof favorite === 'string' ? null : favorite.volumeLabel || null;
    place(
      favName,
      favPath,
      isDir ? 'folder' : 'file',
      isDir,
      favPath,
      favVolumeRoot,
      favVolumeLabel,
    );
  }

  if (state.pluginUi.some(([pluginId]) => pluginId === 'files.host')) {
    const system = document.createElement('button');
    system.type = 'button';
    system.className = `file-place${state.activeFilesPane === 'files.host' ? ' active' : ''}`;
    system.append(icon('document'), document.createTextNode('System files'));
    system.onclick = () =>
      openInlineSection(
        'files.host',
        system,
        (host) =>
          void renderPluginWorkspace('files.host', 'System files', host, { embedded: true }),
      );
    places.append(system);
  }

  const hasSectionPlugins = (sectionId) =>
    pluginPages().some(
      ([plugin, item]) =>
        workspaceGroupForPlugin(plugin) === 'files' &&
        pluginSectionForEntry(plugin, item) === sectionId,
    );

  if (state.visiblePluginIds?.has('shares.core')) {
    const netTitle = document.createElement('strong');
    netTitle.textContent = 'Network';
    const sharesBtn = document.createElement('button');
    sharesBtn.type = 'button';
    sharesBtn.className = `file-place${state.activeFilesPane === 'shares' ? ' active' : ''}`;
    sharesBtn.append(icon('users'), document.createTextNode('Shares'));
    sharesBtn.onclick = () =>
      openInlineSection('shares', sharesBtn, (host) =>
        renderPluginCategoryWorkspace('files', 'shares', host),
      );
    places.append(netTitle, sharesBtn);
  }

  const filePlaces = state.pluginUi.filter(([, item]) => item.type === 'file_place');
  const hasStorageSection = hasSectionPlugins('storage');
  {
    const devicesTitle = document.createElement('strong');
    devicesTitle.textContent = 'Devices';
    places.append(devicesTitle);
    const devicesHost = document.createElement('div');
    devicesHost.className = 'file-devices-list';
    places.append(devicesHost);
    if (hasStorageSection) {
      const storageBtn = document.createElement('button');
      storageBtn.type = 'button';
      storageBtn.className = `file-place${state.activeFilesPane === 'storage' ? ' active' : ''}`;
      storageBtn.append(icon('storage'), document.createTextNode('Storage & volumes'));
      storageBtn.onclick = () =>
        openInlineSection('storage', storageBtn, (host) =>
          renderPluginCategoryWorkspace('files', 'storage', host),
        );
      devicesHost.append(storageBtn);
    }
    const openTargetSpace = (target) => {
      const targetPath = target.mount_path || target.mountpoint || target._mp || target.path || '';
      if (targetPath) {
        state.activeVolumeRoot = targetPath;
        state.activeVolumeLabel =
          target.subvolume_name || target.label || target.name || targetPath;
        state.fileBrowserPath = '';
        state.fileBrowserQuery = '';
        state.activeFilesPane = 'file';
        renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
        return;
      }
      openInlineSection(
        `plugin:${target._pluginId || 'storage.core'}`,
        null,
        (host) =>
          void renderPluginWorkspace(
            target._pluginId || 'storage.core',
            target.label || 'Storage',
            host,
            { embedded: true },
          ),
      );
    };

    const loadExplorerHomeData = async () => {
      const mounts = [];
      const folders = [];
      const seenKeys = new Set();
      const spaces = await optionalJson('/api/v1/files/spaces', null);
      if (spaces && Array.isArray(spaces.filesystems)) {
        const devList = Array.isArray(spaces.devices) ? spaces.devices : [];
        const fsList = spaces.filesystems;
        const findDevice = (fs) =>
          devList.find((d) => {
            const src = String(fs.device_source || fs.source || fs.device || '');
            return src && (src.includes(String(d.id || '')) || String(d.id || '') === src);
          });
        for (const fs of fsList) {
          const mp = fs.mountpoint || fs.mount_path || fs.target || '';
          const key = String(mp || fs.id || fs.label || '');
          if (key && seenKeys.has(key)) continue;
          if (key) seenKeys.add(key);
          const dev = findDevice(fs);
          const idText = String(dev?.id || fs.device_source || fs.id || '').toLowerCase();
          const isNvme = idText.includes('nvme');
          const isRot = dev?.rotational === true || String(dev?.rotational).toLowerCase() === 'yes';
          const diskIcon = isNvme ? 'nvme' : dev ? (isRot ? 'hdd' : 'ssd') : 'storage';
          const label = fs.label || fs.description || mp || dev?.model || fs.id || 'Mounted volume';
          mounts.push({
            ...fs,
            label,
            icon: diskIcon,
            _diskId: dev?.id || null,
            _diskSizeBytes: dev?.size_bytes ?? null,
            _pluginId: 'storage.core',
          });
        }
        mounts._devices = devList;
        if (Array.isArray(spaces.folders)) {
          folders.push(...spaces.folders);
        }
        mounts._folders = folders;
      } else if (isAdmin) {
        for (const [pluginId, contribution] of filePlaces) {
          const result = await optionalJson(
            `/api/v1/plugins/${encodeURIComponent(pluginId)}/operations/${encodeURIComponent(contribution.operation)}`,
            null,
            {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: '{}',
            },
          );
          const entries = Array.isArray(result)
            ? result
            : result?.mounts || result?.volumes || result?.places || result?.items || [];
          if (Array.isArray(entries) && entries.length) {
            for (const entry of entries) {
              const key = String(
                entry.mount_path || entry.mountpoint || entry.id || entry.label || '',
              );
              if (key) seenKeys.add(key);
              mounts.push({ ...entry, _pluginId: pluginId, icon: contribution.icon || 'storage' });
            }
          }
        }
        if (state.visiblePluginIds?.has('storage.core')) {
          const [fsResult, devResult] = await Promise.all([
            optionalJson('/api/v1/plugins/storage.core/operations/list_filesystems', [], {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: '{}',
            }),
            optionalJson('/api/v1/plugins/storage.core/operations/list', [], {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: '{}',
            }),
          ]);
          const fsList = Array.isArray(fsResult) ? fsResult : [];
          const devList = Array.isArray(devResult) ? devResult : [];
          const pseudoFs = new Set([
            'proc',
            'sysfs',
            'devtmpfs',
            'devpts',
            'tmpfs',
            'cgroup',
            'cgroup2',
            'pstore',
            'bpf',
            'tracefs',
            'debugfs',
            'securityfs',
            'configfs',
            'fusectl',
            'mqueue',
            'hugetlbfs',
            'efivarfs',
            'autofs',
            'ramfs',
            'rpc_pipefs',
            'nsfs',
            'overlay',
          ]);
          const isRealMount = (fs) => {
            const mp = String(fs.mountpoint || fs.mount_path || fs.target || '');
            const fstype = String(fs.filesystem || fs.filesystem_type || '').toLowerCase();
            if (fs.managed_workloads === true) return true;
            if (pseudoFs.has(fstype)) return false;
            if (
              mp === '/dev' ||
              mp.startsWith('/dev/') ||
              mp === '/proc' ||
              mp.startsWith('/proc/') ||
              mp === '/sys' ||
              mp.startsWith('/sys/') ||
              mp === '/run' ||
              mp.startsWith('/run/') ||
              mp === '/misc' ||
              mp === '/net'
            ) {
              return false;
            }
            return Boolean(mp);
          };
          const findDevice = (fs) =>
            devList.find((d) => {
              const src = String(fs.device_source || fs.source || fs.device || '');
              return src && (src.includes(String(d.id || '')) || String(d.id || '') === src);
            });
          for (const fs of fsList.filter(isRealMount)) {
            const mp = fs.mountpoint || fs.mount_path || fs.target || '';
            const key = String(mp || fs.id || fs.label || '');
            if (key && seenKeys.has(key)) continue;
            if (key) seenKeys.add(key);
            const dev = findDevice(fs);
            const idText = String(dev?.id || fs.device_source || fs.id || '').toLowerCase();
            const isNvme = idText.includes('nvme');
            const isRot =
              dev?.rotational === true || String(dev?.rotational).toLowerCase() === 'yes';
            const diskIcon = isNvme ? 'nvme' : dev ? (isRot ? 'hdd' : 'ssd') : 'storage';
            const label =
              fs.label || fs.description || mp || dev?.model || fs.id || 'Mounted volume';
            mounts.push({
              ...fs,
              label,
              icon: diskIcon,
              _diskId: dev?.id || null,
              _diskSizeBytes: dev?.size_bytes ?? null,
              _pluginId: 'storage.core',
            });
          }
          mounts._devices = devList;
        }
      }
      const volumeTree = buildVolumeSubvolTree(mounts, mounts._devices || []);
      const sharedFolders = Array.isArray(mounts._folders) ? mounts._folders : [];
      for (const entry of volumeTree) {
        const node = createSidebarDeviceTreeNode(entry, {
          onOpen: (target) => openTargetSpace(target),
          onProperties: (target) =>
            openVolumePropertiesDialog(target, {
              onBackup: () =>
                openInlineSection('backup', null, (host) =>
                  renderPluginCategoryWorkspace('files', 'backup', host),
                ),
            }),
          onBackup: () =>
            openInlineSection('backup', null, (host) =>
              renderPluginCategoryWorkspace('files', 'backup', host),
            ),
          onStorage: () =>
            openInlineSection('storage', null, (host) =>
              renderPluginCategoryWorkspace('files', 'storage', host),
            ),
          onShares: () =>
            openInlineSection('shares', null, (host) =>
              renderPluginCategoryWorkspace('files', 'shares', host),
            ),
        });
        devicesHost.append(node);
      }
      for (const folder of sharedFolders) {
        const node = createSidebarDeviceTreeNode(
          {
            ...folder,
            id: folder.path,
            label: folder.name,
            mount_path: folder.path,
            icon: 'folder',
            isFolder: true,
          },
          {
            onOpen: (target) => openTargetSpace(target),
            onProperties: (target) =>
              openVolumePropertiesDialog(target, {
                onBackup: () =>
                  openInlineSection('backup', null, (host) =>
                    renderPluginCategoryWorkspace('files', 'backup', host),
                  ),
              }),
          },
        );
        devicesHost.append(node);
      }
      if (!mounts.length && filePlaces.length) {
        for (const [pluginId, contribution] of filePlaces) {
          const node = createSidebarDeviceTreeNode(
            { id: pluginId, label: contribution.title, icon: contribution.icon || 'storage' },
            {
              onOpen: () =>
                openInlineSection(
                  `plugin:${pluginId}`,
                  null,
                  (host) =>
                    void renderPluginWorkspace(pluginId, contribution.title || pluginId, host, {
                      embedded: true,
                    }),
                ),
              onProperties: () =>
                openVolumePropertiesDialog(
                  { id: pluginId, label: contribution.title },
                  {
                    onBackup: () =>
                      openInlineSection('backup', null, (host) =>
                        renderPluginCategoryWorkspace('files', 'backup', host),
                      ),
                  },
                ),
              onBackup: () =>
                openInlineSection('backup', null, (host) =>
                  renderPluginCategoryWorkspace('files', 'backup', host),
                ),
              onStorage: () =>
                openInlineSection('storage', null, (host) =>
                  renderPluginCategoryWorkspace('files', 'storage', host),
                ),
              onShares: () =>
                openInlineSection('shares', null, (host) =>
                  renderPluginCategoryWorkspace('files', 'shares', host),
                ),
            },
          );
          devicesHost.append(node);
        }
      }
      if (state.activeFilesPane === 'home') {
        pathbar.hidden = true;
        const shares = state.visiblePluginIds?.has('shares.core')
          ? await optionalJson('/api/v1/plugins/shares.core/operations/list', [], {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: '{}',
            })
          : [];
        renderExplorerHome(paneHost, {
          mounts,
          volumeTree,
          folders: sharedFolders,
          isAdmin,
          canAccessManaged,
          shares: Array.isArray(shares) ? shares : shares?.shares || [],
          favorites: state.fileFavorites || [],
          recent: getRecentExplorerItems(),
          onOpenManagedRoot: () => {
            state.activeVolumeRoot = null;
            state.activeVolumeLabel = null;
            state.activeFilesPane = 'file';
            state.fileBrowserPath = '';
            renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
          },
          onOpenFavorite: (fav) => {
            if (!fav || typeof fav.path !== 'string') return;
            state.activeVolumeRoot = fav.volumeRoot || null;
            state.activeVolumeLabel = fav.volumeLabel || null;
            if (fav.directory) {
              state.activeFilesPane = 'file';
              state.fileBrowserPath = fav.path;
              renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
            } else {
              state.activeFilesPane = 'file';
              state.fileBrowserPath = fav.path.includes('/')
                ? fav.path.slice(0, fav.path.lastIndexOf('/'))
                : '';
              renderFileBrowser(root, 'file')
                .then(() => renderFileEditor(root, fav.path, fav.name))
                .catch((error) => renderPluginError(root, error));
            }
          },
          onOpenRecent: (item) => {
            if (!item || typeof item.path !== 'string') return;
            state.activeVolumeRoot = item.volumeRoot || null;
            state.activeVolumeLabel = item.volumeLabel || null;
            if (item.directory) {
              state.activeFilesPane = 'file';
              state.fileBrowserPath = item.path;
              renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
            } else {
              state.activeFilesPane = 'file';
              state.fileBrowserPath = item.path.includes('/')
                ? item.path.slice(0, item.path.lastIndexOf('/'))
                : '';
              renderFileBrowser(root, 'file')
                .then(() => renderFileEditor(root, item.path, item.name))
                .catch((error) => renderPluginError(root, error));
            }
          },
          onOpenVolume: (volume) => openTargetSpace(volume),
          onOpenVolumeProperties: (volume) =>
            openVolumePropertiesDialog(volume, {
              onBackup: () =>
                openInlineSection('backup', null, (host) =>
                  renderPluginCategoryWorkspace('files', 'backup', host),
                ),
            }),
          onOpenShare: () =>
            openInlineSection('shares', null, (host) =>
              renderPluginCategoryWorkspace('files', 'shares', host),
            ),
          onOpenBackup: () =>
            openInlineSection('backup', null, (host) =>
              renderPluginCategoryWorkspace('files', 'backup', host),
            ),
          onOpenStorage: () =>
            openInlineSection('storage', null, (host) =>
              renderPluginCategoryWorkspace('files', 'storage', host),
            ),
          onRefresh: () =>
            renderFileBrowser(root, 'home').catch((error) => renderPluginError(root, error)),
        });
      }
    };
    void loadExplorerHomeData();
  }

  const hasBackup = hasSectionPlugins('backup');
  const hasSync = hasSectionPlugins('sync');
  if (hasBackup || hasSync) {
    const toolsTitle = document.createElement('strong');
    toolsTitle.textContent = 'Tools';
    places.append(toolsTitle);
    for (const [id, title, iconName, enabled] of [
      ['backup', 'Backup', 'archive', hasBackup],
      ['sync', 'Synchronization', 'sync', hasSync],
    ]) {
      if (!enabled) continue;
      const toolBtn = document.createElement('button');
      toolBtn.type = 'button';
      toolBtn.className = `file-place${state.activeFilesPane === id ? ' active' : ''}`;
      toolBtn.append(icon(iconName), document.createTextNode(title));
      toolBtn.onclick = () =>
        openInlineSection(id, toolBtn, (host) => renderPluginCategoryWorkspace('files', id, host));
      places.append(toolBtn);
    }
  }

  if (state.activeFilesPane === 'home') {
    heading.hidden = true;
    pathbar.hidden = true;
    if (!filePlaces.length && !hasStorageSection) {
      renderExplorerHome(paneHost, {
        mounts: [],
        folders: [],
        isAdmin,
        canAccessManaged,
        shares: [],
        favorites: state.fileFavorites || [],
        recent: getRecentExplorerItems(),
        onOpenManagedRoot: () => {
          state.activeVolumeRoot = null;
          state.activeVolumeLabel = null;
          state.activeFilesPane = 'file';
          state.fileBrowserPath = '';
          renderFileBrowser(root, 'file').catch((error) => renderPluginError(root, error));
        },
        onOpenBackup: () =>
          openInlineSection('backup', null, (host) =>
            renderPluginCategoryWorkspace('files', 'backup', host),
          ),
      });
    }
  } else if (state.activeFilesPane === 'file') {
    heading.hidden = false;
    paneHost.append(list);
  } else if (state.activeFilesPane === 'files.host') {
    heading.hidden = true;
    void renderPluginWorkspace('files.host', 'System files', paneHost, { embedded: true });
  } else {
    heading.hidden = true;
    renderPluginCategoryWorkspace('files', state.activeFilesPane, paneHost);
  }
  workspace.append(places, paneHost);
  const fileOpener = document.createElement('section');
  fileOpener.id = 'file-editor';
  fileOpener.className = 'file-editor';
  fileOpener.setAttribute('aria-live', 'polite');
  shell.append(pathbar, workspace, fileOpener);
  root.append(shell);
}
