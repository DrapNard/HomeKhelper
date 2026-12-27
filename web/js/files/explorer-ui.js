import { contextMenuKit } from '../core/context-menu-kit.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes } from './core.js';

function recentStorageKey() {
  const subject = state.currentSubject?.username || 'anonymous';
  return `homekhelper.file-recent:${subject}`;
}

export function getRecentExplorerItems() {
  try {
    const parsed = JSON.parse(localStorage.getItem(recentStorageKey()) || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function recordRecentExplorerItem(entry) {
  if (!entry?.path) return;
  const volRoot = entry.volumeRoot || state.activeVolumeRoot || null;
  const volLabel = entry.volumeLabel || state.activeVolumeLabel || null;
  const current = getRecentExplorerItems().filter(
    (item) => item.path !== entry.path || (item.volumeRoot || null) !== volRoot,
  );
  const next = [
    {
      path: entry.path,
      name: entry.name || entry.path.split('/').pop() || entry.path,
      directory: Boolean(entry.directory),
      volumeRoot: volRoot,
      volumeLabel: volLabel,
      visited_at: Date.now(),
    },
    ...current,
  ].slice(0, 12);
  localStorage.setItem(recentStorageKey(), JSON.stringify(next));
}

export function computeVolumeUsage(entry) {
  const total = Number(entry.total_bytes ?? entry.size_bytes ?? entry.capacity_bytes ?? 0);
  const usedRaw = entry.used_bytes;
  const freeRaw = entry.free_bytes ?? entry.available_bytes;
  const used = Number.isFinite(Number(usedRaw))
    ? Number(usedRaw)
    : total > 0 && Number.isFinite(Number(freeRaw))
      ? Math.max(0, total - Number(freeRaw))
      : 0;
  const free = Number.isFinite(Number(freeRaw))
    ? Number(freeRaw)
    : total > 0
      ? Math.max(0, total - used)
      : 0;
  const ratio = total > 0 ? Math.min(1, Math.max(0, used / total)) : null;
  return { total, used, free, ratio };
}

/**
 * Group physical disks + mounted volumes and nested subvolumes into a Windows/Dolphin tree.
 */
export function buildVolumeSubvolTree(mounts = [], devices = []) {
  const normalized = mounts.map((entry) => ({
    ...entry,
    _mp: String(entry.mountpoint || entry.mount_path || entry.target || ''),
    _subvols: Array.isArray(entry.subvolumes) ? [...entry.subvolumes] : [],
  }));
  const roots = [];
  const assigned = new Set();

  for (const dev of devices) {
    const devId = String(dev.id || '');
    if (!devId) continue;
    const idLower = devId.toLowerCase();
    const isNvme = idLower.includes('nvme');
    const isRot = dev.rotational === true || String(dev.rotational).toLowerCase() === 'yes';
    const diskIcon = isNvme ? 'nvme' : isRot ? 'hdd' : 'ssd';
    const matching = normalized.filter((m) => {
      const src = String(m.device_source || m.source || m.device || '');
      return m._diskId === devId || (src && src.includes(devId));
    });
    for (const m of matching) assigned.add(m);
    const rankedMatching = [...matching].sort((a, b) => {
      if (a._mp === '/' && b._mp !== '/') return -1;
      if (b._mp === '/' && a._mp !== '/') return 1;
      return (
        Number(b.total_bytes || b.size_bytes || 0) - Number(a.total_bytes || a.size_bytes || 0)
      );
    });
    const primaryLabel =
      rankedMatching.find((m) => m.label && !String(m.label).startsWith('/'))?.label ||
      dev.label ||
      dev.model ||
      `${isNvme ? 'NVMe SSD' : isRot ? 'HDD' : 'SSD'} (${devId})`;
    if (matching.length === 1) {
      const single = matching[0];
      const singleLabel =
        single.subvolume_name ||
        (single.label && !String(single.label).startsWith('/') ? single.label : null) ||
        primaryLabel;
      roots.push({
        ...single,
        id: devId,
        label: singleLabel,
        icon: diskIcon,
        mount_path: single.mount_path || single.mountpoint || single._mp,
        total_bytes: single.total_bytes ?? dev.size_bytes ?? 0,
        used_bytes: single.used_bytes,
        free_bytes: single.free_bytes ?? single.available_bytes,
        _pluginId: single._pluginId || 'storage.core',
        _subvols: [],
      });
      continue;
    }

    const quotaSubvols = matching.filter((m) => Number(m.quota_bytes) > 0);
    const usageSource = rankedMatching.find((m) => Number(m.total_bytes || m.size_bytes) > 0);
    const diskTotal =
      quotaSubvols.length > 0
        ? quotaSubvols.reduce((acc, m) => acc + Number(m.total_bytes || m.quota_bytes || 0), 0)
        : (usageSource?.total_bytes ?? dev.size_bytes ?? 0);
    const diskUsed =
      quotaSubvols.length > 0
        ? quotaSubvols.reduce((acc, m) => acc + Number(m.used_bytes || 0), 0)
        : usageSource?.used_bytes;
    const diskFree =
      quotaSubvols.length > 0
        ? quotaSubvols.reduce((acc, m) => acc + Number(m.free_bytes || 0), 0)
        : (usageSource?.free_bytes ?? usageSource?.available_bytes);

    roots.push({
      id: devId,
      label: primaryLabel,
      icon: diskIcon,
      total_bytes: diskTotal,
      used_bytes: diskUsed,
      free_bytes: diskFree,
      _pluginId: 'storage.core',
      _subvols: matching.map((m) => ({
        ...m,
        label:
          m.subvolume_name ||
          m.label ||
          (m._mp ? m._mp.split('/').filter(Boolean).pop() || '/' : m.id),
      })),
    });
  }

  const remaining = normalized.filter((m) => !assigned.has(m));
  const sorted = [...remaining].sort((a, b) => a._mp.length - b._mp.length);
  for (const item of sorted) {
    const parent =
      item._mp && item._mp !== '/'
        ? roots.find(
            (candidate) =>
              candidate._mp &&
              candidate._mp !== '/' &&
              item._mp !== candidate._mp &&
              item._mp.startsWith(`${candidate._mp}/`),
          )
        : null;
    if (parent) parent._subvols.push(item);
    else roots.push(item);
  }
  return roots;
}

export function openVolumePropertiesDialog(volume, { onBackup } = {}) {
  document.querySelector('#volume-properties-dialog')?.remove();
  const label = String(
    volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume',
  );
  const { total, used, free, ratio } = computeVolumeUsage(volume);
  const dialog = document.createElement('dialog');
  dialog.id = 'volume-properties-dialog';
  dialog.className = 'ui-dialog';
  dialog.setAttribute('aria-label', `Properties · ${label}`);

  const card = document.createElement('div');
  card.className = 'manager-form';

  const head = document.createElement('div');
  head.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = label;
  const close = ui.button('Close', { variant: 'ghost', onClick: () => dialog.close() });
  head.append(title, close);

  const meta = document.createElement('p');
  meta.className = 'workspace-intro';
  const parts = [
    volume.mountpoint || volume.mount_path
      ? `Mount: ${volume.mountpoint || volume.mount_path}`
      : null,
    volume.filesystem ? `FS: ${volume.filesystem}` : null,
    volume.device_source || volume.device
      ? `Device: ${volume.device_source || volume.device}`
      : null,
  ].filter(Boolean);
  meta.textContent = parts.length ? parts.join(' · ') : 'Managed storage volume';

  card.append(head, meta);

  if (ratio !== null) {
    const meter = document.createElement('div');
    meter.className = 'explorer-volume-meter';
    const fill = document.createElement('span');
    fill.className = `file-device-meter-fill${ratio >= 0.85 ? ' is-critical' : ''}`;
    fill.style.width = `${Math.round(ratio * 100)}%`;
    meter.append(fill);
    const usage = document.createElement('p');
    usage.className = 'hint';
    usage.textContent = `${displayBytes(free)} free of ${displayBytes(total)} (${displayBytes(used)} used · ${Math.round(ratio * 100)}%)`;
    card.append(meter, usage);
  }

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  if (onBackup) {
    actions.append(
      ui.button('Backup this volume', {
        variant: 'secondary',
        icon: 'archive',
        onClick: () => {
          dialog.close();
          onBackup(volume);
        },
      }),
    );
  }
  actions.append(ui.button('Done', { variant: 'primary', onClick: () => dialog.close() }));
  card.append(actions);

  dialog.append(card);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  document.body.append(dialog);
  dialog.showModal();
}

export function openVolumeContextMenu(
  event,
  volume,
  { onOpen, onProperties, onBackup, onStorage, onShares } = {},
) {
  const label = volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume';
  contextMenuKit.open(
    event,
    [
      { label: 'Open', icon: 'storage', onSelect: () => onOpen?.(volume) },
      { separator: true },
      {
        label: 'Give access to',
        icon: 'users',
        children: [
          { label: 'Manage shares…', icon: 'users', onSelect: () => onShares?.(volume) },
          { label: 'Storage & permissions…', icon: 'shield', onSelect: () => onStorage?.(volume) },
        ],
      },
      {
        label: 'Backup & restore',
        icon: 'archive',
        children: [
          { label: 'Backup volume…', icon: 'archive', onSelect: () => onBackup?.(volume) },
          { label: 'Storage & subvolumes…', icon: 'storage', onSelect: () => onStorage?.(volume) },
        ],
      },
      { separator: true },
      { label: 'Properties', icon: 'info', onSelect: () => onProperties?.(volume) },
    ],
    { label: `Actions for ${label}`, invoker: event?.currentTarget || null },
  );
}

export function createSidebarDeviceTreeNode(
  volume,
  { onOpen, onProperties, onBackup, onStorage, onShares } = {},
) {
  const label = String(
    volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume',
  );
  const { total, free, ratio } = computeVolumeUsage(volume);
  const subvols = Array.isArray(volume._subvols) ? volume._subvols : [];

  const makeButton = (item, isSub = false) => {
    const itemLabel = String(
      (isSub ? item.subvolume_name || item.label : item.label) ||
        item.name ||
        item.id ||
        item.mount_path ||
        item.mountpoint ||
        'Subvolume',
    );
    const mountPath = item.mount_path || item.mountpoint || item._mp || '';
    const usage = computeVolumeUsage(item);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `file-place file-place--device${isSub ? ' file-place--subvol' : ''}`;
    const tipBase = isSub && mountPath ? mountPath : itemLabel;
    btn.title =
      usage.total > 0
        ? `${tipBase} · ${displayBytes(usage.free)} free of ${displayBytes(usage.total)}`
        : tipBase;
    const top = document.createElement('span');
    top.className = 'file-place-device-row';
    const labelNode = document.createElement('span');
    labelNode.className = 'file-place-device-label';
    labelNode.textContent = itemLabel;
    top.append(icon(isSub ? 'folder' : item.icon || 'storage'), labelNode);
    const showUsage =
      (!isSub && !item.isFolder && usage.ratio !== null) ||
      (Number(item.quota_bytes) > 0 && usage.ratio !== null);
    if (showUsage) {
      const pct = document.createElement('small');
      pct.className = 'file-place-device-pct';
      pct.textContent = `${Math.round(usage.ratio * 100)}%`;
      top.append(pct);
    }
    btn.append(top);
    if (showUsage) {
      const bar = document.createElement('span');
      bar.className = 'file-device-meter';
      const fill = document.createElement('span');
      fill.className = `file-device-meter-fill${usage.ratio >= 0.85 ? ' is-critical' : ''}`;
      fill.style.width = `${Math.round(usage.ratio * 100)}%`;
      bar.append(fill);
      btn.append(bar);
    }
    btn.onclick = () => onOpen?.(item);
    btn.oncontextmenu = (event) =>
      openVolumeContextMenu(event, item, { onOpen, onProperties, onBackup, onStorage, onShares });
    return btn;
  };

  if (!subvols.length) return makeButton(volume, false);

  const details = document.createElement('details');
  details.className = 'explorer-tree-branch';
  details.open = false;
  const summary = document.createElement('summary');
  summary.className = 'explorer-tree-summary';
  const chevron = document.createElement('span');
  chevron.className = 'explorer-tree-chevron';
  chevron.setAttribute('aria-hidden', 'true');
  chevron.textContent = '▸';
  const parentBtn = makeButton(
    { ...volume, label, total_bytes: total, free_bytes: free, ratio },
    false,
  );
  summary.append(chevron, parentBtn);
  const children = document.createElement('div');
  children.className = 'explorer-tree-children';
  for (const sub of subvols) {
    children.append(makeButton(sub, true));
  }
  details.append(summary, children);
  return details;
}

export function renderExplorerHome(
  paneHost,
  {
    mounts = [],
    volumeTree = null,
    folders = [],
    isAdmin = true,
    canAccessManaged = true,
    shares = [],
    favorites = [],
    recent = [],
    onOpenManagedRoot,
    onOpenFavorite,
    onOpenRecent,
    onOpenVolume,
    onOpenShare,
    onOpenBackup,
    onOpenStorage,
    onOpenVolumeProperties,
    onRefresh,
  },
) {
  paneHost.replaceChildren();
  const home = document.createElement('div');
  home.className = 'explorer-home win-explorer-home';

  // Windows Explorer Ribbon + Address/Search Bar
  const ribbon = document.createElement('div');
  ribbon.className = 'explorer-ribbon';
  const ribbonActions = document.createElement('div');
  ribbonActions.className = 'explorer-ribbon-actions';
  ribbonActions.append(
    ui.button('Open Managed data', {
      variant: 'secondary',
      size: 'small',
      icon: 'folder',
      onClick: () => onOpenManagedRoot?.(),
    }),
    ui.button('Storage & subvolumes', {
      variant: 'ghost',
      size: 'small',
      icon: 'storage',
      onClick: () => onOpenStorage?.(),
    }),
    ui.button('Backup', {
      variant: 'ghost',
      size: 'small',
      icon: 'archive',
      onClick: () => onOpenBackup?.({ id: 'managed', label: 'Managed data' }),
    }),
    ui.button('Refresh', {
      variant: 'ghost',
      size: 'small',
      icon: 'refresh',
      onClick: () => onRefresh?.(),
    }),
  );

  const disks = Array.isArray(volumeTree)
    ? volumeTree
    : buildVolumeSubvolTree(mounts, mounts._devices || []);
  let selectedDisk = null;

  const addressBar = document.createElement('div');
  addressBar.className = 'explorer-address-bar';
  const crumb = document.createElement('div');
  crumb.className = 'explorer-address-crumb';
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'ui-field-control explorer-address-search';
  searchInput.placeholder = 'Search This PC…';
  searchInput.setAttribute('aria-label', 'Search This PC');
  addressBar.append(crumb, searchInput);
  ribbon.append(ribbonActions, addressBar);
  home.append(ribbon);

  // 1. Collapsible "Devices and drives" (Windows Explorer style)
  const drivesGroup = document.createElement('details');
  drivesGroup.className = 'explorer-group';
  drivesGroup.open = true;
  const drivesSummary = document.createElement('summary');
  const volumeGrid = document.createElement('section');
  volumeGrid.className = 'explorer-volume-grid';
  drivesGroup.append(drivesSummary, volumeGrid);

  const makeDriveTile = (drive, { isManaged = false, isSubvol = false } = {}) => {
    const label = isManaged
      ? 'Managed data'
      : String(
          (isSubvol ? drive.subvolume_name || drive.label : drive.label) ||
            drive.id ||
            drive.mount_path ||
            drive.mountpoint ||
            'Volume',
        );
    const mountPath = drive.mount_path || drive.mountpoint || drive._mp || '';
    const { total, free, ratio } = computeVolumeUsage(drive);
    const tile = document.createElement('article');
    tile.className = 'ui-card ui-card--interactive explorer-drive-tile';
    tile.tabIndex = 0;
    tile.title = isSubvol && mountPath ? mountPath : label;
    tile.dataset.searchText = `${label} ${mountPath} ${drive.filesystem || ''}`.toLowerCase();

    const iconBox = document.createElement('div');
    iconBox.className = 'explorer-drive-icon';
    iconBox.append(icon(isManaged ? 'folder' : isSubvol ? 'folder' : drive.icon || 'storage'));

    const info = document.createElement('div');
    info.className = 'explorer-drive-info';
    const name = document.createElement('strong');
    name.textContent = label;
    info.append(name);

    if (ratio !== null && (!drive.isFolder || Number(drive.quota_bytes) > 0)) {
      const meter = document.createElement('div');
      meter.className = 'explorer-volume-meter';
      const fill = document.createElement('span');
      fill.className = `file-device-meter-fill${ratio >= 0.85 ? ' is-critical' : ''}`;
      fill.style.width = `${Math.round(ratio * 100)}%`;
      meter.append(fill);
      const detail = document.createElement('div');
      detail.className = 'hint';
      detail.textContent = `${displayBytes(free)} free of ${displayBytes(total)}`;
      info.append(meter, detail);
    } else {
      const detail = document.createElement('div');
      detail.className = 'hint';
      detail.textContent = isManaged
        ? 'HomeKhelper primary file store'
        : drive.isFolder
          ? mountPath || 'Shared folder'
          : drive.filesystem || mountPath || 'Mounted volume';
      info.append(detail);
    }

    tile.append(iconBox, info);
    tile.onclick = () => {
      if (isManaged) {
        onOpenManagedRoot?.();
        return;
      }
      if (!isSubvol && Array.isArray(drive._subvols) && drive._subvols.length) {
        selectedDisk = drive;
        renderDrivesSection();
        return;
      }
      onOpenVolume?.(drive);
    };
    tile.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        tile.click();
      }
    };
    tile.oncontextmenu = (event) =>
      openVolumeContextMenu(
        event,
        isManaged ? { id: 'managed', label: 'Managed data', mountpoint: '/' } : drive,
        {
          onOpen: () => tile.click(),
          onProperties: () =>
            onOpenVolumeProperties?.(isManaged ? { id: 'managed', label: 'Managed data' } : drive),
          onBackup: () =>
            onOpenBackup?.(
              isManaged ? { id: 'managed', label: 'Managed data', mountpoint: '/' } : drive,
            ),
          onStorage: () => onOpenStorage?.(),
          onShares: () => onOpenShare?.(),
        },
      );
    return tile;
  };

  const renderDrivesSection = () => {
    crumb.replaceChildren(icon('server'));
    volumeGrid.replaceChildren();
    if (!selectedDisk) {
      crumb.append(document.createTextNode('This PC'));
      const totalItems = (isAdmin || canAccessManaged ? 1 : 0) + disks.length + folders.length;
      drivesSummary.textContent = `Devices and drives (${totalItems})`;
      if (!isAdmin && !canAccessManaged && !disks.length && !folders.length) {
        const restricted = document.createElement('p');
        restricted.className = 'empty-state';
        restricted.textContent =
          'File and disk access is restricted to system administrators by default. Ask an administrator to grant an ACL rule for a volume or folder.';
        volumeGrid.append(restricted);
        return;
      }
      if (isAdmin || canAccessManaged) {
        volumeGrid.append(makeDriveTile({}, { isManaged: true }));
      }
      for (const disk of disks) volumeGrid.append(makeDriveTile(disk));
      for (const folder of folders) {
        volumeGrid.append(
          makeDriveTile({
            ...folder,
            label: folder.name,
            mount_path: folder.path,
            icon: 'folder',
            isFolder: true,
          }),
        );
      }
      return;
    }
    const backBtn = ui.button('This PC', {
      variant: 'ghost',
      size: 'small',
      onClick: () => {
        selectedDisk = null;
        renderDrivesSection();
      },
    });
    const diskLabel = String(selectedDisk.label || selectedDisk.id || 'Disk');
    crumb.append(backBtn, document.createTextNode(` › ${diskLabel}`));
    const subvols = Array.isArray(selectedDisk._subvols) ? selectedDisk._subvols : [];
    drivesSummary.textContent = `${diskLabel} · Subvolumes (${subvols.length})`;
    for (const sub of subvols) volumeGrid.append(makeDriveTile(sub, { isSubvol: true }));
  };

  renderDrivesSection();
  home.append(drivesGroup);

  // 2. Network locations (Shares)
  if (shares.length) {
    const netGroup = document.createElement('details');
    netGroup.className = 'explorer-group';
    netGroup.open = true;
    const netSummary = document.createElement('summary');
    netSummary.textContent = `Network locations (${shares.length})`;
    netGroup.append(netSummary);

    const sharesGrid = document.createElement('section');
    sharesGrid.className = 'explorer-volume-grid';
    for (const share of shares) {
      const tile = document.createElement('article');
      tile.className = 'ui-card ui-card--interactive explorer-drive-tile';
      tile.tabIndex = 0;
      tile.dataset.searchText = `${share.name || share.id} ${share.path || ''}`.toLowerCase();
      const iconBox = document.createElement('div');
      iconBox.className = 'explorer-drive-icon';
      iconBox.append(icon('network'));
      const info = document.createElement('div');
      info.className = 'explorer-drive-info';
      const title = document.createElement('strong');
      title.textContent = share.name || share.id;
      const meta = document.createElement('div');
      meta.className = 'hint';
      meta.textContent = `${share.protocol || 'Share'} · ${share.path || '/'}`;
      info.append(title, meta);
      tile.append(iconBox, info);
      tile.onclick = () => onOpenShare?.(share);
      tile.oncontextmenu = (event) =>
        contextMenuKit.open(
          event,
          [
            { label: 'Open Shares', icon: 'users', onSelect: () => onOpenShare?.(share) },
            { label: 'Backup share…', icon: 'archive', onSelect: () => onOpenBackup?.(share) },
          ],
          { label: `Actions for ${share.name || share.id}` },
        );
      sharesGrid.append(tile);
    }
    netGroup.append(sharesGrid);
    home.append(netGroup);
  }

  // 3. Quick access (Favorites + Recent)
  if (favorites.length || recent.length) {
    const quickGroup = document.createElement('details');
    quickGroup.className = 'explorer-group';
    quickGroup.open = true;
    const quickSummary = document.createElement('summary');
    quickSummary.textContent = 'Quick access';
    quickGroup.append(quickSummary);

    const quickGrid = document.createElement('section');
    quickGrid.className = 'explorer-quick-grid';
    for (const fav of favorites) {
      const favPath = typeof fav === 'string' ? fav : fav.path;
      const favName = typeof fav === 'string' ? fav.split('/').pop() || fav : fav.name;
      const isDir = typeof fav === 'string' ? true : fav.directory !== false;
      const card = ui.card([], { className: 'explorer-quick-card', interactive: true });
      card.dataset.searchText = `${favName} ${favPath}`.toLowerCase();
      const row = document.createElement('div');
      row.className = 'explorer-volume-top';
      row.append(icon(isDir ? 'folder' : 'file'), document.createTextNode(favName));
      const meta = document.createElement('span');
      meta.className = 'hint';
      meta.textContent = `Pinned · /${favPath}`;
      card.append(row, meta);
      card.onclick = () => onOpenFavorite?.({ path: favPath, name: favName, directory: isDir });
      quickGrid.append(card);
    }
    for (const item of recent.slice(0, 6)) {
      const card = ui.card([], { className: 'explorer-quick-card', interactive: true });
      card.dataset.searchText = `${item.name} ${item.path}`.toLowerCase();
      const row = document.createElement('div');
      row.className = 'explorer-volume-top';
      row.append(icon(item.directory ? 'folder' : 'file'), document.createTextNode(item.name));
      const meta = document.createElement('span');
      meta.className = 'hint';
      meta.textContent = `Recent · /${item.path}`;
      card.append(row, meta);
      card.onclick = () => onOpenRecent?.(item);
      quickGrid.append(card);
    }
    quickGroup.append(quickGrid);
    home.append(quickGroup);
  }

  searchInput.oninput = () => {
    const q = searchInput.value.trim().toLowerCase();
    for (const el of home.querySelectorAll('[data-search-text]')) {
      el.hidden = Boolean(q && !el.dataset.searchText.includes(q));
    }
  };

  paneHost.append(home);
}
