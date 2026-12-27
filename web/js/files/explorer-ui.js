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
  const current = getRecentExplorerItems().filter((item) => item.path !== entry.path);
  const next = [
    {
      path: entry.path,
      name: entry.name || entry.path.split('/').pop() || entry.path,
      directory: Boolean(entry.directory),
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

export function openVolumeContextMenu(event, volume, { onOpen, onProperties, onBackup } = {}) {
  const label = volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume';
  contextMenuKit.open(
    event,
    [
      { label: 'Open volume', icon: 'storage', onSelect: () => onOpen?.(volume) },
      { label: 'Properties', icon: 'info', onSelect: () => onProperties?.(volume) },
      { separator: true },
      { label: 'Backup volume…', icon: 'archive', onSelect: () => onBackup?.(volume) },
    ],
    { label: `Actions for ${label}`, invoker: event?.currentTarget || null },
  );
}

export function createSidebarDeviceButton(volume, { onOpen, onProperties, onBackup } = {}) {
  const label = String(
    volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume',
  );
  const { total, free, ratio } = computeVolumeUsage(volume);
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'file-place file-place--device';
  button.title =
    total > 0 ? `${label} · ${displayBytes(free)} free of ${displayBytes(total)}` : label;

  const top = document.createElement('span');
  top.className = 'file-place-device-row';
  top.append(icon(volume.icon || 'storage'), document.createTextNode(label));
  button.append(top);

  if (ratio !== null) {
    const bar = document.createElement('span');
    bar.className = 'file-device-meter';
    const fill = document.createElement('span');
    fill.className = `file-device-meter-fill${ratio >= 0.85 ? ' is-critical' : ''}`;
    fill.style.width = `${Math.round(ratio * 100)}%`;
    bar.append(fill);
    button.append(bar);
  }

  button.onclick = () => onOpen?.(volume);
  button.oncontextmenu = (event) =>
    openVolumeContextMenu(event, volume, { onOpen, onProperties, onBackup });
  return button;
}

export function renderExplorerHome(
  paneHost,
  {
    mounts = [],
    shares = [],
    favorites = [],
    recent = [],
    onOpenManagedRoot,
    onOpenFavorite,
    onOpenRecent,
    onOpenVolume,
    onOpenShare,
    onOpenBackup,
    onOpenVolumeProperties,
  },
) {
  paneHost.replaceChildren();
  const home = document.createElement('div');
  home.className = 'explorer-home';

  // 1. Volumes & Devices (Windows Explorer "Devices and drives")
  const volumesHead = document.createElement('div');
  volumesHead.className = 'section-title';
  const volumesTitle = document.createElement('h2');
  volumesTitle.textContent = 'Volumes & storage';
  const volumesHint = document.createElement('span');
  volumesHint.className = 'hint';
  volumesHint.textContent = 'Right-click a volume for Properties or Backup';
  volumesHead.append(volumesTitle, volumesHint);
  home.append(volumesHead);

  const volumeGrid = document.createElement('section');
  volumeGrid.className = 'explorer-volume-grid';

  const managedCard = ui.card([], { className: 'explorer-volume-card', interactive: true });
  const managedTop = document.createElement('div');
  managedTop.className = 'explorer-volume-top';
  managedTop.append(icon('folder'), document.createTextNode('Managed data'));
  const managedSub = document.createElement('div');
  managedSub.className = 'hint';
  managedSub.textContent = 'HomeKhelper primary file store';
  managedCard.append(managedTop, managedSub);
  managedCard.onclick = () => onOpenManagedRoot?.();
  managedCard.oncontextmenu = (event) =>
    openVolumeContextMenu(
      event,
      { id: 'managed', label: 'Managed data', mountpoint: '/' },
      {
        onOpen: () => onOpenManagedRoot?.(),
        onProperties: () => onOpenVolumeProperties?.({ id: 'managed', label: 'Managed data' }),
        onBackup: () => onOpenBackup?.({ id: 'managed', label: 'Managed data', mountpoint: '/' }),
      },
    );
  volumeGrid.append(managedCard);

  for (const volume of mounts) {
    const label = String(
      volume.label || volume.id || volume.mount_path || volume.mountpoint || 'Volume',
    );
    const { total, used, free, ratio } = computeVolumeUsage(volume);
    const card = ui.card([], { className: 'explorer-volume-card', interactive: true });
    const top = document.createElement('div');
    top.className = 'explorer-volume-top';
    const name = document.createElement('strong');
    name.textContent = label;
    top.append(icon(volume.icon || 'storage'), name);
    card.append(top);
    if (ratio !== null) {
      const meter = document.createElement('div');
      meter.className = 'explorer-volume-meter';
      const fill = document.createElement('span');
      fill.className = `file-device-meter-fill${ratio >= 0.85 ? ' is-critical' : ''}`;
      fill.style.width = `${Math.round(ratio * 100)}%`;
      meter.append(fill);
      const detail = document.createElement('div');
      detail.className = 'hint';
      detail.textContent = `${displayBytes(free)} free of ${displayBytes(total)} (${displayBytes(used)} used)`;
      card.append(meter, detail);
    } else {
      const detail = document.createElement('div');
      detail.className = 'hint';
      detail.textContent =
        volume.mountpoint || volume.mount_path || volume.filesystem || 'Mounted volume';
      card.append(detail);
    }
    card.onclick = () => onOpenVolume?.(volume);
    card.oncontextmenu = (event) =>
      openVolumeContextMenu(event, volume, {
        onOpen: onOpenVolume,
        onProperties: onOpenVolumeProperties,
        onBackup,
      });
    volumeGrid.append(card);
  }
  home.append(volumeGrid);

  // 2. Shared folders & volumes (shared with / by user)
  if (shares.length) {
    const sharesHead = document.createElement('div');
    sharesHead.className = 'section-title';
    const sharesTitle = document.createElement('h2');
    sharesTitle.textContent = 'Shared folders & volumes';
    sharesHead.append(sharesTitle);
    home.append(sharesHead);
    const sharesGrid = document.createElement('section');
    sharesGrid.className = 'explorer-quick-grid';
    for (const share of shares) {
      const card = ui.card([], { className: 'explorer-quick-card', interactive: true });
      const title = document.createElement('strong');
      title.textContent = share.name || share.id;
      const meta = document.createElement('span');
      meta.className = 'hint';
      meta.textContent = `${share.protocol || 'Share'} · ${share.path || '/'}`;
      card.append(title, meta);
      card.onclick = () => onOpenShare?.(share);
      card.oncontextmenu = (event) =>
        contextMenuKit.open(
          event,
          [
            { label: 'Open Shares', icon: 'users', onSelect: () => onOpenShare?.(share) },
            { label: 'Backup share…', icon: 'archive', onSelect: () => onOpenBackup?.(share) },
          ],
          { label: `Actions for ${share.name || share.id}` },
        );
      sharesGrid.append(card);
    }
    home.append(sharesGrid);
  }

  // 3. Favorites (files & folders)
  if (favorites.length) {
    const favHead = document.createElement('div');
    favHead.className = 'section-title';
    const favTitle = document.createElement('h2');
    favTitle.textContent = 'Favorites';
    favHead.append(favTitle);
    home.append(favHead);
    const favGrid = document.createElement('section');
    favGrid.className = 'explorer-quick-grid';
    for (const fav of favorites) {
      const favPath = typeof fav === 'string' ? fav : fav.path;
      const favName = typeof fav === 'string' ? fav.split('/').pop() || fav : fav.name;
      const isDir = typeof fav === 'string' ? true : fav.directory !== false;
      const card = ui.card([], { className: 'explorer-quick-card', interactive: true });
      const row = document.createElement('div');
      row.className = 'explorer-volume-top';
      row.append(icon(isDir ? 'folder' : 'file'), document.createTextNode(favName));
      const meta = document.createElement('span');
      meta.className = 'hint';
      meta.textContent = `/${favPath}`;
      card.append(row, meta);
      card.onclick = () => onOpenFavorite?.({ path: favPath, name: favName, directory: isDir });
      favGrid.append(card);
    }
    home.append(favGrid);
  }

  // 4. Recent items
  if (recent.length) {
    const recHead = document.createElement('div');
    recHead.className = 'section-title';
    const recTitle = document.createElement('h2');
    recTitle.textContent = 'Recent files & locations';
    recHead.append(recTitle);
    home.append(recHead);
    const recGrid = document.createElement('section');
    recGrid.className = 'explorer-quick-grid';
    for (const item of recent.slice(0, 6)) {
      const card = ui.card([], { className: 'explorer-quick-card', interactive: true });
      const row = document.createElement('div');
      row.className = 'explorer-volume-top';
      row.append(icon(item.directory ? 'folder' : 'file'), document.createTextNode(item.name));
      const meta = document.createElement('span');
      meta.className = 'hint';
      meta.textContent = `/${item.path}`;
      card.append(row, meta);
      card.onclick = () => onOpenRecent?.(item);
      recGrid.append(card);
    }
    home.append(recGrid);
  }

  paneHost.append(home);
}
