import { contextMenuKit } from '../core/context-menu-kit.js';
import { icon, ui } from '../core/ui-kit.js';

export function buildAppsSidebar({
  activeView = 'overview',
  stacks = [],
  runtimeOperations = new Map(),
  remoteNodes = [],
  hasContainers = false,
  onSelectView,
  onSelectStack,
  onImportCompose,
  onImportCatalog,
  onOpenStorage,
}) {
  const places = document.createElement('aside');
  places.className = 'file-places';
  places.setAttribute('aria-label', 'Apps navigation and runtimes');

  const placesTitle = document.createElement('strong');
  placesTitle.textContent = 'Places';
  places.append(placesTitle);

  const addPlace = (label, viewId, iconName) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    const active = activeView === viewId;
    btn.className = `file-place${active ? ' active' : ''}`;
    btn.dataset.appsView = viewId;
    if (active) btn.setAttribute('aria-current', 'page');
    btn.append(icon(iconName), document.createTextNode(label));
    btn.onclick = () => onSelectView?.(viewId);
    places.append(btn);
  };

  addPlace('Overview', 'overview', 'home');
  addPlace('My apps', 'applications', 'apps');
  addPlace('Discover & catalog', 'catalog', 'search');
  if (hasContainers) addPlace('Containers', 'containers', 'grid');

  const runtimeDefs = [
    ['docker', 'Docker'],
    ['podman', 'Podman'],
    ['apple_container', 'Apple Container'],
  ];
  const visibleRuntimes = runtimeDefs.filter(([runtimeId]) => {
    const ops = runtimeOperations.get(runtimeId);
    return Boolean(ops && ops.size > 0);
  });

  if (visibleRuntimes.length || remoteNodes.length) {
    const runtimesTitle = document.createElement('strong');
    runtimesTitle.textContent = 'Runtimes';
    places.append(runtimesTitle);

    for (const [runtimeId, runtimeLabel] of visibleRuntimes) {
      const runtimeStacks = stacks.filter((s) => s.runtime === runtimeId);

      const details = document.createElement('details');
      details.className = 'explorer-tree-branch';
      details.open = false;

      const summary = document.createElement('summary');
      summary.className = 'explorer-tree-summary';
      const chevron = document.createElement('span');
      chevron.className = 'explorer-tree-chevron';
      chevron.setAttribute('aria-hidden', 'true');
      chevron.textContent = '▸';

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'file-place file-place--device';
      btn.title = `${runtimeLabel} runtime active`;
      const row = document.createElement('span');
      row.className = 'file-place-device-row';
      const labelSpan = document.createElement('span');
      labelSpan.className = 'file-place-device-label';
      labelSpan.textContent = runtimeLabel;
      const statusBadge = document.createElement('small');
      statusBadge.className = 'file-place-device-pct';
      statusBadge.textContent = `${runtimeStacks.length}`;
      row.append(icon('server'), labelSpan, statusBadge);
      btn.append(row);
      btn.onclick = () => {
        if (hasContainers) onSelectView?.('containers');
        else onSelectView?.('applications');
      };
      summary.append(chevron, btn);

      if (runtimeStacks.length) {
        const children = document.createElement('div');
        children.className = 'explorer-tree-children';
        for (const stack of runtimeStacks) {
          const subBtn = document.createElement('button');
          subBtn.type = 'button';
          subBtn.className = 'file-place file-place--device file-place--subvol';
          subBtn.title = `${stack.name} (${stack.app_ids?.length || 0} apps)`;
          const subRow = document.createElement('span');
          subRow.className = 'file-place-device-row';
          const subLabel = document.createElement('span');
          subLabel.className = 'file-place-device-label';
          subLabel.textContent = stack.name;
          subRow.append(icon('grid'), subLabel);
          subBtn.append(subRow);
          subBtn.onclick = () => onSelectStack?.(stack);
          children.append(subBtn);
        }
        details.append(summary, children);
        places.append(details);
      } else {
        places.append(btn);
      }
    }
  }

  const toolsTitle = document.createElement('strong');
  toolsTitle.textContent = 'Tools';
  places.append(toolsTitle);

  const addTool = (label, iconName, onClick) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'file-place';
    btn.append(icon(iconName), document.createTextNode(label));
    btn.onclick = onClick;
    places.append(btn);
  };
  addTool('Import Compose', 'code', () => onImportCompose?.());
  addTool('Import catalog', 'download', () => onImportCatalog?.());
  addTool('Storage & volumes', 'storage', () => onOpenStorage?.());

  return places;
}

export function buildAppsRibbon({
  activeViewLabel = 'My apps',
  canCreateStack = false,
  createStackTitle = '',
  onAddLauncher,
  onCreateStack,
  onImportCompose,
  onDiscover,
  onRefresh,
  onSearch,
}) {
  const ribbon = document.createElement('div');
  ribbon.className = 'explorer-ribbon';

  const actions = document.createElement('div');
  actions.className = 'explorer-ribbon-actions';
  const createStackBtn = ui.button('Create stack', {
    variant: 'ghost',
    size: 'small',
    icon: 'grid',
    onClick: () => onCreateStack?.(),
  });
  createStackBtn.disabled = !canCreateStack;
  if (createStackTitle) createStackBtn.title = createStackTitle;

  actions.append(
    ui.button('Add launcher', {
      variant: 'secondary',
      size: 'small',
      icon: 'apps',
      onClick: () => onAddLauncher?.(),
    }),
    createStackBtn,
    ui.button('Import Compose', {
      variant: 'ghost',
      size: 'small',
      icon: 'code',
      onClick: () => onImportCompose?.(),
    }),
    ui.button('Discover apps', {
      variant: 'primary',
      size: 'small',
      icon: 'search',
      onClick: () => onDiscover?.(),
    }),
    ui.button('Refresh', {
      variant: 'ghost',
      size: 'small',
      icon: 'refresh',
      onClick: () => onRefresh?.(),
    }),
  );

  const addressBar = document.createElement('div');
  addressBar.className = 'explorer-address-bar';
  const crumb = document.createElement('div');
  crumb.className = 'explorer-address-crumb';
  crumb.append(icon('apps'), document.createTextNode(`Apps › ${activeViewLabel}`));

  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'ui-field-control explorer-address-search';
  searchInput.placeholder = 'Filter apps, stacks & routes…';
  searchInput.setAttribute('aria-label', 'Filter apps, stacks and routes');
  searchInput.oninput = () => onSearch?.(searchInput.value);

  addressBar.append(crumb, searchInput);
  ribbon.append(actions, addressBar);
  return { ribbon, crumb, searchInput };
}

export function attachAppsCardContextMenu(card, { title, items }) {
  card.oncontextmenu = (event) => {
    contextMenuKit.open(event, items, { label: title, invoker: card });
  };
}
