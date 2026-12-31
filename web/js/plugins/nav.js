// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderServerNetwork } from '../admin/server-settings.js';
import { renderBackupsManager } from '../backup/manager.js';
import { renderRemovableBackupsManager } from '../backup/removable.js';
import { renderS3BackupDestinations } from '../backup/s3.js';
import { renderSftpBackupsManager } from '../backup/sftp.js';
import { optionalJson } from '../core/api.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { renderHostFileBrowser } from '../files/host-browser.js';
import { refresh } from '../home/dashboard.js';
import { renderDnsWorkspace } from '../network/dns.js';
import { renderExternalExposureWorkspace } from '../network/external-exposure.js';
import { enhancePluginTables } from './inventory.js';
import { renderPluginWorkspace } from './workspace.js';
import { renderSharesManager } from '../shares/manager.js';
import { renderNav } from '../shell/account-nav.js';
import { selectWorkspaceSection } from '../shell/router.js';
import { renderRaidWorkspace } from '../storage/raid.js';

export function renderPluginNav() {
  // Plugin pages are collected under the workspace groups instead of appearing as top-level tabs.
  renderNav();
}

export function pluginToolDescription(pluginId, title) {
  const descriptions = {
    'vpn.core': 'Private access and connected providers',
    'vpn.tailnet': 'Tailnet and Headscale access policy',
    'vpn.wireguard': 'Private tunnel configuration',
    'vpn.openvpn': 'OpenVPN server and client access',
    'vpn.dns': 'Private DNS for connected devices',
    'dns.core': 'Managed DNS records and resolver intent',
    'nodes.core': 'Connected HomeKhelper nodes',
    'nodes.mesh': 'Independent mesh connections',
    'nodes.primary-secondary': 'Primary and secondary node roles',
    'reverse-proxy.core': 'Internal and external application routes',
    'storage.core': 'Volumes and managed storage',
    'storage.apfs': 'Managed APFS workload volumes',
    'storage.format': 'Prepare an approved disk for use',
    'raid.core': 'Array health and attached storage',
    'lvm.core': 'Logical volumes and capacity',
    'zfs.core': 'ZFS pools and datasets',
    'smart.core': 'Drive health information',
    'backup.sftp': 'Pinned off-site backup destinations',
    'backup.smb': 'Backup destinations on approved SMB mounts',
    'backup.removable': 'Backups on mounted removable drives',
    'sync.core': 'Managed folder synchronization',
    'containers.docker': 'Docker workloads and networks',
    'containers.podman': 'Podman workloads and networks',
    'containers.apple': 'Apple Container workloads',
  };
  return descriptions[pluginId] || `${title} management`;
}

export const workspaceSectionDefinitions = {
  files: [
    { id: 'file', title: 'File browser', icon: 'folder', always: true },
    { id: 'shares', title: 'Shares', icon: 'users' },
    { id: 'storage', title: 'Storage & volumes', icon: 'storage' },
    { id: 'backup', title: 'Backup', icon: 'archive' },
    { id: 'sync', title: 'Synchronization', icon: 'sync' },
  ],
  apps: [{ id: 'apps', title: 'Apps', icon: 'grid', always: true }],
  network: [
    { id: 'overview', title: 'Overview', icon: 'network', always: true },
    { id: 'dns', title: 'DNS', icon: 'globe' },
    { id: 'vpn', title: 'VPN', icon: 'plug' },
    { id: 'external', title: 'External access plan', icon: 'shield' },
  ],
  management: [
    { id: 'overview', title: 'Overview', icon: 'settings', always: true },
    { id: 'system', title: 'System', icon: 'server', always: true },
    { id: 'users-groups', title: 'Users & groups', icon: 'users', always: true },
    { id: 'oidc', title: 'OIDC', icon: 'shield', always: true },
    { id: 'security', title: 'Security & ACL', icon: 'warning', always: true },
    { id: 'logs', title: 'Logs', icon: 'document', always: true },
    { id: 'plugins', title: 'Plugins & updates', icon: 'plug', always: true },
    { id: 'maintenance', title: 'Packages & maintenance', icon: 'settings', always: true },
    { id: 'appearance', title: 'Global theme', icon: 'image', always: true },
  ],
};

export function workspaceGroupForPlugin(plugin) {
  // Reverse proxy providers publish applications, even when their historical plugin IDs
  // contain the `vpn.` prefix. Classify them before the general VPN/network rule.
  if (
    plugin === 'vpn.reverse-proxy' ||
    plugin.startsWith('vpn.reverse-proxy.') ||
    plugin === 'reverse-proxy' ||
    plugin.startsWith('reverse-proxy.')
  )
    return 'apps';
  if (
    plugin.startsWith('dns.') ||
    plugin === 'vpn.dns' ||
    plugin.startsWith('vpn.') ||
    plugin.startsWith('network.') ||
    plugin.startsWith('nodes.') ||
    plugin === 'tailnet.policy' ||
    plugin === 'network.external-exposure'
  )
    return 'network';
  if (
    plugin.startsWith('files.') ||
    plugin.startsWith('storage.') ||
    plugin.startsWith('backup.') ||
    plugin.startsWith('sync.') ||
    plugin.startsWith('shares.') ||
    ['devices.core', 'lvm.core', 'raid.core', 'smart.core', 'zfs.core'].includes(plugin)
  )
    return 'files';
  if (
    plugin.startsWith('apps.') ||
    plugin.includes('docker') ||
    plugin.includes('podman') ||
    plugin.includes('container') ||
    plugin.includes('openvscode')
  )
    return 'apps';
  return 'management';
}

export function pluginSectionForPlugin(plugin) {
  if (
    plugin === 'vpn.reverse-proxy' ||
    plugin.startsWith('vpn.reverse-proxy.') ||
    plugin === 'reverse-proxy' ||
    plugin.startsWith('reverse-proxy.')
  )
    return 'published';
  if (plugin === 'files.core' || plugin === 'files.host') return 'file';
  if (plugin === 'apps.core' || plugin === 'docker-hub.store') return 'apps';
  if (plugin.startsWith('audit.')) return 'logs';
  if (plugin.includes('oidc') || plugin.startsWith('identity.')) return 'oidc';
  if (
    plugin.startsWith('users.') ||
    plugin.startsWith('groups.') ||
    plugin.startsWith('policy.') ||
    plugin.startsWith('auth.')
  )
    return 'users-groups';
  if (plugin.startsWith('generation.') || plugin.startsWith('plugins.')) return 'plugins';
  if (plugin.startsWith('dns.') || plugin === 'vpn.dns') return 'dns';
  if (plugin.startsWith('vpn.')) return 'vpn';
  if (
    plugin === 'network.external-exposure' ||
    plugin.includes('external-exposure') ||
    plugin.startsWith('network.') ||
    plugin.startsWith('nodes.')
  )
    return 'external';
  if (plugin.includes('raid')) return 'storage';
  if (
    plugin.startsWith('storage.') ||
    plugin === 'backup.sftp' ||
    plugin === 'backup.s3' ||
    ['devices.core', 'lvm.core', 'smart.core', 'zfs.core'].includes(plugin)
  )
    return 'storage';
  if (plugin.startsWith('backup.')) return 'backup';
  if (plugin.startsWith('sync.')) return 'sync';
  if (plugin.startsWith('shares.')) return 'shares';
  return 'apps';
}

export function pluginPages() {
  return state.pluginUi.filter(
    ([plugin, item]) =>
      !plugin.startsWith('shares.') && (item.type === 'page' || item.type === 'workspace_page'),
  );
}

export function pluginSectionForEntry(plugin, item) {
  if (item.type === 'workspace_page' && item.workspace_id) {
    const declaredId = item.workspace_id.toLowerCase().replaceAll('_', '-');
    if (
      workspaceGroupForPlugin(plugin) === 'files' &&
      ['raid', 'volumes', 'storage-volumes'].includes(declaredId)
    ) {
      return 'storage';
    }
    if (workspaceGroupForPlugin(plugin) === 'apps' && declaredId === 'published') {
      return 'published';
    }
    if (
      workspaceSectionDefinitions[workspaceGroupForPlugin(plugin)]?.some(
        (section) => section.id === declaredId,
      )
    ) {
      return declaredId;
    }
    return `plugin:${item.workspace_id}`;
  }
  return pluginSectionForPlugin(plugin);
}

export function workspaceSectionsFor(workspace) {
  const sections = [...(workspaceSectionDefinitions[workspace] || [])];
  const custom = new Map();
  for (const [plugin, item] of pluginPages()) {
    if (
      item.type !== 'workspace_page' ||
      workspaceGroupForPlugin(plugin) !== workspace ||
      !item.workspace_id
    )
      continue;
    const declaredId = item.workspace_id.toLowerCase().replaceAll('_', '-');
    if (workspace === 'files' && ['raid', 'volumes', 'storage-volumes'].includes(declaredId))
      continue;
    if (workspace === 'apps' && declaredId === 'published') continue;
    if (sections.some((section) => section.id === declaredId)) continue;
    const id = `plugin:${item.workspace_id}`;
    if (!custom.has(id)) {
      custom.set(id, {
        id,
        title: item.workspace_title,
        icon: item.workspace_icon || item.icon || 'plug',
      });
    }
  }
  return [...sections, ...custom.values()];
}

export function availableWorkspaceSections(workspace) {
  const sections = workspaceSectionsFor(workspace);
  const pages = pluginPages();
  return sections.filter(
    (section) =>
      section.always ||
      (workspace === 'files' &&
        section.id === 'shares' &&
        state.visiblePluginIds?.has('shares.core')) ||
      pages.some(
        ([plugin, item]) =>
          workspaceGroupForPlugin(plugin) === workspace &&
          pluginSectionForEntry(plugin, item) === section.id,
      ),
  );
}

export function mountDolphinSidebar(root, workspace, activeSection, ariaLabel) {
  const shell = document.createElement('div');
  shell.className = 'file-workspace dolphin-workspace';
  const sidebar = document.createElement('aside');
  sidebar.className = 'file-places';
  sidebar.setAttribute('aria-label', ariaLabel);
  const placesTitle = document.createElement('strong');
  placesTitle.textContent = workspace === 'management' ? 'System' : 'Places';
  sidebar.append(placesTitle);
  const sections = availableWorkspaceSections(workspace);
  let toolsHeadingInserted = false;
  for (const section of sections) {
    if (
      workspace === 'management' &&
      !toolsHeadingInserted &&
      ['logs', 'plugins', 'maintenance', 'appearance'].includes(section.id)
    ) {
      toolsHeadingInserted = true;
      const toolsTitle = document.createElement('strong');
      toolsTitle.textContent = 'Operations & Tools';
      sidebar.append(toolsTitle);
    }
    const button = document.createElement('button');
    button.type = 'button';
    const isActive = activeSection === section.id;
    button.className = `file-place${isActive ? ' active' : ''}`;
    if (isActive) button.setAttribute('aria-current', 'page');
    button.append(icon(section.icon), document.createTextNode(section.title));
    button.onclick = () => selectWorkspaceSection(workspace, section.id, section.title);
    button.oncontextmenu = (event) => {
      ui.contextMenu.open(
        event,
        [
          {
            label: `Open ${section.title}`,
            icon: section.icon || 'network',
            onSelect: () => selectWorkspaceSection(workspace, section.id, section.title),
          },
          { label: 'Refresh workspace', icon: 'refresh', onSelect: () => refresh() },
        ],
        { label: section.title, invoker: button },
      );
    };
    sidebar.append(button);
  }
  if (workspace === 'network' && state.visiblePluginIds?.has('network.core')) {
    const ifaceTitle = document.createElement('strong');
    ifaceTitle.textContent = 'Interfaces';
    const ifaceHost = document.createElement('div');
    ifaceHost.className = 'file-devices-list';
    sidebar.append(ifaceTitle, ifaceHost);
    void optionalJson('/api/v1/plugins/network.core/operations/list_interfaces', [], {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }).then((interfaces) => {
      if (!Array.isArray(interfaces) || !interfaces.length || !ifaceHost.isConnected) {
        ifaceTitle.hidden = true;
        return;
      }
      for (const iface of interfaces.slice(0, 12)) {
        const name = String(iface.name || iface.id || '');
        if (!name) continue;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'file-place file-place--device';
        btn.title = `${name}${iface.state ? ` · ${iface.state}` : ''}`;
        const row = document.createElement('span');
        row.className = 'file-place-device-row';
        const lbl = document.createElement('span');
        lbl.className = 'file-place-device-label';
        lbl.textContent = name;
        const st = document.createElement('small');
        st.className = 'file-place-device-pct';
        st.textContent = iface.state || '—';
        row.append(icon('network'), lbl, st);
        btn.append(row);
        btn.onclick = () => {
          selectWorkspaceSection('network', 'overview', 'Overview');
          requestAnimationFrame(() => {
            const targetRow = root.querySelector(`[data-iface-name="${CSS.escape(name)}"]`);
            targetRow?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          });
        };
        ifaceHost.append(btn);
      }
    });
  }
  const paneHost = document.createElement('div');
  paneHost.className = 'file-pane-host';
  shell.append(sidebar, paneHost);
  root.append(shell);
  return paneHost;
}

export function renderWorkspaceSections(workspace) {
  const root = document.querySelector('#workspace-sections');
  if (['files', 'network', 'management'].includes(workspace)) {
    root.replaceChildren();
    root.hidden = true;
    return;
  }
  const available = availableWorkspaceSections(workspace);
  root.replaceChildren();
  root.hidden = available.length < 2;
  for (const section of available) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `workspace-section${state.activeWorkspaceSection[workspace] === section.id ? ' active' : ''}`;
    button.setAttribute(
      'aria-current',
      state.activeWorkspaceSection[workspace] === section.id ? 'page' : 'false',
    );
    button.append(icon(section.icon), document.createTextNode(section.title));
    button.onclick = () => selectWorkspaceSection(workspace, section.id, section.title);
    root.append(button);
  }
}

export function renderPluginCards(pages, root, refresh = null) {
  if (!pages.length) {
    root.append(
      ui.emptyState(
        'Nothing installed here yet',
        'Install a provider from Management → Plugins & updates to make this section available.',
        { icon: 'plug' },
      ),
    );
    return;
  }
  const grid = document.createElement('div');
  grid.className = 'plugin-inline-panels';
  for (const [plugin, item] of pages) {
    const panel = document.createElement('div');
    panel.className = 'plugin-inline-panel ui-animate-in';
    panel.dataset.pluginId = plugin;
    panel.setAttribute('aria-label', `${item.title} controls`);
    grid.append(panel);
    renderEmbeddedPlugin(plugin, item, panel, refresh).catch((error) =>
      renderPluginError(panel, error),
    );
  }
  root.append(grid);
}

export async function renderEmbeddedPlugin(pluginId, item, target, refresh = null) {
  if (pluginId === 'shares.core') await renderSharesManager(target);
  else if (pluginId === 'backup.core') await renderBackupsManager(target);
  else if (pluginId === 'backup.sftp') await renderSftpBackupsManager(target);
  else if (pluginId === 'backup.s3') await renderS3BackupDestinations(target, target, refresh);
  else if (pluginId === 'backup.removable') await renderRemovableBackupsManager(target);
  else if (pluginId === 'network.external-exposure') await renderExternalExposureWorkspace(target);
  else if (pluginId === 'files.host') await renderHostFileBrowser(target);
  else if (pluginId === 'storage.raid') await renderRaidWorkspace(target);
  else await renderPluginWorkspace(pluginId, item.title, target, { embedded: true });
  enhancePluginTables(target);
}

export function renderPluginCategoryWorkspace(workspace, section, root) {
  root.replaceChildren();
  root.classList.remove('file-workspace-page');
  let target = root;
  if (workspace === 'network' && root.id === 'plugin-page') {
    root.classList.add('file-workspace-page');
    target = mountDolphinSidebar(root, 'network', section, 'Network sections');
    const sectionMeta = workspaceSectionsFor('network').find((item) => item.id === section);
    const ribbon = document.createElement('div');
    ribbon.className = 'explorer-ribbon';
    const ribbonActions = document.createElement('div');
    ribbonActions.className = 'explorer-ribbon-actions';
    if (section === 'dns') {
      ribbonActions.append(
        ui.button('Add DNS record', {
          variant: 'primary',
          size: 'small',
          icon: 'plus',
          onClick: () =>
            target
              .querySelector('.dns-workspace')
              ?.dispatchEvent(new CustomEvent('hk:add-dns-record')),
        }),
      );
    }
    ribbonActions.append(
      ui.button('Refresh', {
        variant: 'ghost',
        size: 'small',
        icon: 'refresh',
        onClick: () => renderPluginCategoryWorkspace(workspace, section, root),
      }),
    );
    const addressBar = document.createElement('div');
    addressBar.className = 'explorer-address-bar';
    const crumb = document.createElement('div');
    crumb.className = 'explorer-address-crumb';
    crumb.append(
      icon('network'),
      document.createTextNode(`Network › ${sectionMeta?.title || 'Overview'}`),
    );
    addressBar.append(crumb);
    if (section !== 'overview') {
      const search = document.createElement('input');
      search.type = 'search';
      search.className = 'ui-field-control explorer-address-search';
      search.placeholder = `Filter ${sectionMeta?.title?.toLowerCase() || 'network'}…`;
      search.setAttribute('aria-label', 'Filter network services');
      search.oninput = () => {
        const q = search.value.trim().toLowerCase();
        for (const panel of target.querySelectorAll(
          '.plugin-inline-panel, .setting-row, .management-overview-card, tbody tr',
        )) {
          panel.hidden = Boolean(q && !(panel.textContent || '').toLowerCase().includes(q));
        }
      };
      addressBar.append(search);
    }
    ribbon.append(ribbonActions, addressBar);
    target.append(ribbon);
  }
  const pages = pluginPages().filter(([plugin, item]) => {
    if (workspaceGroupForPlugin(plugin) !== workspace) return false;
    const pageSection = pluginSectionForEntry(plugin, item);
    if (section === 'overview') return true;
    // The device provider reports every USB peripheral (keyboards, cameras,
    // sensors) as well as PCI topology. Keep that diagnostic inventory out of
    // the storage workflow, which is about disks and mounted volumes.
    if (workspace === 'files' && section === 'storage' && plugin === 'devices.core') {
      return false;
    }
    if (workspace === 'files' && section === 'storage')
      return ['storage', 'raid'].includes(pageSection);
    return pageSection === section;
  });
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  const descriptions = {
    dns: 'Manage public and VPN-only records together. Public records are published only by an enabled DNS provider.',
    vpn: 'Configure the VPN providers installed on this server. Provider setup and access policy stay connected.',
    external:
      'Review private and public access plans, published routes, and their network requirements.',
    published: 'Manage app publications through the installed reverse proxy provider.',
    storage: 'Manage disks, RAID, filesystems, volumes and backup destinations from one place.',
    backup: 'Choose backup destinations and manage backup schedules and restores.',
    sync: 'Manage folder synchronization and its access rules.',
  };
  intro.textContent =
    descriptions[section] ||
    'Network services and their providers, grouped by the task they perform.';
  target.append(intro);
  if (section === 'dns') {
    renderDnsWorkspace(target, pages).catch((error) => renderPluginError(target, error));
    return;
  }
  if (workspace === 'files' && section === 'shares') {
    renderSharesManager(target).catch((error) => renderPluginError(target, error));
    return;
  }
  if (workspace === 'files' && section === 'backup') {
    renderBackupsManager(target).catch((error) => renderPluginError(target, error));
    return;
  }
  if (section === 'overview') {
    if (workspace === 'network') {
      const netSections = availableWorkspaceSections('network').filter((s) => s.id !== 'overview');
      if (netSections.length) {
        const ovGrid = document.createElement('div');
        ovGrid.className = 'management-overview-grid';
        for (const sec of netSections) {
          const count = pages.filter(
            ([p, item]) => pluginSectionForEntry(p, item) === sec.id,
          ).length;
          const card = ui.card([], { className: 'ui-card--interactive management-overview-card' });
          card.tabIndex = 0;
          const lbl = document.createElement('span');
          lbl.className = 'ui-inline';
          lbl.append(icon(sec.icon || 'network'), document.createTextNode(sec.title));
          const val = document.createElement('strong');
          val.textContent = String(count);
          const det = document.createElement('small');
          det.textContent = `configured ${sec.title.toLowerCase()} provider${count === 1 ? '' : 's'}`;
          card.append(lbl, val, det);
          card.onclick = () => selectWorkspaceSection('network', sec.id, sec.title);
          card.oncontextmenu = (event) => {
            ui.contextMenu.open(
              event,
              [
                {
                  label: `Open ${sec.title}`,
                  icon: sec.icon || 'network',
                  onSelect: () => selectWorkspaceSection('network', sec.id, sec.title),
                },
                {
                  label: 'Refresh overview',
                  icon: 'refresh',
                  onSelect: () => renderPluginCategoryWorkspace(workspace, section, root),
                },
              ],
              { label: sec.title, invoker: card },
            );
          };
          ovGrid.append(card);
        }
        const ifaceCard = ui.card([], {
          className: 'ui-card--interactive management-overview-card',
        });
        ifaceCard.tabIndex = 0;
        const ifaceLbl = document.createElement('span');
        ifaceLbl.className = 'ui-inline';
        ifaceLbl.append(icon('network'), document.createTextNode('Interfaces'));
        const ifaceVal = document.createElement('strong');
        ifaceVal.textContent = '…';
        const ifaceDet = document.createElement('small');
        ifaceDet.textContent = 'host network interfaces';
        ifaceCard.append(ifaceLbl, ifaceVal, ifaceDet);
        const ifaceGroup = document.createElement('details');
        ifaceGroup.className = 'explorer-group';
        ifaceGroup.open = true;
        const ifaceSummary = document.createElement('summary');
        ifaceSummary.textContent = 'Network interfaces';
        const ifaceList = document.createElement('div');
        ifaceList.className = 'settings-list';
        ifaceGroup.append(ifaceSummary, ifaceList);
        ifaceCard.onclick = () => ifaceGroup.scrollIntoView({ behavior: 'smooth', block: 'start' });
        if (state.visiblePluginIds?.has('network.core')) {
          ovGrid.append(ifaceCard);
          void optionalJson('/api/v1/plugins/network.core/operations/list_interfaces', [], {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: '{}',
          }).then((interfaces) => {
            if (!ifaceGroup.isConnected) return;
            const list = Array.isArray(interfaces) ? interfaces : [];
            const upCount = list.filter((item) =>
              String(item.state || '')
                .toLowerCase()
                .includes('up'),
            ).length;
            ifaceVal.textContent = String(list.length);
            ifaceDet.textContent = `${upCount} active interface${upCount === 1 ? '' : 's'}`;
            ifaceSummary.textContent = `Network interfaces (${list.length})`;
            ifaceList.replaceChildren();
            if (!list.length) {
              ifaceList.append(
                ui.emptyState('No interfaces reported', 'No network interfaces were returned.'),
              );
              return;
            }
            for (const iface of list) {
              const ifaceName = String(iface.name || iface.id || 'unknown');
              const row = document.createElement('div');
              row.className = 'setting-row';
              row.dataset.ifaceName = ifaceName;
              const info = document.createElement('span');
              info.className = 'ui-inline';
              const addrs = Array.isArray(iface.addresses)
                ? iface.addresses.join(', ')
                : iface.address || '';
              info.append(
                icon('network'),
                document.createTextNode(addrs ? `${ifaceName} · ${addrs}` : ifaceName),
              );
              const badge = document.createElement('small');
              badge.className = 'hint';
              badge.textContent = iface.state || 'unknown';
              row.append(info, badge);
              ifaceList.append(row);
            }
          });
        }
        target.append(ovGrid);
        if (state.visiblePluginIds?.has('network.core')) target.append(ifaceGroup);
        return;
      }
    }
    // DNS already has a dedicated tab; do not repeat it as an overview shortcut.
    const groups = ['vpn', 'external'];
    for (const group of groups) {
      const entries = pages.filter(
        ([plugin, item]) => pluginSectionForEntry(plugin, item) === group,
      );
      if (!entries.length) continue;
      if (group !== 'external') {
        const heading = document.createElement('div');
        heading.className = 'section-title workspace-group-title';
        const title = document.createElement('h2');
        title.textContent =
          workspaceSectionsFor('network').find((item) => item.id === group)?.title || group;
        heading.append(title);
        target.append(heading);
      }
      if (entries.length) {
        renderPluginCards(entries, target, () =>
          renderPluginCategoryWorkspace(workspace, group, root),
        );
      }
    }
    return;
  }
  if (
    workspace === 'network' &&
    section === 'external' &&
    state.visiblePluginIds?.has('network.external-exposure')
  ) {
    const firewallSettings = document.createElement('section');
    firewallSettings.className = 'network-firewall-settings';
    target.append(firewallSettings);
    renderServerNetwork(firewallSettings).catch((error) =>
      renderPluginError(firewallSettings, error),
    );
  }
  renderPluginCards(pages, target, () => renderPluginCategoryWorkspace(workspace, section, root));
}
