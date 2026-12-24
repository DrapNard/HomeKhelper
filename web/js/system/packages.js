// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderSystemPackageManager(operations, target) {
  const operationIds = new Set(operations.map((operation) => operation.id));
  if (!operationIds.has('packages.list')) {
    const section = ui.card([], { className: 'system-package-manager ui-animate-in' });
    const title = document.createElement('h3');
    title.textContent = 'System packages';
    const message = ui.alert(
      'Live package inventory is unavailable because the system package provider is not connected. Install or restart the Debian system helper, then refresh this page.',
      { variant: 'warning', icon: 'warning' },
    );
    section.append(title, message);
    target.append(section);
    return;
  }
  await renderDynamicAptPackageManager(operationIds, target);
  return;

  // Kept temporarily for compatibility with the earlier fixed package-set interface.
  const bundles = [
    {
      id: 'docker',
      title: 'Docker',
      packages: 'Docker Engine and Compose',
      detail: 'Runs application containers as a system service.',
    },
    {
      id: 'podman',
      title: 'Podman',
      packages: 'Podman and rootless networking tools',
      detail: 'Rootless-capable application container runtime.',
    },
    {
      id: 'wireguard',
      title: 'WireGuard',
      packages: 'WireGuard tools',
      detail: 'Tools for configuring WireGuard interfaces.',
    },
    {
      id: 'openvpn',
      title: 'OpenVPN',
      packages: 'OpenVPN',
      detail: 'OpenVPN client and server package.',
    },
    {
      id: 'dnsmasq',
      title: 'dnsmasq',
      packages: 'dnsmasq',
      detail: 'Lightweight DNS and DHCP service.',
    },
    {
      id: 'unbound',
      title: 'Unbound',
      packages: 'Unbound resolver',
      detail: 'Validating recursive DNS resolver.',
    },
    {
      id: 'samba',
      title: 'Samba',
      packages: 'Samba file sharing',
      detail: 'SMB file sharing service.',
    },
    {
      id: 'nfs_server',
      title: 'NFS server',
      packages: 'NFS kernel server',
      detail: 'Network File System service.',
    },
    {
      id: 'btrfs',
      title: 'Btrfs tools',
      packages: 'btrfs-progs',
      detail: 'Administration tools for Btrfs filesystems.',
    },
    {
      id: 'luks',
      title: 'Disk encryption tools',
      packages: 'cryptsetup',
      detail: 'Utilities for managing LUKS encrypted devices.',
    },
  ];
  const section = ui.card([], { className: 'system-package-manager ui-animate-in' });
  const title = document.createElement('h3');
  title.textContent = 'System packages';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Browse the installed Debian package inventory or search packages available from your configured APT sources. Tailscale and Headscale are managed as container applications.';
  const warning = ui.alert(
    'Installing a package may start its system service. Tailscale and Headscale are container applications and cannot be installed on the host from this page. Removing a package may stop related services.',
    { variant: 'warning', icon: 'warning' },
  );
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  const table = document.createElement('div');
  table.className = 'settings-list system-package-list';
  const rows = new Map();
  for (const bundle of bundles) {
    const row = document.createElement('label');
    row.className = 'setting-row system-package-row';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = bundle.id;
    checkbox.setAttribute('aria-label', `Select ${bundle.title}`);
    const copy = document.createElement('span');
    copy.className = 'system-package-copy';
    const name = document.createElement('strong');
    name.textContent = bundle.title;
    const detail = document.createElement('span');
    detail.textContent = `${bundle.packages} · ${bundle.detail}`;
    copy.append(name, detail);
    const status = document.createElement('span');
    status.className = 'system-package-status hint';
    status.textContent = 'Checking…';
    row.append(checkbox, copy, status);
    table.append(row);
    rows.set(bundle.id, { checkbox, status, bundle });
  }
  const actions = document.createElement('div');
  actions.className = 'dialog-actions system-package-actions';
  const refresh = ui.button('Refresh status', {
    variant: 'secondary',
    onClick: () => loadStatus(),
  });
  const remove = ui.button('Remove selected', {
    variant: 'ghost',
    onClick: () => applySelection('remove'),
  });
  const install = ui.button('Install selected', {
    variant: 'primary',
    onClick: () => applySelection('install'),
  });
  actions.append(refresh, remove, install);
  section.append(title, description, warning, table, actions, feedback);
  target.append(section);

  function selectedBundles() {
    return [...rows.values()].filter(({ checkbox }) => checkbox.checked);
  }
  function setBusy(busy) {
    refresh.disabled = busy;
    for (const { checkbox } of rows.values()) checkbox.disabled = busy;
    install.disabled = busy || selectedBundles().length === 0;
    remove.disabled = busy || selectedBundles().length === 0;
  }
  for (const { checkbox } of rows.values())
    checkbox.addEventListener('change', () => setBusy(false));

  async function loadStatus() {
    setBusy(true);
    feedback.replaceChildren();
    for (const { status } of rows.values()) status.textContent = 'Checking…';
    try {
      const result = await pluginOperation('system.core', 'packages.status', {
        package_sets: bundles.map(({ id }) => id),
      });
      if (!Array.isArray(result)) throw new Error('The server returned an invalid package status.');
      for (const item of result) {
        const row = rows.get(item?.id);
        if (!row || !Array.isArray(item.installed) || !Array.isArray(item.missing)) continue;
        const installed = item.installed.length;
        const missing = item.missing.length;
        row.status.textContent =
          missing === 0
            ? `Installed · ${installed} package${installed === 1 ? '' : 's'}`
            : installed === 0
              ? `Not installed · ${missing} package${missing === 1 ? '' : 's'}`
              : `Partially installed · ${installed} present, ${missing} missing`;
        row.status.dataset.state =
          missing === 0 ? 'ready' : installed === 0 ? 'missing' : 'partial';
      }
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'Could not read Debian package status.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
      for (const { status } of rows.values()) status.textContent = 'Status unavailable';
    } finally {
      setBusy(false);
    }
  }

  async function applySelection(action) {
    const selected = selectedBundles();
    if (!selected.length) return;
    if (!operationIds.has(`packages.${action}`)) {
      feedback.replaceChildren(
        ui.alert('This account does not have access to manage system packages.', {
          variant: 'danger',
          icon: 'lock',
        }),
      );
      return;
    }
    const names = selected.map(({ bundle }) => bundle.title);
    const verb = action === 'install' ? 'Install' : 'Remove';
    const notice =
      action === 'install'
        ? 'Package setup can start system services. Tailscale and Headscale are managed as containers.'
        : 'Removing packages can stop related system services.';
    if (!window.confirm(`${verb} ${names.join(', ')} on this Debian server?\n\n${notice}`)) return;
    const packageSets = selected.map(({ bundle }) => bundle.id);
    const confirmation = `${action.toUpperCase()} HOMEKHELPER DEBIAN PACKAGES ${[...packageSets].sort().join(',')}`;
    setBusy(true);
    feedback.replaceChildren();
    try {
      await pluginOperation(`system.core`, `packages.${action}`, {
        package_sets: packageSets,
        confirmation,
      });
      toast(`System package ${action} completed.`);
      for (const { checkbox } of rows.values()) checkbox.checked = false;
      await loadStatus();
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, `Could not ${action} the selected system packages.`), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      setBusy(false);
    }
  }

  await loadStatus();
}

export async function renderDynamicAptPackageManager(operationIds, target) {
  const section = ui.card([], { className: 'system-package-manager ui-animate-in' });
  const title = document.createElement('h3');
  title.textContent = 'APT packages';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Installed packages come from this server. Search the configured Debian sources to add packages as a plugin needs them.';
  const warning = ui.alert(
    'Package scripts may start system services. Removing a package may stop a service or disable a plugin. Each change requires administrator confirmation.',
    { variant: 'warning', icon: 'warning' },
  );
  const form = document.createElement('form');
  form.className = 'system-package-search';
  const search = document.createElement('input');
  search.type = 'search';
  search.className = 'ui-field-control';
  search.placeholder = 'Search APT packages';
  search.setAttribute('aria-label', 'Search APT packages');
  const searchButton = ui.button('Search', { type: 'submit', variant: 'secondary' });
  form.append(search, searchButton);
  const resultsLabel = document.createElement('p');
  resultsLabel.className = 'hint';
  const table = document.createElement('div');
  table.className = 'settings-list system-package-list';
  const loadMore = ui.button('Load more', { variant: 'secondary' });
  loadMore.hidden = true;
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  const actions = document.createElement('div');
  actions.className = 'dialog-actions system-package-actions';
  const refresh = ui.button('Refresh', { variant: 'secondary', onClick: () => load(search.value) });
  const remove = ui.button('Remove selected', { variant: 'ghost', onClick: () => apply('remove') });
  const install = ui.button('Install selected', {
    variant: 'primary',
    onClick: () => apply('install'),
  });
  actions.append(refresh, remove, install);
  section.append(
    title,
    description,
    warning,
    form,
    resultsLabel,
    table,
    loadMore,
    actions,
    feedback,
  );
  target.append(section);

  let busy = false;
  let offset = 0;
  const pageSize = 25;
  const rows = new Map();
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    load(search.value);
  });
  table.addEventListener('change', updateActions);
  loadMore.addEventListener('click', () => load(search.value, true));

  function selectedNames() {
    return [...rows.values()].filter((row) => row.checkbox.checked).map((row) => row.package.name);
  }

  function updateActions() {
    const selected = selectedNames();
    refresh.disabled = busy;
    searchButton.disabled = busy;
    search.disabled = busy;
    loadMore.disabled = busy;
    install.disabled = busy || selected.length === 0 || !operationIds.has('packages.install_names');
    remove.disabled = busy || selected.length === 0 || !operationIds.has('packages.remove_names');
    for (const { checkbox, package: packageInfo } of rows.values()) {
      checkbox.disabled = busy || ['headscale', 'tailscale'].includes(packageInfo.name);
    }
  }

  async function load(query = '', append = false) {
    busy = true;
    updateActions();
    feedback.replaceChildren();
    resultsLabel.textContent = append ? 'Loading more packages…' : 'Loading packages…';
    if (!append) {
      offset = 0;
      rows.clear();
      table.replaceChildren();
      loadMore.hidden = true;
    }
    try {
      const packages = await pluginOperation('system.core', 'packages.list', {
        query: String(query).trim(),
        offset,
        limit: pageSize,
      });
      if (!Array.isArray(packages)) throw new Error('The server returned an invalid package list.');
      const fragment = document.createDocumentFragment();
      for (const packageInfo of packages) {
        if (typeof packageInfo?.name !== 'string' || typeof packageInfo?.installed !== 'boolean')
          continue;
        const row = document.createElement('label');
        row.className = 'setting-row system-package-row';
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.value = packageInfo.name;
        checkbox.setAttribute('aria-label', `Select ${packageInfo.name}`);
        // These two integrations are provisioned as container apps, not host APT packages.
        const containerManaged = ['headscale', 'tailscale'].includes(packageInfo.name);
        checkbox.disabled = containerManaged;
        const copy = document.createElement('span');
        copy.className = 'system-package-copy';
        const name = document.createElement('strong');
        name.textContent = packageInfo.name;
        const detail = document.createElement('span');
        detail.textContent = [packageInfo.version || 'Available', packageInfo.description || '']
          .filter(Boolean)
          .join(' · ');
        copy.append(name, detail);
        const status = document.createElement('span');
        status.className = 'system-package-status hint';
        status.textContent = containerManaged
          ? packageInfo.installed
            ? 'Installed on host · move to a container before managing here'
            : 'Container-managed · do not install with APT'
          : packageInfo.installed
            ? 'Installed'
            : 'Available';
        row.append(checkbox, copy, status);
        fragment.append(row);
        rows.set(packageInfo.name, { checkbox, package: packageInfo });
      }
      table.append(fragment);
      offset += packages.length;
      loadMore.hidden = packages.length < pageSize;
      resultsLabel.textContent = query.trim()
        ? `Search results · ${rows.size}`
        : `Installed packages · ${rows.size}`;
      if (rows.size === 0) {
        const empty = document.createElement('p');
        empty.className = 'empty-state';
        empty.textContent = query.trim()
          ? 'No matching packages.'
          : 'No installed packages were returned.';
        table.append(empty);
      }
      if (rows.size > 0) table.querySelector('.empty-state')?.remove();
    } catch (error) {
      resultsLabel.textContent = 'Package list unavailable';
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'Could not load the APT package list.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      busy = false;
      updateActions();
    }
  }

  async function apply(action) {
    const packages = selectedNames();
    if (!packages.length) return;
    const operation = action === 'install' ? 'packages.install_names' : 'packages.remove_names';
    if (!operationIds.has(operation)) {
      feedback.replaceChildren(
        ui.alert('This account cannot manage system packages.', {
          variant: 'danger',
          icon: 'lock',
        }),
      );
      return;
    }
    const verb = action === 'install' ? 'Install' : 'Remove';
    const detail =
      action === 'install'
        ? 'APT will resolve dependencies. Package scripts may start services.'
        : 'Removing these packages may stop services or make plugins unavailable.';
    if (!window.confirm(`${verb} ${packages.join(', ')}?\n\n${detail}`)) return;
    const operationId = crypto.randomUUID();
    const logPanel = document.createElement('pre');
    logPanel.className = 'package-operation-log';
    logPanel.setAttribute('aria-live', 'polite');
    logPanel.textContent = 'Starting APT…';
    busy = true;
    updateActions();
    feedback.replaceChildren(
      ui.alert('APT is working. Output refreshes here while the package operation runs.', {
        variant: 'info',
        icon: 'info',
      }),
      logPanel,
    );
    let finished = false;
    let operationError = null;
    const operationPromise = pluginOperation('system.core', operation, {
      operation_id: operationId,
      packages,
      confirmation: `${action.toUpperCase()} HOMEKHELPER DEBIAN PACKAGES ${[...packages].sort().join(',')}`,
    }).then(
      () => {
        finished = true;
      },
      (error) => {
        operationError = error;
        finished = true;
      },
    );
    try {
      while (!finished) {
        try {
          const log = await pluginOperation('system.core', 'packages.log', {
            operation_id: operationId,
          });
          if (typeof log?.output === 'string' && log.output) {
            logPanel.textContent = log.output;
            logPanel.scrollTop = logPanel.scrollHeight;
          }
        } catch {
          // The log file is created by the helper as the operation starts; transient misses are normal.
        }
        if (!finished) await new Promise((resolve) => window.setTimeout(resolve, 600));
      }
      await operationPromise;
      if (operationError) throw operationError;
      try {
        const log = await pluginOperation('system.core', 'packages.log', {
          operation_id: operationId,
        });
        if (typeof log?.output === 'string' && log.output) logPanel.textContent = log.output;
      } catch {
        // A successful installation remains successful if the final read-only log refresh fails.
      }
      toast(`APT package ${action} completed.`);
      await load(search.value);
    } catch (error) {
      const failure = ui.alert(
        errorMessage(error, `Could not ${action} the selected APT packages.`),
        {
          variant: 'danger',
          icon: 'warning',
        },
      );
      feedback.replaceChildren(failure, logPanel);
    } finally {
      busy = false;
      updateActions();
    }
  }

  updateActions();
  await load('');
}
