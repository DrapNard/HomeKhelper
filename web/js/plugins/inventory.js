// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { showDirectoryContextMenu } from '../admin/directory-users.js';
import { selectPluginPage } from '../admin/management-sections.js';
import { pluginOperation } from '../apps/runtime.js';
import { key, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { humanizeField, simpleOperationExample } from './components.js';
import { renderCleanOperationEditor } from './operations.js';

export async function renderVpnProviderSummary(target) {
  const providers = await pluginOperation('vpn.core', 'providers', {});
  const section = document.createElement('section');
  section.className = 'plugin-inventory-section';
  const installed = providers.filter((provider) => {
    if (state.visiblePluginIds?.has(provider.id)) return true;
    if (provider.id === 'vpn.reverse-proxy') {
      return [...(state.visiblePluginIds || [])].some((id) => id.startsWith('vpn.reverse-proxy.'));
    }
    return false;
  });
  const heading = document.createElement('h3');
  heading.className = 'workspace-section-heading';
  heading.textContent = 'Installed VPN providers';
  const search = ui.textField('Search VPN providers', 'vpn-provider-search', {
    type: 'search',
    placeholder: 'Search providers…',
  });
  search.classList.add('admin-directory-search');
  const wrap = document.createElement('div');
  wrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', heading || 'Plugin records');
  table.dataset.hasSearch = 'true';
  table.innerHTML =
    '<thead><tr><th scope="col">Provider</th><th scope="col">Capabilities</th><th scope="col">Actions</th></tr></thead><tbody></tbody>';
  const body = table.tBodies[0];
  for (const provider of installed) {
    const row = body.insertRow();
    const providerCell = row.insertCell();
    const providerName = document.createElement('strong');
    providerName.textContent = provider.title;
    providerCell.append(providerName);
    const detail = document.createElement('span');
    detail.className = 'directory-secondary';
    const capabilities = [];
    if (provider.supports_network_identity) capabilities.push('Identity-aware access');
    if (provider.supports_tunnel_configuration) capabilities.push('Tunnel configuration');
    detail.textContent = capabilities.length ? capabilities.join(' · ') : 'Policy integration';
    const providerId =
      provider.id === 'vpn.reverse-proxy'
        ? [...state.visiblePluginIds].find((id) => id.startsWith('vpn.reverse-proxy.'))
        : provider.id;
    const configure = ui.button('Configure', {
      variant: 'ghost',
      icon: 'settings',
      onClick: () => selectPluginPage(providerId, provider.title),
    });
    row.insertCell().append(detail);
    row.insertCell().append(configure);
    row.oncontextmenu = (event) =>
      showDirectoryContextMenu(event, [{ label: 'Configure', run: () => configure.click() }]);
  }
  search.querySelector('input').oninput = (event) => {
    const needle = event.currentTarget.value.trim().toLocaleLowerCase();
    for (const row of body.rows)
      row.hidden = needle && !row.textContent.toLocaleLowerCase().includes(needle);
  };
  wrap.append(table);
  section.append(heading, search, wrap);
  if (!installed.length) {
    section.append(
      ui.emptyState(
        'No VPN provider installed',
        'Install a provider from Management → Plugins & updates to configure VPN access here.',
        { icon: 'network' },
      ),
    );
  }
  target.append(section);
}

export function queryHeading(title) {
  const cleaned = title.replace(/^list\s+/i, '').replace(/\s+plans?$/i, '');
  return cleaned ? cleaned[0].toUpperCase() + cleaned.slice(1) : cleaned;
}

export function recordSummary(record) {
  if (record == null || typeof record !== 'object' || Array.isArray(record)) {
    return { title: String(record ?? 'Not available'), details: [] };
  }
  const title =
    record.name ||
    record.title ||
    record.label ||
    record.device ||
    record.mount_path ||
    record.mount_point ||
    record.path ||
    record.id ||
    'Configured item';
  const ignored = new Set([
    'id',
    'name',
    'title',
    'label',
    'device',
    'mount_path',
    'mount_point',
    'path',
  ]);
  const details = Object.entries(record)
    .filter(
      ([key, value]) =>
        !ignored.has(key) &&
        !/(secret|password|token|credential|private.?key)/i.test(key) &&
        (value == null || ['string', 'number', 'boolean'].includes(typeof value)),
    )
    .slice(0, 3)
    .map(([key, value]) => {
      const formatted =
        value == null
          ? 'Not set'
          : key === 'size_bytes' && typeof value === 'number'
            ? displayBytes(value)
            : typeof value === 'boolean'
              ? value
                ? 'Yes'
                : 'No'
              : value;
      return `${humanizeField(key)}: ${formatted}`;
    });
  return { title: String(title), details };
}

export async function renderPluginInventory(pluginId, operations, target) {
  const queries = operations.filter(
    (operation) =>
      String(operation.kind).toLowerCase() === 'query' &&
      simpleOperationExample(operation.input_example ?? {}) &&
      Object.keys(operation.input_example ?? {}).length === 0 &&
      // PCI topology belongs in diagnostics, not the storage overview. This
      // inventory contains every bridge and controller and obscures actual disks.
      !(pluginId === 'devices.core' && operation.id === 'list_pci'),
  );
  if (!queries.length || pluginId === 'vpn.core') return false;
  const results = await Promise.all(
    queries.map(async (operation) => {
      try {
        return [operation, await pluginOperation(pluginId, operation.id, {})];
      } catch (error) {
        if (error.status === 403) return [operation, null];
        throw error;
      }
    }),
  );
  let rendered = false;
  const commands = operations.filter(
    (operation) => String(operation.kind).toLowerCase() === 'command',
  );
  const handledCommandIds = new Set();
  const addCommands = commands.filter((operation) =>
    /(^|\.|\s)(add|create|enroll|ensure|import|install|mount|register|upsert|publish|provision|save)(_|\.|\s|$)/i.test(
      `${operation.id} ${operation.title}`,
    ),
  );
  // The inventory's Add item control is the canonical entry point for create
  // operations. Do not repeat the same form again below as an action card.
  for (const command of addCommands) handledCommandIds.add(command.id);
  const storageFilesystems =
    pluginId === 'storage.core'
      ? (results.find(([op]) => op.id === 'list_filesystems')?.[1] || []).filter(
          (r) => r && typeof r === 'object',
        )
      : [];
  const storageDevices =
    pluginId === 'storage.core'
      ? (results.find(([op]) => op.id === 'list_devices')?.[1] || []).filter(
          (r) => r && typeof r === 'object',
        )
      : [];

  for (const [operation, result] of results) {
    let records = Array.isArray(result)
      ? result
      : result && typeof result === 'object'
        ? [result]
        : [];
    if (pluginId === 'storage.core' && operation.id === 'list_filesystems') {
      if (storageDevices.length) continue;
      records = records.filter((record) => record?.managed_workloads === true);
    }
    if (
      pluginId === 'storage.core' &&
      operation.id === 'list_devices' &&
      storageFilesystems.length
    ) {
      records = records.map((dev) => {
        const fs = storageFilesystems.find((f) => {
          const src = String(f.device_source || f.source || f.device || '');
          return src && src.includes(String(dev.id || ''));
        });
        return fs
          ? {
              ...dev,
              label: fs.label || fs.description || fs.mountpoint || dev.label || dev.model,
              mountpoint: fs.mountpoint || fs.mount_path,
              filesystem: fs.filesystem,
            }
          : dev;
      });
    }
    const section = document.createElement('section');
    section.className = 'plugin-inventory-section';
    const toolbar = document.createElement('div');
    toolbar.className = 'section-title plugin-inventory-heading';
    const heading = document.createElement('h3');
    heading.textContent = queryHeading(operation.title);
    toolbar.append(heading);
    if (addCommands.length) {
      const add = ui.button('Add item', {
        variant: 'primary',
        onClick: (event) => {
          if (addCommands.length === 1) {
            openPluginInventoryAction(pluginId, addCommands[0], section, {});
            return;
          }
          showDirectoryContextMenu(
            event,
            addCommands.map((command) => ({
              label: command.title,
              run: () => openPluginInventoryAction(pluginId, command, section, {}),
            })),
          );
        },
      });
      toolbar.append(add);
    }
    const search = ui.textField(
      `Search ${queryHeading(operation.title).toLowerCase()}`,
      'inventory-search',
      {
        type: 'search',
        placeholder: `Search ${queryHeading(operation.title).toLowerCase()}…`,
      },
    );
    search.classList.add('admin-directory-search');
    toolbar.append(search);
    const wrap = document.createElement('div');
    wrap.className = 'admin-table-wrap';
    const table = document.createElement('table');
    table.className = 'admin-table plugin-inventory-table';
    table.setAttribute('aria-label', queryHeading(operation.title));
    table.dataset.hasSearch = 'true';
    const thead = document.createElement('thead');
    const headerRow = document.createElement('tr');
    const columns = inventoryColumns(records);
    for (const column of columns) {
      const cell = document.createElement('th');
      cell.scope = 'col';
      const labelMap = {
        rotational: 'Drive type',
        size_bytes: 'Size',
        mac_address: 'MAC Address',
        mtu: 'MTU',
      };
      cell.textContent = labelMap[column.key] || column.label;
      headerRow.append(cell);
    }
    if (commands.length) {
      const cell = document.createElement('th');
      cell.scope = 'col';
      cell.textContent = 'Actions';
      headerRow.append(cell);
    }
    thead.append(headerRow);
    table.append(thead, document.createElement('tbody'));
    const body = table.tBodies[0];
    for (const record of records.slice(0, 250)) {
      const row = body.insertRow();
      row.dataset.inventorySearch = inventorySearchText(record);
      const idText = String(record.id || record.name || '').toLowerCase();
      const isNvme =
        idText.includes('nvme') || String(record.transport || '').toLowerCase() === 'nvme';
      const isRotational =
        record.rotational === true || String(record.rotational).toLowerCase() === 'yes';
      const isDiskRecord = 'rotational' in record || isNvme;
      const diskTypeLabel = isNvme ? 'NVMe SSD' : isRotational ? 'HDD' : 'SSD';
      const diskIcon = isDiskRecord ? (isNvme ? 'nvme' : isRotational ? 'hdd' : 'ssd') : 'info';
      for (const column of columns) {
        const cell = row.insertCell();
        const value = column.value(record);
        if (column.primary) {
          const summary = recordSummary(record);
          const identity = document.createElement('div');
          identity.className = 'directory-identity';
          identity.append(icon(diskIcon));
          const text = document.createElement('span');
          const title = document.createElement('strong');
          const diskLabel = record.label || record.model || record.product || record.mountpoint;
          title.textContent =
            isDiskRecord && diskLabel
              ? `${diskLabel} · ${diskTypeLabel}`
              : isDiskRecord
                ? `${summary.title} · ${diskTypeLabel}`
                : summary.title;
          text.append(title);
          if (summary.details.length && columns.length <= 1) {
            const hint = document.createElement('small');
            const details = isDiskRecord
              ? summary.details.map((item) =>
                  item.startsWith('Rotational:') ? `Drive type: ${diskTypeLabel}` : item,
                )
              : summary.details;
            hint.textContent = details.join(' · ');
            text.append(hint);
          }
          identity.append(text);
          cell.append(identity);
        } else if (isDiskRecord && column.key === 'rotational') {
          cell.textContent = diskTypeLabel;
        } else {
          cell.textContent = value == null ? '—' : formatInventoryValue(column.key, value);
        }
      }
      const rowActions = commands
        .map((command) => inventoryRowAction(command, record))
        .filter(Boolean);
      for (const action of rowActions) handledCommandIds.add(action.operation.id);
      if (commands.length) {
        const cell = row.insertCell();
        if (rowActions.length) {
          const quick = rowActions.slice(0, 2);
          for (const action of quick) {
            const button = ui.button(action.label, {
              variant: 'ghost',
              onClick: () =>
                openPluginInventoryAction(pluginId, action.operation, section, action.input),
            });
            cell.append(button);
          }
          if (rowActions.length > quick.length) {
            cell.append(
              ui.button('More', {
                variant: 'ghost',
                onClick: (event) =>
                  showDirectoryContextMenu(
                    event,
                    rowActions.slice(quick.length).map((action) => ({
                      label: action.label,
                      run: () =>
                        openPluginInventoryAction(
                          pluginId,
                          action.operation,
                          section,
                          action.input,
                        ),
                    })),
                  ),
              }),
            );
          }
        } else {
          cell.textContent = '—';
        }
      }
      if (rowActions.length) {
        row.oncontextmenu = (event) =>
          showDirectoryContextMenu(
            event,
            rowActions.map((action) => ({
              label: action.label,
              run: () =>
                openPluginInventoryAction(pluginId, action.operation, section, action.input),
            })),
          );
      }
    }
    if (!records.length) {
      const empty = body.insertRow();
      const cell = empty.insertCell();
      cell.colSpan = columns.length + (commands.length ? 1 : 0);
      cell.className = 'table-empty-state';
      cell.textContent = `No ${queryHeading(operation.title).toLowerCase()} yet.`;
      empty.dataset.inventorySearch = cell.textContent.toLocaleLowerCase();
    }
    search.querySelector('input').oninput = (event) => {
      const needle = event.currentTarget.value.trim().toLocaleLowerCase();
      for (const row of body.rows)
        row.hidden = needle && !row.dataset.inventorySearch.includes(needle);
    };
    wrap.append(table);
    const editorRoot = document.createElement('div');
    editorRoot.className = 'plugin-inventory-action-editor';
    section.append(toolbar, wrap, editorRoot);
    target.append(section);
    rendered = true;
  }
  target.dataset.inventoryHandledCommands = JSON.stringify([...handledCommandIds]);
  return rendered;
}

export function inventoryColumns(records) {
  const keys = [...new Set(records.flatMap((record) => Object.keys(record || {})))].filter(
    (key) =>
      !/(secret|password|token|credential|private.?key|confirmation)/i.test(key) &&
      records.some(
        (record) =>
          record?.[key] != null && ['string', 'number', 'boolean'].includes(typeof record[key]),
      ),
  );
  const primaryKey = [
    'name',
    'title',
    'label',
    'device',
    'mount_path',
    'mount_point',
    'path',
    'id',
  ].find((candidate) => keys.some((key) => key.toLowerCase() === candidate));
  const visible = keys.filter((key) => key !== primaryKey).slice(0, 3);
  return [
    {
      key: primaryKey || 'item',
      label: primaryKey ? humanizeField(primaryKey) : 'Item',
      primary: true,
      value: (record) => record[primaryKey],
    },
    ...visible.map((key) => ({ key, label: humanizeField(key), value: (record) => record[key] })),
  ];
}

export function formatInventoryValue(key, value) {
  if (key === 'size_bytes' && typeof value === 'number') return displayBytes(value);
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return String(value);
}

export function inventorySearchText(record) {
  return Object.entries(record || {})
    .filter(
      ([key, value]) =>
        !/(secret|password|token|credential|private.?key)/i.test(key) && value != null,
    )
    .map(([key, value]) => `${key} ${typeof value === 'object' ? JSON.stringify(value) : value}`)
    .join(' ')
    .toLocaleLowerCase();
}

export function inventoryRowAction(operation, record) {
  const verb = `${operation.id} ${operation.title}`;
  if (
    !/(delete|remove|update|edit|disable|enable|restart|start|stop|attach|detach|forget|release|restore|revoke|uninstall|unmount|assemble|disconnect|rotate|sync|backup|publish)/i.test(
      verb,
    )
  )
    return null;
  const example = simpleOperationExample(operation.input_example ?? {})
    ? operation.input_example
    : {};
  const input = {};
  let matched = false;
  for (const [key, value] of Object.entries(example)) {
    if (key === 'confirmation') {
      input[key] = '';
      continue;
    }
    if (
      Object.hasOwn(record || {}, key) &&
      record[key] != null &&
      typeof record[key] !== 'object'
    ) {
      input[key] = record[key];
      matched = true;
      continue;
    }
    if (key === 'id' && record?.name) {
      input[key] = record.name;
      matched = true;
      continue;
    }
    // Every other parameter must be represented by this exact row before an action is offered.
    if (value !== undefined) return null;
  }
  return matched ? { operation, input, label: operation.title } : null;
}

export function openPluginInventoryAction(pluginId, operation, workspace, initialValues) {
  const editorRoot = workspace.querySelector('.plugin-inventory-action-editor');
  if (!editorRoot) return;
  editorRoot.replaceChildren();
  renderCleanOperationEditor(pluginId, pluginId, operation, editorRoot, {
    inline: true,
    initialValues,
  });
  editorRoot.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

export function enhancePluginTables(root) {
  for (const table of root.querySelectorAll('table:not([data-has-search="true"])')) {
    const body = table.tBodies[0];
    if (!body) continue;
    const search = ui.textField('Search table', 'plugin-table-search', {
      type: 'search',
      placeholder: 'Search items…',
    });
    search.classList.add('admin-directory-search', 'plugin-table-search');
    search.querySelector('input').oninput = (event) => {
      const needle = event.currentTarget.value.trim().toLocaleLowerCase();
      for (const row of body.rows) {
        row.hidden = needle && !row.textContent.toLocaleLowerCase().includes(needle);
      }
    };
    table.before(search);
    table.dataset.hasSearch = 'true';
    for (const row of body.rows) {
      const actions = [...row.querySelectorAll('button')]
        .filter((button) => !button.disabled)
        .map((button) => ({
          label: button.getAttribute('aria-label') || button.textContent.trim(),
          run: () => button.click(),
        }))
        .filter((action) => action.label);
      if (actions.length) {
        row.oncontextmenu = (event) => showDirectoryContextMenu(event, actions);
      }
    }
  }
  for (const grid of root.querySelectorAll('.provider-summary-grid, .apps-manager-grid')) {
    if (grid.dataset.hasSearch === 'true') continue;
    const records = [...grid.children].filter((item) =>
      item.matches('.app-manager-card, article, .ui-card'),
    );
    if (records.length) {
      const wrap = document.createElement('div');
      wrap.className = 'admin-table-wrap plugin-record-wrap';
      const table = document.createElement('table');
      table.className = 'admin-table plugin-record-table';
      table.setAttribute(
        'aria-label',
        grid.previousElementSibling?.textContent?.trim() || 'Plugin records',
      );
      table.dataset.hasSearch = 'true';
      const head = document.createElement('thead');
      const header = document.createElement('tr');
      for (const label of ['Item', 'Details', 'Actions']) {
        const cell = document.createElement('th');
        cell.scope = 'col';
        cell.textContent = label;
        header.append(cell);
      }
      head.append(header);
      const body = document.createElement('tbody');
      for (const card of records) {
        const row = body.insertRow();
        const primary = document.createElement('td');
        const details = document.createElement('td');
        const actions = document.createElement('td');
        const top = card.querySelector(':scope > .app-manager-top');
        const controls = card.querySelector(':scope > .app-manager-controls');
        const primaryNode = top || card.firstElementChild;
        if (primaryNode) primary.append(primaryNode);
        for (const child of [...card.children]) {
          if (child === primaryNode || child === controls) continue;
          details.append(child);
        }
        if (controls) actions.append(controls);
        const looseButtons = [...card.querySelectorAll(':scope > button')];
        for (const button of looseButtons) actions.append(button);
        row.append(primary, details, actions);
        row.dataset.inventorySearch = row.textContent.toLocaleLowerCase();
        const rowActions = [...row.querySelectorAll('button')]
          .filter((button) => !button.disabled && !button.hidden)
          .map((button) => ({
            label: button.getAttribute('aria-label') || button.textContent.trim(),
            run: () => button.click(),
          }))
          .filter((action) => action.label);
        if (rowActions.length) {
          row.oncontextmenu = (event) => showDirectoryContextMenu(event, rowActions);
        }
      }
      table.append(head, body);
      wrap.append(table);
      const search = ui.textField('Search items', 'plugin-items-search', {
        type: 'search',
        placeholder: 'Search items…',
      });
      search.classList.add('admin-directory-search', 'plugin-table-search');
      search.querySelector('input').oninput = (event) => {
        const needle = event.currentTarget.value.trim().toLocaleLowerCase();
        for (const row of body.rows)
          row.hidden = needle && !row.dataset.inventorySearch.includes(needle);
      };
      grid.replaceWith(search, wrap);
      continue;
    }
    grid.dataset.hasSearch = 'true';
    const search = ui.textField('Search items', 'plugin-items-search', {
      type: 'search',
      placeholder: 'Search items…',
    });
    search.classList.add('admin-directory-search', 'plugin-table-search');
    search.querySelector('input').oninput = (event) => {
      const needle = event.currentTarget.value.trim().toLocaleLowerCase();
      for (const item of grid.children) {
        item.hidden = needle && !item.textContent.toLocaleLowerCase().includes(needle);
      }
    };
    grid.before(search);
    for (const item of grid.children) {
      const actions = [...item.querySelectorAll('button')]
        .filter((button) => !button.disabled && !button.hidden)
        .map((button) => ({
          label: button.getAttribute('aria-label') || button.textContent.trim(),
          run: () => button.click(),
        }))
        .filter((action) => action.label);
      if (actions.length) item.oncontextmenu = (event) => showDirectoryContextMenu(event, actions);
    }
  }
}
