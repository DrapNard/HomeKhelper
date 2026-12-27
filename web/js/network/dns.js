// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { showDirectoryContextMenu } from '../admin/directory-users.js';
import { pluginOperation } from '../apps/runtime.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { openDnsRecordEditor } from './dns-records.js';
import { enhancePluginTables } from '../plugins/inventory.js';
import { renderCleanOperationEditor } from '../plugins/operations.js';
import { renderPluginWorkspace } from '../plugins/workspace.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderDnsWorkspace(root, pages) {
  const shell = document.createElement('div');
  shell.className = 'dns-workspace';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'DNS records';
  const create = ui.button('+ Add DNS record', {
    variant: 'primary',
    icon: 'plus',
    onClick: () => openDnsRecordEditor(shell),
  });
  heading.append(title, create);
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Choose whether each record is public or available through your VPN. Public records are sent to the configured provider only when you apply synchronization.';
  const tableSection = document.createElement('section');
  tableSection.className = 'plugin-inventory-section';
  const search = ui.textField('Search DNS records', 'dns-record-search', {
    type: 'search',
    placeholder: 'Search DNS records…',
  });
  search.classList.add('admin-directory-search');
  const wrap = document.createElement('div');
  wrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', 'DNS records');
  table.dataset.hasSearch = 'true';
  table.innerHTML =
    '<thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Value / resolvers</th><th scope="col">Access</th><th scope="col">Actions</th></tr></thead><tbody></tbody>';
  const tbody = table.tBodies[0];
  const records = [];
  const load = async (plugin, operation, scope) => {
    if (!state.visiblePluginIds?.has(plugin)) return;
    try {
      const items = await pluginOperation(plugin, operation, {});
      if (Array.isArray(items))
        records.push(...items.map((record) => ({ ...record, scope, plugin })));
    } catch (error) {
      const alert = ui.alert(
        `${scope} records could not be loaded: ${errorMessage(error, 'Access denied.')}`,
        {
          variant: error.status === 403 ? 'warning' : 'danger',
          icon: 'warning',
        },
      );
      tableSection.append(alert);
    }
  };
  await Promise.all([load('dns.core', 'list', 'Public'), load('vpn.dns', 'list', 'VPN')]);
  const renderRows = () => {
    tbody.replaceChildren();
    for (const record of records) {
      const row = tbody.insertRow();
      const name = row.insertCell();
      const nameText = document.createElement('strong');
      nameText.textContent = record.name || record.domain || record.id;
      name.append(nameText);
      row.insertCell().textContent = record.record_type || record.transport || '—';
      row.insertCell().textContent = Array.isArray(record.resolvers)
        ? record.resolvers.join(', ')
        : record.value || '—';
      const access = row.insertCell();
      const badge = document.createElement('span');
      badge.className = `ui-badge dns-scope-badge dns-scope-${record.scope.toLowerCase()}`;
      badge.append(
        icon(record.scope === 'Public' ? 'globe' : 'network'),
        document.createTextNode(record.scope),
      );
      access.append(badge);
      const actions = row.insertCell();
      const edit = ui.button('Edit', {
        variant: 'ghost',
        onClick: () => openDnsRecordEditor(shell, record),
      });
      const remove = ui.button('Remove', {
        variant: 'ghost',
        onClick: async () => {
          if (
            !(await ui.confirm(
              'Remove DNS record',
              `Remove DNS record ${record.name || record.domain || record.id}?`,
              { confirmLabel: 'Remove', danger: true },
            ))
          )
            return;
          try {
            await pluginOperation(record.plugin, 'remove', { id: record.id });
            const index = records.indexOf(record);
            if (index >= 0) records.splice(index, 1);
            renderRows();
            toast('DNS record removed');
          } catch (error) {
            toast(errorMessage(error, 'DNS record could not be removed.'));
          }
        },
      });
      actions.append(edit, remove);
      row.dataset.inventorySearch = JSON.stringify(record).toLocaleLowerCase();
      row.oncontextmenu = (event) =>
        showDirectoryContextMenu(event, [
          { label: 'Edit record', run: () => edit.click() },
          { label: 'Remove record', danger: true, run: () => remove.click() },
        ]);
    }
  };
  search.querySelector('input').oninput = (event) => {
    const needle = event.currentTarget.value.trim().toLocaleLowerCase();
    for (const row of tbody.rows)
      row.hidden = needle && !row.dataset.inventorySearch.includes(needle);
  };
  renderRows();
  wrap.append(table);
  tableSection.append(search, wrap);
  shell.append(heading, help, tableSection);

  const cloudflare = state.pluginUi.find(([plugin]) => plugin === 'dns.cloudflare');
  if (cloudflare) {
    const provider = document.createElement('details');
    provider.className = 'dns-provider-settings ui-card';
    const summary = document.createElement('summary');
    summary.textContent = 'Public DNS provider · Cloudflare';
    const panel = document.createElement('div');
    panel.className = 'dns-provider-panel';
    provider.append(summary, panel);
    shell.append(provider);
    await renderPluginWorkspace(cloudflare[0], cloudflare[1].title, panel);
  }

  if (state.visiblePluginIds?.has('vpn.dns')) {
    const operations = await json('/api/v1/plugins/vpn.dns/operations');
    const provider = document.createElement('details');
    provider.className = 'dns-provider-settings ui-card';
    const summary = document.createElement('summary');
    summary.textContent = 'VPN DNS delivery settings';
    const panel = document.createElement('div');
    panel.className = 'plugin-inline-actions';
    for (const operation of operations.filter((item) =>
      [
        'configure_tailscale',
        'apply_tailscale',
        'apply_tailnet_local',
        'clear_tailnet_local',
      ].includes(item.id),
    )) {
      const action = document.createElement('details');
      action.className = 'plugin-inline-action';
      const actionTitle = document.createElement('summary');
      actionTitle.textContent = operation.title;
      if (operation.description) {
        const actionDescription = document.createElement('span');
        actionDescription.className = 'directory-secondary';
        actionDescription.textContent = operation.description;
        actionTitle.append(actionDescription);
      }
      action.append(actionTitle);
      const editor = document.createElement('div');
      renderCleanOperationEditor('vpn.dns', 'VPN DNS', operation, editor, { inline: true });
      action.append(editor);
      panel.append(action);
    }
    provider.append(summary, panel);
    shell.append(provider);
  }
  root.replaceChildren(shell);
  enhancePluginTables(shell);
}
