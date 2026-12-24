// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPodmanRuntimeManager } from '../apps/podman-runtime.js';
import { renderUnifiedBackupRestoreWorkspace } from '../backup/unified-restore.js';
import { json } from '../core/api.js';
import { ui } from '../core/ui-kit.js';
import { renderNodeIdentityMappings } from '../nodes/identity-mappings.js';
import {
  enhancePluginTables,
  renderPluginInventory,
  renderVpnProviderSummary,
} from './inventory.js';
import {
  pluginSectionForPlugin,
  pluginToolDescription,
  workspaceGroupForPlugin,
  workspaceSectionsFor,
} from './nav.js';
import { luksRecoveryFlows, renderCleanOperationEditor } from './operations.js';
import { renderLuksBootUnlockManager, renderLuksRecoveryManager } from '../storage/luks.js';
import { renderSystemPackageManager } from '../system/packages.js';

export async function renderPluginWorkspace(pluginId, pageTitle, target, options = {}) {
  const operations = await json(`/api/v1/plugins/${encodeURIComponent(pluginId)}/operations`);
  target.replaceChildren();
  const host = document.createElement('div');
  host.className = 'plugin-workspace';
  const heading = document.createElement(options.embedded ? 'h3' : 'h2');
  heading.textContent = pageTitle;
  const owningSection = workspaceSectionsFor(workspaceGroupForPlugin(pluginId)).find(
    (section) => section.id === pluginSectionForPlugin(pluginId),
  );
  const headingIsRepeated =
    options.embedded &&
    (pluginId === 'vpn.core' ||
      pageTitle.toLocaleLowerCase() === owningSection?.title.toLocaleLowerCase());
  if (headingIsRepeated) {
    // The provider inventory supplies its own visible heading.
  } else if (options.embedded) {
    host.append(heading);
  } else {
    const description = document.createElement('p');
    description.className = 'workspace-intro';
    description.textContent = pluginToolDescription(pluginId, pageTitle);
    host.append(heading, description);
  }
  if (pluginId.startsWith('backup.') && pluginId !== 'backup.core') {
    host.append(
      ui.button('Open restore center', {
        variant: 'ghost',
        icon: 'archive',
        onClick: () =>
          renderUnifiedBackupRestoreWorkspace(target, async () =>
            renderPluginWorkspace(pluginId, pageTitle, target),
          ),
      }),
    );
  }
  let renderedInventory = false;
  if (pluginId === 'nodes.core') {
    await renderNodeIdentityMappings(host);
  } else if (pluginId === 'vpn.core') {
    await renderVpnProviderSummary(host);
  } else {
    renderedInventory = await renderPluginInventory(pluginId, operations, host);
  }
  if (pluginId === 'system.core') {
    await renderPodmanRuntimeManager(operations, host);
    await renderSystemPackageManager(operations, host);
  }
  if (pluginId === 'storage.luks') {
    await renderLuksRecoveryManager(operations, host);
    await renderLuksBootUnlockManager(operations, host);
  }
  const recoveryFlowIds = new Set(luksRecoveryFlows.map((flow) => flow.id));
  const luksGuidedFlowIds = new Set(['enable_boot_unlock', 'disable_boot_unlock']);
  const commands = operations
    .filter((operation) => String(operation.kind).toLowerCase() === 'command')
    .filter(
      (operation) =>
        pluginId !== 'storage.luks' ||
        (!recoveryFlowIds.has(operation.id) && !luksGuidedFlowIds.has(operation.id)),
    );
  const visibleCommands =
    pluginId === 'nodes.core'
      ? commands.filter(
          (operation) => !['map_remote_user', 'unmap_remote_user'].includes(operation.id),
        )
      : pluginId === 'system.core'
        ? commands.filter(
            (operation) =>
              !['podman.configure', 'packages.install', 'packages.remove'].includes(operation.id),
          )
        : commands;
  const inventoryHandledCommands = new Set(
    JSON.parse(host.dataset.inventoryHandledCommands || '[]'),
  );
  const remainingCommands = visibleCommands.filter(
    (operation) => !inventoryHandledCommands.has(operation.id),
  );
  if (remainingCommands.length) {
    const heading = document.createElement('h3');
    heading.className = 'workspace-section-heading';
    heading.textContent = renderedInventory ? 'Other actions' : 'Available actions';
    const actions = document.createElement('div');
    actions.className = 'plugin-inline-actions';
    for (const operation of remainingCommands) {
      const editor = document.createElement('details');
      editor.className = 'plugin-inline-action';
      const summary = document.createElement('summary');
      const summaryTitle = document.createElement('strong');
      summaryTitle.textContent = operation.title;
      const summaryDescription = document.createElement('span');
      summaryDescription.textContent = operation.description;
      summary.append(summaryTitle, summaryDescription);
      editor.append(summary);
      const actionForm = document.createElement('div');
      renderCleanOperationEditor(pluginId, pageTitle, operation, actionForm, { inline: true });
      editor.append(actionForm);
      actions.append(editor);
    }
    host.append(heading, actions);
  } else if (!renderedInventory && pluginId !== 'vpn.core' && pluginId !== 'system.core') {
    host.append(
      ui.emptyState(
        pluginId === 'storage.raid' ? 'No RAID arrays detected' : 'No controls available',
        pluginId === 'storage.raid'
          ? 'Create or assemble an array when the required disks and privileged storage helper are available.'
          : 'This provider has no guided controls available for the current account.',
        { icon: pluginId === 'storage.raid' ? 'storage' : 'info' },
      ),
    );
  }
  enhancePluginTables(host);
  target.append(host);
}
