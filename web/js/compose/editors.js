// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderAppsManager } from '../apps/manager.js';
import {
  pluginOperation,
  runtimePluginId,
  runtimeSupportsComposeReconciliation,
} from '../apps/runtime.js';
import {
  buildInstalledStackComposeDocument,
  composeFailureInspectionRows,
} from '../apps/stack-lifecycle.js';
import {
  applyAppsFormPrimitives,
  managerTextField,
  stackMatches,
} from '../apps/stack-membership.js';
import { renderComposeProxyFields } from './launcher.js';
import { planComposeWorkloadChanges, preflightComposeReconciliation } from './plan.js';
import { reconcileComposeWorkloads } from './reconcile.js';
import { installedStackComposeChangeSummary } from './workload.js';
import { state } from '../core/state.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderInstalledStackComposeEditor(
  root,
  stack,
  initialCatalog,
  runtimeOperations,
) {
  root.replaceChildren();
  let initialDocument;
  try {
    initialDocument = buildInstalledStackComposeDocument(stack, initialCatalog);
  } catch (error) {
    renderPluginError(root, error);
    return;
  }
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Edit Compose · ${stack.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Edit installed Docker or Podman service definitions, add services, or explicitly retire omitted services. Preview and confirm every change. Omitted managed volumes are retained and are never purged here.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const documentField = managerTextField(
    'Installed Compose definition',
    'compose-document',
    initialDocument,
    {
      multiline: true,
      required: true,
    },
  );
  const composeInput = documentField.querySelector('textarea');
  composeInput.rows = 22;
  composeInput.spellcheck = false;
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const recoveryPanel = document.createElement('section');
  recoveryPanel.className = 'manager-form';
  recoveryPanel.hidden = true;
  const recoveryTitle = document.createElement('h3');
  recoveryTitle.textContent = 'Read-only recovery check';
  const recoveryHint = document.createElement('p');
  recoveryHint.className = 'hint';
  recoveryHint.textContent =
    'This check reads the runtime and HomeKhelper records. It does not change workloads. Review the result, then run Preview changes again before retrying.';
  const recoveryResult = document.createElement('div');
  recoveryResult.setAttribute('aria-live', 'polite');
  const recoveryButton = document.createElement('button');
  recoveryButton.type = 'button';
  recoveryButton.className = 'ui-button ui-button--secondary';
  recoveryButton.textContent = 'Inspect current state';
  recoveryButton.hidden = true;
  recoveryButton.onclick = async () => {
    recoveryButton.disabled = true;
    recoveryPanel.hidden = false;
    recoveryResult.replaceChildren();
    const loading = document.createElement('p');
    loading.className = 'hint';
    loading.textContent = 'Reading HomeKhelper and runtime state…';
    recoveryResult.append(loading);
    const runtimePlugin = runtimePluginId(stack.runtime);
    const [catalogResult, appsResult, stacksResult, inventoryResult] = await Promise.allSettled([
      pluginOperation('apps.core', 'list_catalog', {}),
      pluginOperation('apps.core', 'list', {}),
      pluginOperation('apps.core', 'list_stacks', {}),
      pluginOperation(runtimePlugin, 'list', {}),
    ]);
    const settled = (result) =>
      result.status === 'fulfilled'
        ? { available: true, value: result.value }
        : { available: false, value: null };
    const stateRows = composeFailureInspectionRows(reconciliationPlan?.actions || [], {
      catalog: settled(catalogResult),
      apps: settled(appsResult),
      stacks: settled(stacksResult),
      runtime: settled(inventoryResult),
      stackId: stack.id,
    });
    recoveryResult.replaceChildren();
    if (!stateRows.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.textContent = 'No workload actions are available to inspect. Run a fresh preview.';
      recoveryResult.append(empty);
    }
    for (const state of stateRows) {
      const row = document.createElement('article');
      row.className = 'ui-card';
      const heading = document.createElement('strong');
      heading.textContent = state.id;
      const details = document.createElement('p');
      details.className = 'hint';
      details.textContent = `Runtime: ${state.runtime} · Catalog: ${state.catalog} · Launcher: ${state.launcher} · Stack membership: ${state.membership}`;
      row.append(heading, details);
      recoveryResult.append(row);
    }
    recoveryButton.disabled = false;
  };
  recoveryPanel.append(recoveryTitle, recoveryHint, recoveryResult);
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview changes';
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  let reconciliationPlan = null;
  let pendingProxyConfigurations = new Map();
  let pendingLauncherInputs = new Map();
  let pendingRemovalInputs = [];
  let pendingDefinitionChanges = 0;
  let requiresNetworkConfirmation = false;
  let requiresVolumeConfirmation = false;
  let migrationStatus = null;
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const apply = document.createElement('button');
  apply.type = 'button';
  apply.className = 'ui-button ui-button--primary';
  apply.textContent = 'Apply stack changes';
  apply.disabled = true;
  let previewRevision = 0;
  const invalidateComposePreview = () => {
    previewRevision += 1;
    reconciliationPlan = null;
    pendingProxyConfigurations = new Map();
    pendingLauncherInputs = new Map();
    pendingRemovalInputs = [];
    pendingDefinitionChanges = 0;
    migrationStatus = null;
    preview.replaceChildren();
    preview.hidden = true;
    apply.disabled = true;
    feedback.hidden = true;
    previewButton.disabled = false;
  };
  composeInput.addEventListener('input', invalidateComposePreview);

  previewButton.onclick = async () => {
    if (!form.reportValidity()) return;
    const requestRevision = ++previewRevision;
    recoveryPanel.hidden = true;
    recoveryResult.replaceChildren();
    reconciliationPlan = null;
    migrationStatus = null;
    preview.replaceChildren();
    preview.hidden = true;
    previewButton.disabled = true;
    feedback.hidden = true;
    apply.disabled = true;
    try {
      const source = composeInput.value;
      if (new TextEncoder().encode(source).byteLength > 256 * 1024) {
        throw new Error('Compose files are limited to 256 KiB.');
      }
      const entries = await pluginOperation('apps.core', 'plan_compose', {
        runtime: stack.runtime,
        prefix: stack.id,
        document: source,
      });
      if (requestRevision !== previewRevision) return;
      const runtimePlugin = runtimePluginId(stack.runtime);
      const [catalog, apps, stacks, inventory, networks, proxyRoutes] = await Promise.all([
        pluginOperation('apps.core', 'list_catalog', {}),
        pluginOperation('apps.core', 'list', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        state.visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      if (requestRevision !== previewRevision) return;
      if (state.visiblePluginIds?.has('vpn.reverse-proxy') && !Array.isArray(proxyRoutes)) {
        throw new Error('Reverse proxy returned an invalid publication list.');
      }
      const currentStack = Array.isArray(stacks)
        ? stacks.find((candidate) => candidate?.id === stack.id)
        : null;
      if (!currentStack || !stackMatches(currentStack, stack)) {
        throw new Error('The stack changed while this editor was open. Reload it before editing.');
      }
      const catalogById = new Map(catalog.map((entry) => [entry.id, entry]));
      const missingApp = stack.app_ids.find(
        (id) => !catalogById.has(id) || !apps.some((app) => app?.id === id),
      );
      if (missingApp) {
        throw new Error(
          `The installed member ${missingApp} is not fully visible in the catalog and launcher inventory.`,
        );
      }
      for (const entry of entries) {
        const previous = catalogById.get(entry.id);
        // Friendly launcher labels are not a Compose service property. Preserve the installed
        // label while the editor changes only runtime definition fields.
        if (previous) entry.name = previous.name;
      }
      reconciliationPlan = planComposeWorkloadChanges(
        entries,
        stack.runtime,
        catalog,
        apps,
        inventory,
        stacks,
        stack.id,
        networks,
      );
      if (
        !reconciliationPlan.nextStack ||
        !stackMatches({ ...reconciliationPlan.nextStack, app_ids: stack.app_ids }, stack)
      ) {
        throw new Error('The Compose definition no longer matches the installed stack identity.');
      }
      // Provider, ACL, image, network, managed-volume, and proxy checks are read-only here.
      // Reconciliation repeats them immediately before the actual mutation after confirmation.
      await preflightComposeReconciliation(reconciliationPlan, new Set());
      const changed = reconciliationPlan.actions.filter((item) => item.action !== 'unchanged');
      pendingDefinitionChanges = changed.length;
      preview.replaceChildren();
      const summary = document.createElement('p');
      summary.className = 'workspace-intro';
      summary.textContent = changed.length
        ? `${changed.length} workload definition(s) will change. Review networks, volume copies, and proxy routes below.`
        : 'No workload changes were found. Nothing will be applied.';
      preview.append(summary);
      requiresNetworkConfirmation = false;
      requiresVolumeConfirmation = false;
      pendingProxyConfigurations = new Map();
      pendingLauncherInputs = new Map();
      pendingRemovalInputs = [];
      const proxyEditors = new Map();
      for (const item of reconciliationPlan.actions) {
        const row = document.createElement('article');
        row.className = 'ui-card';
        const heading = document.createElement('strong');
        heading.textContent = `${item.id} · ${item.action}`;
        const detail = document.createElement('ul');
        for (const change of installedStackComposeChangeSummary(item)) {
          const line = document.createElement('li');
          line.textContent = change;
          detail.append(line);
        }
        const beforeNetworks = (item.previous?.package?.deployment?.networks || [])
          .map((network) => network.name)
          .sort();
        const afterNetworks = (item.next?.package?.deployment?.networks || [])
          .map((network) => network.name)
          .sort();
        if (JSON.stringify(beforeNetworks) !== JSON.stringify(afterNetworks)) {
          requiresNetworkConfirmation = true;
        }
        const beforeVolumes = item.previous?.package?.deployment?.volumes || [];
        const afterVolumes = item.next?.package?.deployment?.volumes || [];
        if (JSON.stringify(beforeVolumes) !== JSON.stringify(afterVolumes)) {
          requiresVolumeConfirmation = true;
        }
        row.append(heading, detail);
        if (item.action === 'create' && !item.app) {
          const launcher = managerTextField('Launcher URL', `launcher-${item.id}`, '', {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          row.append(launcher);
          pendingLauncherInputs.set(item.id, launcher.querySelector('input'));
        } else if (item.app && item.action !== 'unchanged') {
          const launcher = managerTextField('Launcher URL', `launcher-${item.id}`, item.app.url, {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          const launcherHelp = document.createElement('p');
          launcherHelp.className = 'hint';
          launcherHelp.textContent =
            'Change this launcher URL with the stack update. Leave it unchanged to preserve the current app entry.';
          row.append(launcher, launcherHelp);
          pendingLauncherInputs.set(item.id, launcher.querySelector('input'));
        }
        const currentRoutes = (proxyRoutes || []).filter((route) => route?.app_id === item.id);
        if (currentRoutes.length) {
          const routeNote = document.createElement('p');
          routeNote.className = 'hint';
          routeNote.textContent =
            'This service already has reverse-proxy routes. Compose updates keep those routes in sync with published ports; edit their hostname or exposure in the reverse-proxy manager.';
          row.append(routeNote);
        } else {
          const proxyEditor = renderComposeProxyFields(item);
          if (proxyEditor) {
            row.append(proxyEditor.fieldset);
            proxyEditors.set(item.id, proxyEditor);
            proxyEditor.enabled.addEventListener('change', () => {
              apply.disabled =
                pendingDefinitionChanges === 0 &&
                ![...proxyEditors.values()].some((candidate) => candidate.enabled.checked) &&
                !pendingRemovalInputs.some((input) => input.checked);
            });
          }
        }
        preview.append(row);
      }
      summary.textContent = changed.length
        ? `${changed.length} workload definition(s) will change. Review networks, volume copies, and proxy routes below.`
        : proxyEditors.size
          ? 'No workload definitions changed. Select a reverse-proxy publication below to add one.'
          : 'No workload changes were found. Nothing will be applied.';
      if (reconciliationPlan.removalCandidates.length) {
        const removalTitle = document.createElement('h3');
        removalTitle.textContent = 'Services omitted from this definition';
        const removalNotice = document.createElement('p');
        removalNotice.className = 'hint';
        removalNotice.textContent =
          'Omitted services stay installed unless selected here. Removing one stops and removes its workload, launcher, catalog entry, stack membership, and proxy routes; managed volume data is retained.';
        preview.append(removalTitle, removalNotice);
        for (const candidate of reconciliationPlan.removalCandidates) {
          const label = document.createElement('label');
          label.className = 'field-label checkbox-field';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.dataset.composeRemoval = candidate.id;
          checkbox.addEventListener('change', () => {
            apply.disabled =
              pendingDefinitionChanges === 0 &&
              ![...proxyEditors.values()].some((item) => item.enabled.checked) &&
              !pendingRemovalInputs.some((input) => input.checked);
          });
          pendingRemovalInputs.push(checkbox);
          label.append(
            checkbox,
            document.createTextNode(
              ` Remove ${candidate.id}${candidate.orphan ? ' (out of sync)' : candidate.state ? ` (${candidate.state})` : ' (catalog only)'}`,
            ),
          );
          preview.append(label);
        }
        preview.append(
          managerTextField('Confirm selected removals', 'removal-confirmation', '', {
            placeholder: `REMOVE COMPOSE WORKLOADS ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      const migrations = reconciliationPlan.actions.flatMap((item) => {
        const nextVolumes = new Map(
          (item.next?.package?.deployment?.volumes || []).map((volume) => [volume.name, volume]),
        );
        return (item.previous?.package?.deployment?.volumes || [])
          .filter((volume) => {
            const next = nextVolumes.get(volume.name);
            return next && (volume.storage_root || 'default') !== (next.storage_root || 'default');
          })
          .map((volume) => `${item.id}/${volume.name}`);
      });
      if (migrations.length) {
        const migration = document.createElement('p');
        migration.className = 'ui-alert ui-alert--warning';
        migration.textContent = `Managed data will be copied for ${migrations.join(', ')}. The app may be briefly unavailable. Source data is retained; no volume is purged.`;
        preview.append(migration);
      }
      migrationStatus = document.createElement('p');
      migrationStatus.className = 'hint';
      migrationStatus.setAttribute('role', 'status');
      migrationStatus.setAttribute('aria-live', 'polite');
      migrationStatus.hidden = true;
      preview.append(migrationStatus);
      const confirmLabel = document.createElement('label');
      confirmLabel.className = 'field-label checkbox-field';
      const confirmed = document.createElement('input');
      confirmed.type = 'checkbox';
      confirmed.name = 'confirm-compose-update';
      confirmLabel.append(
        confirmed,
        document.createTextNode(` I reviewed the definition changes for stack ${stack.id}.`),
      );
      preview.append(confirmLabel);
      const confirmation = managerTextField('Confirmation', 'apply-confirmation', '', {
        required: true,
        placeholder: `APPLY COMPOSE STACK ${stack.id}`,
        autocomplete: 'off',
      });
      preview.append(confirmation);
      if (requiresNetworkConfirmation) {
        preview.append(
          managerTextField('Network change confirmation', 'network-confirmation', '', {
            required: true,
            placeholder: `CHANGE STACK NETWORKS ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      if (requiresVolumeConfirmation) {
        preview.append(
          managerTextField('Volume change confirmation', 'volume-confirmation', '', {
            required: true,
            placeholder: `APPLY STACK VOLUMES ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      const retention = document.createElement('p');
      retention.className = 'hint';
      retention.textContent =
        'This editor never purges volume data. Omitted managed volumes are retained; moving a volume copies it and keeps the previous source until the workload update succeeds.';
      preview.append(retention);
      apply.disabled =
        changed.length === 0 &&
        ![...proxyEditors.values()].some((candidate) => candidate.enabled.checked) &&
        !pendingRemovalInputs.some((input) => input.checked);
      pendingProxyConfigurations = proxyEditors;
      preview.hidden = false;
    } catch (error) {
      if (requestRevision !== previewRevision) return;
      reconciliationPlan = null;
      preview.replaceChildren();
      preview.hidden = true;
      feedback.textContent = errorMessage(error, 'Could not preview this Compose stack.');
      feedback.hidden = false;
    } finally {
      if (requestRevision === previewRevision) previewButton.disabled = false;
    }
  };

  apply.onclick = async () => {
    if (!reconciliationPlan) return;
    const confirmed = preview.querySelector('[name="confirm-compose-update"]');
    const confirmation = preview.querySelector('[name="apply-confirmation"]');
    const networkConfirmation = preview.querySelector('[name="network-confirmation"]');
    const volumeConfirmation = preview.querySelector('[name="volume-confirmation"]');
    const selectedRemovals = new Set(
      pendingRemovalInputs
        .filter((input) => input.checked)
        .map((input) => input.dataset.composeRemoval),
    );
    const removalConfirmation = preview.querySelector('[name="removal-confirmation"]');
    if (
      !confirmed?.checked ||
      confirmation?.value.trim() !== `APPLY COMPOSE STACK ${stack.id}` ||
      (requiresNetworkConfirmation &&
        networkConfirmation?.value.trim() !== `CHANGE STACK NETWORKS ${stack.id}`) ||
      (requiresVolumeConfirmation &&
        volumeConfirmation?.value.trim() !== `APPLY STACK VOLUMES ${stack.id}`) ||
      (selectedRemovals.size &&
        removalConfirmation?.value.trim() !== `REMOVE COMPOSE WORKLOADS ${stack.id}`)
    ) {
      feedback.textContent =
        'Review the changes and enter every required stack confirmation before applying.';
      feedback.hidden = false;
      return;
    }
    apply.disabled = true;
    previewButton.disabled = true;
    composeInput.disabled = true;
    feedback.hidden = true;
    if (migrationStatus) migrationStatus.hidden = true;
    try {
      const launcherUrls = new Map();
      for (const [id, input] of pendingLauncherInputs) {
        launcherUrls.set(id, input?.value.trim() || '');
      }
      const proxyConfigurations = new Map(
        [...pendingProxyConfigurations].map(([id, proxyEditor]) => [id, proxyEditor.read()]),
      );
      const result = await reconcileComposeWorkloads(
        reconciliationPlan,
        launcherUrls,
        selectedRemovals,
        removalConfirmation?.value.trim() || '',
        proxyConfigurations,
        (message) => {
          if (!migrationStatus) return;
          migrationStatus.textContent = message;
          migrationStatus.hidden = false;
        },
        composeInput.value,
      );
      toast(
        result.cleanupPending?.length
          ? `Compose stack ${stack.name} is active; cleanup for ${result.cleanupPending.length} stopped rollback container(s) can be finished from Applications.`
          : `Compose stack ${stack.name} updated and verified.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(
        error,
        'Compose update failed or its final state could not be verified. Inspect the stack before retrying.',
      );
      feedback.hidden = false;
      // An update can fail after a provider committed but lost its response. Require a fresh
      // read-only state check and a new preview instead of offering an immediate blind retry.
      apply.disabled = true;
      previewButton.disabled = false;
      composeInput.disabled = false;
      recoveryButton.hidden = false;
    }
  };

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  actions.append(cancel, previewButton, apply);
  form.append(documentField, feedback, recoveryButton, recoveryPanel, actions, preview);
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

export function renderComposeImportEditor(root, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import constrained Compose';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Preview a digest-pinned service diff, provide a launcher URL for new services, and optionally create internal VPN or external HTTPS proxy routes. External routes use the configured DNS-to-proxy transaction.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const source = document.createElement('label');
  source.className = 'ui-field';
  source.textContent = 'Compose file';
  const chooser = document.createElement('input');
  chooser.type = 'file';
  chooser.name = 'file';
  chooser.className = 'ui-field-control';
  chooser.required = true;
  chooser.accept = '.yml,.yaml,text/yaml,text/x-yaml';
  source.append(chooser);
  const runtimeLabel = document.createElement('label');
  runtimeLabel.className = 'ui-field';
  runtimeLabel.textContent = 'Runtime';
  const runtime = document.createElement('select');
  runtime.name = 'runtime';
  runtime.className = 'ui-field-control';
  // Offer only providers with the full set of operations used by Compose preview, deploy,
  // replacement/update, rollback, network reconciliation, and removal.
  for (const value of ['docker', 'podman'].filter((runtime) =>
    runtimeSupportsComposeReconciliation(runtimeOperations, runtime),
  )) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent =
      value === 'apple_container' ? 'Apple Container' : value[0].toUpperCase() + value.slice(1);
    runtime.append(option);
  }
  runtimeLabel.append(runtime);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  const prefixField = managerTextField('Identifier prefix', 'prefix', '', {
    required: true,
    pattern: '[A-Za-z0-9._-]+',
    placeholder: 'media',
  });
  const prefixInput = prefixField.querySelector('input');
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Import catalog entries';
  submit.disabled = runtime.options.length === 0;
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview reconciliation';
  previewButton.disabled = runtime.options.length === 0;
  // Keep the plan scoped to this editor instance; app.js is an ES module and cannot create an
  // implicit global when the user previews the Compose file.
  let reconciliationPlan = null;
  let previewRevision = 0;
  const invalidateComposePreview = () => {
    previewRevision += 1;
    reconciliationPlan = null;
    preview.replaceChildren();
    preview.hidden = true;
    feedback.hidden = true;
    previewButton.disabled = runtime.options.length === 0;
  };
  chooser.addEventListener('change', invalidateComposePreview);
  runtime.addEventListener('change', invalidateComposePreview);
  prefixInput.addEventListener('input', invalidateComposePreview);
  previewButton.onclick = async () => {
    const [file] = chooser.files || [];
    if (!file) {
      feedback.textContent = 'Choose a Compose file first.';
      feedback.hidden = false;
      return;
    }
    const requestRevision = ++previewRevision;
    reconciliationPlan = null;
    preview.replaceChildren();
    preview.hidden = true;
    previewButton.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 256 * 1024) throw new Error('Compose files are limited to 256 KiB.');
      const fields = new FormData(form);
      const selectedRuntime = String(fields.get('runtime'));
      const prefix = String(fields.get('prefix')).trim();
      const entries = await pluginOperation('apps.core', 'plan_compose', {
        runtime: selectedRuntime,
        prefix,
        document: await file.text(),
      });
      if (requestRevision !== previewRevision) return;
      const runtimePlugin = runtimePluginId(selectedRuntime);
      const [catalog, apps, stacks, inventory, networks, proxyRoutes] = await Promise.all([
        pluginOperation('apps.core', 'list_catalog', {}),
        pluginOperation('apps.core', 'list', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        state.visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      if (requestRevision !== previewRevision) return;
      if (state.visiblePluginIds?.has('vpn.reverse-proxy') && !Array.isArray(proxyRoutes)) {
        throw new Error('Reverse proxy returned an invalid publication list.');
      }
      reconciliationPlan = planComposeWorkloadChanges(
        entries,
        selectedRuntime,
        catalog,
        apps,
        inventory,
        stacks,
        prefix,
        networks,
      );
      preview.replaceChildren();
      const summary = document.createElement('p');
      summary.className = 'workspace-intro';
      summary.textContent =
        'Review the full service diff. Omitted services stay installed unless you select them below. Volumes omitted from YAML are retained; this action never purges volume data.';
      preview.append(summary);
      if (reconciliationPlan.nextStack && !reconciliationPlan.previousStack) {
        const stackNotice = document.createElement('p');
        stackNotice.className = 'hint';
        stackNotice.textContent = `Applying this Compose project will create the managed stack ${reconciliationPlan.nextStack.name} across ${reconciliationPlan.nextStack.networks.join(', ')}.`;
        preview.append(stackNotice);
      } else if (!reconciliationPlan.nextStack && !reconciliationPlan.previousStack) {
        const stackNotice = document.createElement('p');
        stackNotice.className = 'ui-alert ui-alert--warning';
        stackNotice.textContent =
          'These services do not share one declared network, so HomeKhelper cannot represent this project as a managed stack without changing its network isolation. Workloads can still be reconciled individually.';
        preview.append(stackNotice);
      }
      const proxyEditors = new Map();
      for (const item of reconciliationPlan.actions) {
        const row = document.createElement('div');
        row.className = 'ui-card';
        const label = document.createElement('strong');
        label.textContent = `${item.id}: ${item.action}`;
        row.append(label);
        const detail = document.createElement('p');
        detail.textContent =
          item.action === 'update'
            ? 'Image or deployment settings will change. Existing volumes omitted from the manifest remain attached.'
            : item.action === 'create'
              ? item.app
                ? 'The missing container will be recreated from its pinned catalog definition. Its existing launcher settings are preserved.'
                : 'A new container and launcher will be created.'
              : item.action === 'catalog'
                ? 'Catalog metadata will change; the running container will not be replaced.'
                : 'No changes.';
        row.append(detail);
        if (item.action === 'create' && !item.app) {
          const url = managerTextField('Launcher URL', `launcher-${item.id}`, '', {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          row.append(url);
        }
        const currentRoutes = (proxyRoutes || []).filter((route) => route?.app_id === item.id);
        if (currentRoutes.length) {
          const routeNote = document.createElement('p');
          routeNote.className = 'hint';
          routeNote.textContent =
            'Existing reverse-proxy routes are retained and synchronized with published ports. Edit their hostname or exposure in the reverse-proxy manager.';
          row.append(routeNote);
        } else {
          const proxyEditor = renderComposeProxyFields(item);
          if (proxyEditor) {
            row.append(proxyEditor.fieldset);
            proxyEditors.set(item.id, proxyEditor);
          }
        }
        preview.append(row);
      }
      if (reconciliationPlan.removalCandidates.length) {
        const removalTitle = document.createElement('h3');
        removalTitle.textContent = 'Services absent from this manifest';
        preview.append(removalTitle);
        const notice = document.createElement('p');
        notice.textContent =
          'These workloads are preserved by default. Select a service only if you explicitly want to remove its container, launcher, catalog entry, stack membership, and proxy routes. Managed volume data remains on disk.';
        preview.append(notice);
        for (const candidate of reconciliationPlan.removalCandidates) {
          const label = document.createElement('label');
          label.className = 'ui-field';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.dataset.composeRemoval = candidate.id;
          checkbox.className = 'ui-field-control';
          label.append(
            checkbox,
            document.createTextNode(
              ` Remove ${candidate.id}${candidate.orphan ? ' (out of sync)' : candidate.state ? ` (${candidate.state})` : ' (catalog only)'}`,
            ),
          );
          preview.append(label);
        }
        preview.append(
          managerTextField('Confirm selected removals', 'removal-confirmation', '', {
            placeholder: `REMOVE COMPOSE WORKLOADS ${prefix}`,
          }),
        );
      }
      const applyButton = document.createElement('button');
      applyButton.type = 'button';
      applyButton.className = 'ui-button ui-button--primary';
      applyButton.textContent = 'Apply reconciliation';
      applyButton.onclick = async () => {
        if (!form.reportValidity()) return;
        const planToApply = reconciliationPlan;
        if (!planToApply) return;
        applyButton.disabled = true;
        chooser.disabled = true;
        runtime.disabled = true;
        prefixInput.disabled = true;
        previewButton.disabled = true;
        submit.disabled = true;
        feedback.hidden = true;
        try {
          const launcherUrls = new Map();
          const proxyConfigurations = new Map();
          for (const item of planToApply.actions) {
            if (item.action === 'create' && !item.app) {
              const input = preview.querySelector(`[name="launcher-${CSS.escape(item.id)}"]`);
              launcherUrls.set(item.id, input?.value.trim() || '');
            }
            const proxyEditor = proxyEditors.get(item.id);
            if (proxyEditor) proxyConfigurations.set(item.id, proxyEditor.read());
          }
          const selectedRemovals = new Set(
            [...preview.querySelectorAll('[data-compose-removal]:checked')].map(
              (input) => input.dataset.composeRemoval,
            ),
          );
          const confirmation =
            preview.querySelector('[name="removal-confirmation"]')?.value.trim() || '';
          const result = await reconcileComposeWorkloads(
            planToApply,
            launcherUrls,
            selectedRemovals,
            confirmation,
            proxyConfigurations,
            () => {},
            await file.text(),
          );
          toast(
            result.cleanupPending?.length
              ? `Compose is active; cleanup for ${result.cleanupPending.length} stopped rollback container(s) can be finished from Applications.`
              : `Compose reconciled: ${result.created} created, ${result.updated} updated, ${result.unchanged} unchanged.`,
          );
          await renderAppsManager(root);
        } catch (error) {
          feedback.textContent = errorMessage(error, 'Compose reconciliation failed.');
          feedback.hidden = false;
          applyButton.disabled = false;
          chooser.disabled = false;
          runtime.disabled = false;
          prefixInput.disabled = false;
          previewButton.disabled = false;
          submit.disabled = false;
        }
      };
      preview.append(applyButton);
      preview.hidden = false;
    } catch (error) {
      if (requestRevision !== previewRevision) return;
      reconciliationPlan = null;
      preview.replaceChildren();
      preview.hidden = true;
      feedback.textContent = errorMessage(error, 'Could not plan Compose reconciliation.');
      feedback.hidden = false;
    } finally {
      if (requestRevision === previewRevision) previewButton.disabled = false;
    }
  };
  actions.append(cancel, previewButton, submit);
  if (!runtime.options.length) {
    const unavailable = document.createElement('p');
    unavailable.className = 'ui-alert ui-alert--danger';
    unavailable.textContent =
      'No installed Docker or Podman runtime exposes every operation required to preview, deploy, update, recover, and remove a Compose stack.';
    form.append(unavailable);
  }
  form.append(source, runtimeLabel, prefixField, feedback, actions, preview);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const [file] = chooser.files || [];
    if (!file) return;
    submit.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 256 * 1024) throw new Error('Compose files are limited to 256 KiB.');
      const fields = new FormData(form);
      const result = await importComposeCatalogWithRecovery(
        String(fields.get('runtime')),
        String(fields.get('prefix')).trim(),
        await file.text(),
      );
      const count = result.entries.length;
      toast(
        result.verifiedAfterUncertainResponse
          ? `Import response was unavailable; verified all ${count} catalog entr${count === 1 ? 'y' : 'ies'} are present.`
          : `Imported ${count} catalog entr${count === 1 ? 'y' : 'ies'}.`,
      );
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Compose import was rejected.');
      feedback.hidden = false;
      submit.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

export async function importComposeCatalogWithRecovery(
  runtime,
  prefix,
  document,
  invoke = pluginOperation,
) {
  const input = { runtime, prefix, document };
  try {
    const imported = await invoke('apps.core', 'import_compose', input);
    if (Array.isArray(imported)) {
      return { entries: imported, verifiedAfterUncertainResponse: false };
    }
    throw new Error('Compose import returned an invalid result.');
  } catch (firstError) {
    // The API makes Compose import idempotent for byte-for-byte equivalent typed entries. A
    // retry therefore reconciles a lost response without requiring separate catalog-view ACL.
    try {
      const imported = await invoke('apps.core', 'import_compose', input);
      if (!Array.isArray(imported)) throw new Error('Compose import returned an invalid result.');
      return { entries: imported, verifiedAfterUncertainResponse: true };
    } catch (retryError) {
      throw new Error(
        `${errorMessage(firstError, 'Compose import failed.')}; safe retry could not confirm it: ${errorMessage(retryError, 'import retry failed')}. Inspect the catalog before retrying.`,
      );
    }
  }
}

export function renderCatalogImportEditor(root) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import reviewed catalog';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Import a local JSON catalog bundle. Entries use immutable image digests and are inserted atomically; existing entries are never replaced.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const source = document.createElement('label');
  source.className = 'ui-field';
  source.textContent = 'Catalog bundle';
  const chooser = document.createElement('input');
  chooser.type = 'file';
  chooser.className = 'ui-field-control';
  chooser.required = true;
  chooser.accept = 'application/json,.json';
  source.append(chooser);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Import catalog';
  actions.append(cancel, submit);
  form.append(source, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const [file] = chooser.files || [];
    if (!file) return;
    submit.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 1024 * 1024) throw new Error('Catalog bundles are limited to 1 MiB.');
      const bundle = JSON.parse(await file.text());
      const entries = await pluginOperation('apps.core', 'import_catalog', bundle);
      toast(`Imported ${entries.length} catalog entr${entries.length === 1 ? 'y' : 'ies'}.`);
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Catalog import was rejected.');
      feedback.hidden = false;
      submit.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}
