// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { refreshServerDirectory } from '../admin/directory-tables.js';
import { showDirectoryContextMenu } from '../admin/directory-users.js';
import { renderPluginError } from '../admin/management-sections.js';
import { renderContainerManagement } from './container-management.js';
import { renderDockerHubDiscovery } from './docker-hub-store.js';
import {
  canEditInstalledComposeStack,
  confirmAdministratorElevation,
  loadRuntimeOperationSets,
  parseRuntimeNetworkNames,
  pluginOperation,
  runtimePluginId,
  runtimeSupports,
  runtimeSupportsStack,
} from './runtime.js';
import {
  buildInstalledStackComposeDocument,
  composeDependencyDefinitions,
  renderManagedVolumeRetirementWorkspace,
  runStackLifecycle,
} from './stack-lifecycle.js';
import { newManagedVolumePurgeRequestId, renderStackManagementEditor } from './stack-management.js';
import { renderStackEditor, stackNetworkIds } from './stack-membership.js';
import { renderCatalogDeploymentEditor } from '../catalog/deployment-editor.js';
import {
  renderCatalogImageUpdateEditor,
  renderCatalogPackageEditor,
} from '../catalog/package-editor.js';
import {
  renderCatalogImportEditor,
  renderComposeImportEditor,
  renderInstalledStackComposeEditor,
} from '../compose/editors.js';
import { renderComposeMigrationRecovery } from '../compose/migration-recovery.js';
import { json } from '../core/api.js';
import { hostAccessTokenKey, key, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { downloadTextFile } from '../files/core.js';
import { openAppDialog } from '../home/app-dialog.js';
import { createApplicationIcon, openApplication, refresh } from '../home/dashboard.js';
import { enhancePluginTables } from '../plugins/inventory.js';
import {
  pluginPages,
  pluginSectionForEntry,
  renderPluginCategoryWorkspace,
  workspaceGroupForPlugin,
} from '../plugins/nav.js';
import { errorMessage, toast } from '../shell/router.js';

function runtimeDisplayName(runtime) {
  if (runtime === 'docker') return 'Docker';
  if (runtime === 'podman') return 'Podman';
  if (runtime === 'apple_container') return 'Apple Container';
  return String(runtime || 'unknown').replaceAll('_', ' ');
}

function missingRuntimeOperationsMessage(runtimeOperations, runtime, operations, contextLabel) {
  const available = runtimeOperations.get(runtime);
  const label = runtimeDisplayName(runtime);
  if (!available) {
    return `${contextLabel} requires the ${label} runtime provider, which is not installed or unavailable on this host.`;
  }
  const missing = operations.filter((operation) => !available.has(operation));
  return `${contextLabel} requires ${label} runtime support for: ${missing.join(', ')}.`;
}

export async function renderAppsManager(root) {
  const initialAppsView = root.dataset.appsView || 'applications';
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = 'WORKLOADS';
  const h2 = document.createElement('h2');
  h2.textContent = 'Your apps';
  title.append(eyebrow, h2);
  const add = document.createElement('button');
  add.type = 'button';
  add.className = 'ui-button ui-button--ghost';
  add.textContent = 'Add launcher';
  add.onclick = () => openAppDialog();
  const headingActions = document.createElement('div');
  headingActions.className = 'header-actions';
  const addStack = document.createElement('button');
  addStack.type = 'button';
  addStack.className = 'ui-button ui-button--ghost';
  addStack.textContent = '+ Create stack';
  const importCompose = document.createElement('button');
  importCompose.type = 'button';
  importCompose.className = 'ui-button ui-button--ghost';
  importCompose.textContent = 'Import Compose';
  const importCatalog = document.createElement('button');
  importCatalog.type = 'button';
  importCatalog.className = 'ui-button ui-button--ghost';
  importCatalog.textContent = 'Import catalog';
  const discoverApps = document.createElement('button');
  discoverApps.type = 'button';
  discoverApps.className = 'ui-button ui-button--primary';
  discoverApps.textContent = 'Browse catalogue';
  discoverApps.onclick = () => selectAppsView('catalog');
  const moreActions = document.createElement('details');
  moreActions.className = 'apps-more-actions';
  const moreSummary = document.createElement('summary');
  moreSummary.className = 'ui-button ui-button--ghost';
  moreSummary.textContent = 'More actions';
  const moreMenu = document.createElement('div');
  moreMenu.className = 'apps-more-actions-menu';
  moreMenu.append(add, addStack, importCompose, importCatalog);
  moreActions.append(moreSummary, moreMenu);
  moreActions.addEventListener('click', (event) => {
    if (event.target.closest('button')) moreActions.open = false;
  });
  const searchWrap = document.createElement('label');
  searchWrap.className = 'file-search';
  searchWrap.append(icon('search'));
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Filter apps & stacks…';
  searchInput.setAttribute('aria-label', 'Filter apps and stacks');
  searchInput.oninput = () => {
    const q = searchInput.value.trim().toLowerCase();
    for (const card of applicationsView.querySelectorAll('.app-manager-card')) {
      const text = (card.dataset.searchText || card.textContent || '').toLowerCase();
      card.hidden = Boolean(q && !text.includes(q));
    }
  };
  searchWrap.append(searchInput);
  headingActions.append(searchWrap, discoverApps, moreActions);
  heading.append(title, headingActions);
  const runtimeOperations = await loadRuntimeOperationSets();
  const views = document.createElement('div');
  views.className = 'admin-directory-switch apps-workspace-switch';
  views.setAttribute('role', 'tablist');
  views.setAttribute('aria-label', 'Apps sections');
  if (typeof ui !== 'undefined') ui.wireTablistKeyboard?.(views);
  const applicationsView = document.createElement('section');
  applicationsView.className = 'apps-workspace-view';
  applicationsView.setAttribute('role', 'tabpanel');
  applicationsView.setAttribute('aria-label', 'My apps');
  const catalogView = document.createElement('section');
  catalogView.className = 'apps-workspace-view';
  catalogView.setAttribute('role', 'tabpanel');
  catalogView.setAttribute('aria-label', 'Application catalog');
  catalogView.hidden = true;
  const containersView = document.createElement('section');
  containersView.className = 'apps-workspace-view';
  containersView.setAttribute('role', 'tabpanel');
  containersView.setAttribute('aria-label', 'Container management');
  containersView.hidden = true;
  const publishedView = document.createElement('section');
  publishedView.className = 'apps-workspace-view';
  publishedView.setAttribute('role', 'tabpanel');
  publishedView.setAttribute('aria-label', 'Published services');
  publishedView.hidden = true;
  let publishedLoaded = false;
  const publishedPages = pluginPages().filter(
    ([plugin, item]) =>
      workspaceGroupForPlugin(plugin) === 'apps' &&
      pluginSectionForEntry(plugin, item) === 'published',
  );
  let containersLoaded = false;
  const viewButtons = [];
  const selectAppsView = (selectedView) => {
    root.dataset.appsView = selectedView;
    const showCatalog = selectedView === 'catalog';
    const showContainers = selectedView === 'containers';
    const showPublished = selectedView === 'published';
    applicationsView.hidden = showCatalog || showContainers || showPublished;
    catalogView.hidden = !showCatalog;
    containersView.hidden = !showContainers;
    publishedView.hidden = !showPublished;
    discoverApps.hidden = showCatalog || (apps.length === 0 && catalog.length === 0);
    moreActions.open = false;
    for (const [view, button] of viewButtons) {
      button.setAttribute('aria-pressed', String(view === selectedView));
    }
    if (showContainers && !containersLoaded) {
      containersLoaded = true;
      renderContainerManagement(containersView, runtimeOperations, runtimeNetworks).catch(
        (error) => {
          containersLoaded = false;
          renderPluginError(containersView, error);
        },
      );
    }
    if (showPublished && !publishedLoaded) {
      publishedLoaded = true;
      renderPluginCategoryWorkspace('apps', 'published', publishedView);
    }
  };
  for (const [view, label] of [
    ['applications', 'My apps'],
    ['catalog', 'Discover & install'],
    ...(runtimeSupports(runtimeOperations, 'docker', 'list') ||
    runtimeSupports(runtimeOperations, 'podman', 'list')
      ? [['containers', 'Containers']]
      : []),
    ...(publishedPages.length ? [['published', 'Published services']] : []),
  ]) {
    const button = ui.button(label, { variant: 'ghost' });
    button.setAttribute('role', 'tab');
    button.setAttribute('aria-pressed', String(view === 'applications'));
    button.onclick = () => selectAppsView(view);
    viewButtons.push([view, button]);
    views.append(button);
  }
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Install and manage workloads here. Dashboard shortcuts remain separate, so removing one never removes its running app.';
  applicationsView.append(intro);
  shell.append(heading, views, applicationsView, catalogView, containersView, publishedView);
  await renderComposeMigrationRecovery(applicationsView);
  const apps = await json('/api/v1/plugins/apps.core/operations/list', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  });
  let stacks = [];
  let catalog = [];
  const runtimeNetworks = [];
  try {
    stacks = await pluginOperation('apps.core', 'list_stacks', {});
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  try {
    catalog = await pluginOperation('apps.core', 'list_catalog', {});
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  for (const runtime of ['docker', 'podman', 'apple_container'].filter((runtime) =>
    runtimeSupports(runtimeOperations, runtime, 'list_networks'),
  )) {
    try {
      runtimeNetworks.push({
        runtime,
        networks: parseRuntimeNetworkNames(
          await pluginOperation(runtimePluginId(runtime), 'list_networks', {}),
        ),
      });
    } catch (error) {
      // Network inventory has its own capability. Do not leak it just because this user may
      // manage a launcher, and do not make the rest of Apps unusable when it is denied.
      if (error.status !== 403) throw error;
    }
  }
  const catalogIds = new Set(catalog.map((entry) => entry.id));
  const launcherApps = apps.filter((app) => !catalogIds.has(app.id));
  const grid = document.createElement('div');
  grid.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table app-launcher-table';
  table.setAttribute('aria-label', 'Application shortcuts');
  table.dataset.hasSearch = 'true';
  const thead = document.createElement('thead');
  thead.innerHTML =
    '<tr><th scope="col">Application</th><th scope="col">Address</th><th scope="col">Visibility</th><th scope="col">Actions</th></tr>';
  table.append(thead, document.createElement('tbody'));
  const body = table.tBodies[0];
  const search = ui.textField('Search shortcuts', 'app-launcher-search', {
    type: 'search',
    placeholder: 'Name or address…',
  });
  search.classList.add('admin-directory-search');
  search.querySelector('input').oninput = (event) => {
    const needle = event.currentTarget.value.trim().toLocaleLowerCase();
    for (const row of body.rows)
      row.hidden = needle && !row.textContent.toLocaleLowerCase().includes(needle);
  };
  if (!apps.length && !catalog.length) {
    const empty = ui.emptyState(
      'Nothing here yet',
      'Install an app from the catalogue or add a shortcut to a service you already run.',
      { icon: 'apps' },
    );
    const emptyActions = document.createElement('div');
    emptyActions.className = 'app-manager-controls';
    const emptyDiscover = ui.button('Browse catalogue', { variant: 'primary' });
    emptyDiscover.type = 'button';
    emptyDiscover.onclick = () => selectAppsView('catalog');
    const emptyLauncher = ui.button('Add launcher', { variant: 'ghost' });
    emptyLauncher.type = 'button';
    emptyLauncher.onclick = () => openAppDialog();
    emptyActions.append(emptyDiscover, emptyLauncher);
    empty.append(emptyActions);
    applicationsView.append(empty);
  } else if (launcherApps.length) {
    const shortcutsHeading = document.createElement('div');
    shortcutsHeading.className = 'section-title';
    const shortcutsTitle = document.createElement('h2');
    shortcutsTitle.textContent = 'Shortcuts';
    const shortcutsHint = document.createElement('span');
    shortcutsHint.className = 'hint';
    shortcutsHint.textContent = 'Links to services on your Home dashboard';
    shortcutsHeading.append(shortcutsTitle, shortcutsHint);
    applicationsView.append(shortcutsHeading, search, grid);
  }
  for (const app of launcherApps.sort((left, right) => left.name.localeCompare(right.name))) {
    const row = body.insertRow();
    row.className = app.enabled ? '' : 'disabled';
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = createApplicationIcon(app);
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = app.name;
    const state = document.createElement('span');
    state.textContent = app.enabled ? 'Visible on dashboard' : 'Hidden from dashboard';
    details.append(name, state);
    top.append(icon, details);
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const open = document.createElement('button');
    open.type = 'button';
    open.className = 'ui-button ui-button--ghost';
    open.textContent = 'Open';
    open.onclick = () => openApplication(app);
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'ui-button ui-button--ghost';
    edit.textContent = 'Edit';
    edit.onclick = () => openAppDialog(app);
    const visibility = document.createElement('button');
    visibility.type = 'button';
    visibility.className = 'ui-button ui-button--ghost';
    visibility.textContent = app.enabled ? 'Hide' : 'Show';
    visibility.onclick = async () => {
      visibility.disabled = true;
      try {
        await json('/api/v1/plugins/apps.core/operations/upsert', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ ...app, enabled: !app.enabled }),
        });
        await renderAppsManager(root);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Could not update launcher visibility.'));
        visibility.disabled = false;
      }
    };
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'ui-button ui-button--danger';
    remove.textContent = 'Remove';
    remove.onclick = async () => {
      if (
        !(await ui.confirm(
          'Remove launcher',
          `Remove the ${app.name} launcher? The app itself is not deleted.`,
          { confirmLabel: 'Remove', danger: true },
        ))
      )
        return;
      remove.disabled = true;
      try {
        await json('/api/v1/plugins/apps.core/operations/remove', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: app.id }),
        });
        toast('Application launcher removed');
        await renderAppsManager(root);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Could not remove this launcher.'));
        remove.disabled = false;
      }
    };
    controls.append(open, edit, visibility, remove);
    const appCell = row.insertCell();
    appCell.append(top);
    const address = row.insertCell();
    address.textContent = app.url || app.embed_url || '—';
    const visibilityCell = row.insertCell();
    visibilityCell.textContent = app.enabled ? 'Visible' : 'Hidden';
    const actionCell = row.insertCell();
    actionCell.append(controls);
    row.oncontextmenu = (event) =>
      showDirectoryContextMenu(
        event,
        [open, edit, visibility, remove].map((button) => ({
          label: button.textContent,
          run: () => button.click(),
        })),
      );
  }
  addStack.disabled = !['docker', 'podman', 'apple_container'].some((runtime) =>
    runtimeSupportsStack(runtimeOperations, runtime),
  );
  addStack.title = addStack.disabled
    ? 'No installed runtime supports the required network and lifecycle operations.'
    : 'Create an isolated application stack.';
  addStack.onclick = () => renderStackEditor(root, apps, catalog, runtimeOperations);
  importCompose.onclick = () => renderComposeImportEditor(root, runtimeOperations);
  importCatalog.onclick = () => {
    root.dataset.appsView = 'applications';
    renderCatalogImportEditor(root);
  };
  grid.append(table);
  if (state.visiblePluginIds?.has('docker-hub.store')) {
    catalogView.append(renderDockerHubDiscovery(root));
  } else {
    catalogView.append(
      ui.emptyState(
        'Docker Hub source unavailable',
        'The Docker Hub catalog provider is not installed or is not available to this account.',
        { icon: 'apps' },
      ),
    );
  }
  if (catalog.length) {
    const savedHeading = document.createElement('div');
    savedHeading.className = 'section-title';
    const savedTitle = document.createElement('h2');
    savedTitle.textContent = 'Workloads';
    const savedHint = document.createElement('span');
    savedHint.className = 'hint';
    savedHint.textContent = 'Installed apps and definitions ready to install';
    const savedSearch = document.createElement('input');
    savedSearch.type = 'search';
    savedSearch.className = 'ui-field-control';
    savedSearch.placeholder = 'Filter workloads and stacks…';
    savedSearch.setAttribute('aria-label', 'Filter workloads and stacks');
    savedHeading.append(savedTitle, savedHint, savedSearch);
    const catalogGrid = document.createElement('section');
    catalogGrid.className = 'apps-manager-grid';
    for (const entry of catalog.sort((left, right) => left.name.localeCompare(right.name))) {
      const card = document.createElement('article');
      card.className = 'ui-card ui-animate-in app-manager-card app-manager-definition';
      card.dataset.searchText =
        `${entry.name} ${entry.description || ''} ${entry.package?.image || ''} ${entry.runtime || ''}`.toLowerCase();
      const installedApp = apps.find((app) => app.id === entry.id);
      const installed = Boolean(installedApp);
      const identity = document.createElement('div');
      identity.className = 'app-manager-top';
      const icon = createApplicationIcon(
        { ...entry, url: installedApp?.url || installedApp?.embed_url },
        'app-icon app-manager-icon',
      );
      const identityText = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = entry.name;
      const state = document.createElement('span');
      state.className = installed ? 'app-manager-state is-installed' : 'app-manager-state';
      state.textContent = installed ? 'Installed' : 'Ready to install';
      identityText.append(name, state);
      identity.append(icon, identityText);
      const metadata = document.createElement('span');
      metadata.textContent = entry.package
        ? `${entry.runtime} · ${entry.package.image}`
        : `${entry.runtime} · metadata only`;
      metadata.className = 'app-manager-definition-image';
      const description = document.createElement('span');
      description.textContent = entry.description;
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const deploy = document.createElement('button');
      deploy.type = 'button';
      deploy.className = 'ui-button ui-button--primary';
      deploy.textContent = 'Install';
      const deploymentOperations = [
        'pull_image',
        'create',
        'start',
        'remove',
        ...(entry.runtime === 'docker' || entry.runtime === 'podman'
          ? ['preflight_pull', 'preflight_create']
          : []),
        ...(entry.package?.deployment?.depends_on?.length ? ['list'] : []),
        ...(entry.package?.deployment?.networks?.length ? ['ensure_network'] : []),
        ...(entry.runtime !== 'apple_container' && entry.package?.deployment?.networks?.length > 1
          ? ['connect_network']
          : []),
        ...(entry.runtime === 'docker' || entry.runtime === 'podman'
          ? entry.package?.deployment?.networks?.length
            ? ['preflight_network']
            : []
          : []),
      ];
      deploy.disabled =
        !['docker', 'podman', 'apple_container'].includes(entry.runtime) ||
        !entry.package ||
        !runtimeSupports(runtimeOperations, entry.runtime, ...deploymentOperations);
      deploy.title = deploy.disabled
        ? !['docker', 'podman', 'apple_container'].includes(entry.runtime)
          ? `Catalog deployment does not support the ${runtimeDisplayName(entry.runtime)} runtime.`
          : !entry.package
            ? 'This catalog entry is missing an immutable package definition.'
            : missingRuntimeOperationsMessage(
                runtimeOperations,
                entry.runtime,
                deploymentOperations,
                'Installing this catalog entry',
              )
        : 'Review and deploy this immutable workload.';
      deploy.onclick = async () => {
        try {
          if (state.currentSubject?.roles?.includes('administrator'))
            await refreshServerDirectory();
          let publicDnsZone = '';
          if (state.visiblePluginIds?.has('dns.cloudflare')) {
            try {
              const status = await pluginOperation('dns.cloudflare', 'status', {});
              if (status?.configured && typeof status.zone_name === 'string') {
                publicDnsZone = status.zone_name;
              }
            } catch (error) {
              if (error.status !== 403 && error.status !== 404) throw error;
            }
          }
          renderCatalogDeploymentEditor(
            root,
            entry,
            apps,
            catalog,
            stacks,
            runtimeNetworks,
            publicDnsZone,
          );
        } catch (error) {
          toast(errorMessage(error, 'Could not load user and group choices.'));
        }
      };
      const edit = document.createElement('button');
      edit.type = 'button';
      edit.className = 'ui-button ui-button--ghost';
      edit.textContent = 'Configure';
      edit.title = installed
        ? 'Edit the definition and safely replace the installed workload.'
        : 'Edit this catalog definition.';
      edit.onclick = () => renderCatalogPackageEditor(root, entry, installed);
      const update = document.createElement('button');
      update.type = 'button';
      update.className = 'ui-button ui-button--ghost';
      update.textContent = 'Update image';
      const requiredUpdateOperations = [
        'list',
        'list_networks',
        'preflight_pull',
        'preflight_create',
        'pull_image',
        'stop',
        'remove',
        'create',
        'start',
        'restart',
        ...(entry.package?.deployment?.networks?.length ? ['ensure_network'] : []),
        ...(entry.runtime !== 'apple_container' &&
        (entry.package?.deployment?.networks?.length || 0) > 1
          ? ['connect_network']
          : []),
      ];
      update.disabled =
        !installed ||
        !entry.package ||
        !runtimeSupports(runtimeOperations, entry.runtime, ...requiredUpdateOperations);
      update.title = !installed
        ? 'Deploy this catalog entry before updating its image.'
        : !runtimeSupports(runtimeOperations, entry.runtime, ...requiredUpdateOperations)
          ? 'The installed runtime does not support the complete update and rollback workflow.'
          : 'Pull a new immutable image, replace this workload, and retain its managed volumes.';
      update.onclick = () => renderCatalogImageUpdateEditor(root, entry);
      update.hidden = !installed;
      const managedVolumes = entry.package?.deployment?.volumes || [];
      const retirementRetryPrefix = `homekhelper.volume-retirement.${entry.id}.`;
      const pendingRetirementNames = Array.from({ length: localStorage.length }, (_, index) =>
        localStorage.key(index),
      )
        .filter((key) => key?.startsWith(retirementRetryPrefix))
        .map((key) => key.slice(retirementRetryPrefix.length));
      const retirementVolumeNames = [
        ...new Set([...managedVolumes.map((volume) => volume.name), ...pendingRetirementNames]),
      ];
      const retireData = document.createElement('button');
      retireData.type = 'button';
      retireData.className = 'ui-button ui-button--danger';
      retireData.textContent = 'Retire data…';
      retireData.hidden =
        !state.currentSubject?.roles?.includes('administrator') ||
        installed ||
        !['docker', 'podman'].includes(entry.runtime) ||
        !retirementVolumeNames.length;
      retireData.title =
        'Permanently remove an uninstalled app’s managed volume and its catalog declaration.';
      retireData.onclick = async () => {
        if (!state.currentSubject?.roles?.includes('administrator')) {
          toast('Administrator access is required to retire app data.');
          return;
        }
        try {
          await confirmAdministratorElevation();
          for (const volumeName of retirementVolumeNames) {
            const phrase = `RETIRE MANAGED VOLUME ${entry.id}/${volumeName}`;
            const typed = window.prompt(
              `This permanently deletes the managed data for ${entry.name} (${volumeName}) and removes its declaration. Type exactly:\n\n${phrase}`,
            );
            if (typed !== phrase) throw new Error('Volume retirement was cancelled.');
            const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
            const currentEntry = currentCatalog.find((candidate) => candidate.id === entry.id);
            if (!currentEntry) throw new Error('This app catalog entry no longer exists.');
            const retryKey = `${retirementRetryPrefix}${volumeName}`;
            let retry = null;
            try {
              retry = JSON.parse(localStorage.getItem(retryKey) || 'null');
            } catch {
              throw new Error(
                'The saved retirement retry record is unreadable; data was not changed.',
              );
            }
            const currentVolume = currentEntry.package?.deployment?.volumes?.find(
              (volume) => volume.name === volumeName,
            );
            if (!currentVolume && !retry?.expected_entry)
              throw new Error('This volume declaration has already changed.');
            const requestId = retry?.request_id || newManagedVolumePurgeRequestId();
            const expectedEntry = retry?.expected_entry || currentEntry;
            localStorage.setItem(
              retryKey,
              JSON.stringify({ request_id: requestId, expected_entry: expectedEntry }),
            );
            await json(
              `/api/v1/apps/catalog/${encodeURIComponent(entry.id)}/volumes/${encodeURIComponent(volumeName)}/retire`,
              {
                method: 'POST',
                headers: {
                  'content-type': 'application/json',
                  'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
                },
                body: JSON.stringify({
                  request_id: requestId,
                  expected_entry: expectedEntry,
                  confirmation: phrase,
                }),
              },
            );
            localStorage.removeItem(retryKey);
          }
          toast(`Managed data retired for ${entry.name}.`);
          await renderAppsManager(root);
        } catch (error) {
          toast(
            errorMessage(
              error,
              'Could not retire app data. Retry with the same request if the result is uncertain.',
            ),
          );
        }
      };
      const retireSources = document.createElement('button');
      retireSources.type = 'button';
      retireSources.className = 'ui-button ui-button--ghost';
      retireSources.textContent = 'Review migrated volumes';
      retireSources.hidden =
        !installed || !managedVolumes.length || !state.visiblePluginIds?.has('storage.core');
      retireSources.title = 'Review verified copies before explicitly retiring any old source.';
      retireSources.onclick = () => renderManagedVolumeRetirementWorkspace(root, entry);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'ui-button ui-button--danger';
      remove.textContent = 'Remove definition';
      remove.onclick = async () => {
        if (
          !(await ui.confirm(
            'Remove catalog entry',
            `Remove catalog entry ${entry.name}? No workload will be deleted.`,
            { confirmLabel: 'Remove', danger: true },
          ))
        )
          return;
        remove.disabled = true;
        try {
          await pluginOperation('apps.core', 'remove_catalog', { id: entry.id });
          toast('Catalog entry removed');
          await renderAppsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'Could not remove catalog entry.'));
          remove.disabled = false;
        }
      };
      if (installedApp) {
        const open = document.createElement('button');
        open.type = 'button';
        open.className = 'ui-button ui-button--ghost';
        open.textContent = 'Open';
        open.onclick = () => openApplication(installedApp);
        const containersBtn = ui.button('Containers', {
          variant: 'ghost',
          onClick: () => selectAppsView('containers'),
        });
        controls.append(open, containersBtn);
      }
      if (!installed) controls.append(deploy);
      controls.append(edit, update, retireData, retireSources, remove);
      card.append(identity, metadata, description, controls);
      catalogGrid.append(card);
    }
    applicationsView.append(savedHeading, catalogGrid);
  }
  if (stacks.length) {
    const stackHeading = document.createElement('div');
    stackHeading.className = 'section-title';
    const stackTitle = document.createElement('h2');
    stackTitle.textContent = 'Stacks';
    const stackHint = document.createElement('span');
    stackHint.className = 'hint';
    stackHint.textContent = 'Runtime and network boundaries';
    stackHeading.append(stackTitle, stackHint);
    const stackGrid = document.createElement('section');
    stackGrid.className = 'apps-manager-grid';
    for (const stack of stacks) {
      const card = document.createElement('article');
      card.className =
        'ui-card ui-card--interactive ui-animate-in app-manager-card' +
        (stack.enabled ? '' : ' disabled');
      card.dataset.searchText = `${stack.name} ${stack.runtime || ''}`.toLowerCase();
      const name = document.createElement('strong');
      name.textContent = stack.name;
      const metadata = document.createElement('span');
      metadata.textContent = `${stack.runtime.replaceAll('_', ' ')} · ${stackNetworkIds(stack).join(', ')} · ${stack.app_ids.length} app${stack.app_ids.length === 1 ? '' : 's'}`;
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      for (const [action, label] of [
        ['start', 'Start'],
        ['stop', 'Stop'],
        ['restart', 'Restart'],
      ]) {
        const lifecycle = document.createElement('button');
        lifecycle.type = 'button';
        lifecycle.className = 'ui-button ui-button--ghost';
        lifecycle.textContent = label;
        const stackHasDependencies = stack.app_ids.some((id) => {
          const entry = catalog.find((candidate) => candidate.id === id);
          return composeDependencyDefinitions(entry?.package?.deployment).length > 0;
        });
        const requiredOperations = [action, 'list', ...(stackHasDependencies ? ['inspect'] : [])];
        lifecycle.disabled = !runtimeSupports(
          runtimeOperations,
          stack.runtime,
          ...requiredOperations,
        );
        lifecycle.title = lifecycle.disabled
          ? stackHasDependencies &&
            runtimeOperations.get(stack.runtime) &&
            !runtimeSupports(runtimeOperations, stack.runtime, 'list', 'inspect')
            ? `Stack ${label.toLowerCase()} requires ${runtimeDisplayName(stack.runtime)} runtime inventory and inspection support (list, inspect) to verify dependency readiness.`
            : missingRuntimeOperationsMessage(
                runtimeOperations,
                stack.runtime,
                requiredOperations,
                `Stack ${label.toLowerCase()}`,
              )
          : '';
        lifecycle.onclick = () => runStackLifecycle(root, stack, action, lifecycle);
        controls.append(lifecycle);
      }
      const manage = document.createElement('button');
      manage.type = 'button';
      manage.className = 'ui-button ui-button--primary';
      manage.textContent = 'Manage workloads';
      manage.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
      const composeEdit = document.createElement('button');
      composeEdit.type = 'button';
      composeEdit.className = 'ui-button ui-button--ghost';
      composeEdit.textContent = 'Edit Compose';
      composeEdit.disabled = !canEditInstalledComposeStack(runtimeOperations, stack.runtime);
      composeEdit.title = composeEdit.disabled
        ? 'Compose stack editing requires an installed Docker or Podman provider with inventory access.'
        : 'Load the installed stack definition, review changes, and apply them safely.';
      composeEdit.onclick = () =>
        renderInstalledStackComposeEditor(root, stack, catalog, runtimeOperations);
      const exportCompose = document.createElement('button');
      exportCompose.type = 'button';
      exportCompose.className = 'ui-button ui-button--ghost';
      exportCompose.textContent = 'Export Compose';
      exportCompose.disabled = !['docker', 'podman'].includes(stack.runtime);
      exportCompose.title = exportCompose.disabled
        ? 'Compose export currently supports Docker and Podman stacks.'
        : 'Download a safe Compose definition containing immutable images and SecretStore references.';
      exportCompose.onclick = () => {
        try {
          const documentText = buildInstalledStackComposeDocument(stack, catalog);
          downloadTextFile(`${stack.id}.compose.yaml`, documentText, 'application/yaml');
          toast(`Compose definition for ${stack.name} downloaded.`);
        } catch (error) {
          toast(errorMessage(error, 'Could not export this Compose stack.'));
        }
      };
      const edit = document.createElement('button');
      edit.type = 'button';
      edit.className = 'ui-button ui-button--ghost';
      edit.textContent = 'Edit stack';
      edit.disabled =
        stack.runtime === 'apple_container' ||
        !runtimeSupports(runtimeOperations, stack.runtime, 'connect_network', 'disconnect_network');
      edit.title = edit.disabled
        ? 'This runtime cannot safely change stack membership after deployment.'
        : 'Change the stack name or its network members.';
      edit.onclick = () => renderStackEditor(root, apps, catalog, runtimeOperations, stack);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'ui-button ui-button--danger';
      remove.textContent = 'Remove stack';
      remove.onclick = async () => {
        if (
          !(await ui.confirm(
            'Remove stack',
            `Remove stack ${stack.name}? Workloads are left unchanged.`,
            { confirmLabel: 'Remove stack', danger: true },
          ))
        )
          return;
        remove.disabled = true;
        try {
          // A stack may be removed as metadata while its workloads keep running. Their shared
          // network is therefore intentionally retained; deleting it here would either fail for
          // active containers or sever those workloads from each other.
          await pluginOperation('apps.core', 'remove_stack', { id: stack.id });
          toast('Application stack metadata removed; workloads and network were retained');
          await renderAppsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'Could not remove application stack.'));
          remove.disabled = false;
        }
      };
      controls.append(manage, composeEdit, exportCompose, edit, remove);
      card.oncontextmenu = (event) => {
        ui.contextMenu.open(
          event,
          [
            {
              label: 'Manage workloads',
              icon: 'grid',
              onSelect: () => renderStackManagementEditor(root, stack, catalog, runtimeOperations),
            },
            {
              label: 'Start stack',
              icon: 'apps',
              disabled: !runtimeSupports(runtimeOperations, stack.runtime, 'start', 'list'),
              onSelect: () => runStackLifecycle(root, stack, 'start', card),
            },
            {
              label: 'Stop stack',
              icon: 'warning',
              disabled: !runtimeSupports(runtimeOperations, stack.runtime, 'stop', 'list'),
              onSelect: () => runStackLifecycle(root, stack, 'stop', card),
            },
            {
              label: 'Restart stack',
              icon: 'refresh',
              disabled: !runtimeSupports(runtimeOperations, stack.runtime, 'restart', 'list'),
              onSelect: () => runStackLifecycle(root, stack, 'restart', card),
            },
            { separator: true },
            {
              label: 'Edit Compose',
              icon: 'code',
              disabled: composeEdit.disabled,
              onSelect: () => composeEdit.click(),
            },
          ],
          { label: stack.name, invoker: card },
        );
      };
      card.append(name, metadata, controls);
      stackGrid.append(card);
    }
    applicationsView.append(stackHeading, stackGrid);
  }
  const filterInput = applicationsView.querySelector('input[type="search"]');
  if (filterInput) {
    filterInput.oninput = () => {
      const q = filterInput.value.trim().toLowerCase();
      for (const card of applicationsView.querySelectorAll('.app-manager-card[data-search-text]')) {
        card.hidden = Boolean(q && !card.dataset.searchText.includes(q));
      }
    };
  }
  enhancePluginTables(shell);
  root.append(shell);
  selectAppsView(
    viewButtons.some(([view]) => view === initialAppsView) ? initialAppsView : 'applications',
  );
}
