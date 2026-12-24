// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderAppsManager } from '../apps/manager.js';
import {
  parseRuntimeContainerState,
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimePluginId,
  unsupportedContainerDeviceRequest,
} from '../apps/runtime.js';
import {
  applyAppsFormPrimitives,
  managerTextField,
  stackNetworkIds,
} from '../apps/stack-membership.js';
import { deploymentEditor } from './deployment-editor.js';
import { catalogWorkloadCreateInput } from './proxy.js';
import { updateCatalogWorkloadWithRollback } from './volume-migration.js';
import { state } from '../core/state.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

export function renderCatalogPackageEditor(root, entry, installed) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Edit ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent = installed
    ? 'Changes to the image or deployment replace the running container. HomeKhelper keeps managed data and attempts to restore the previous definition if the replacement fails. Launcher URLs and existing reverse-proxy routes are not changed here.'
    : 'Update the catalog metadata and reviewed deployment definition. The entry is not deployed until you choose Deploy.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const name = managerTextField('Application name', 'name', entry.name, {
    required: true,
    type: 'text',
  });
  name.querySelector('input').maxLength = 128;
  const description = managerTextField('Description', 'description', entry.description, {
    type: 'text',
  });
  description.querySelector('input').maxLength = 2048;
  const fields = [name, description];
  let imageInput = null;
  let deploymentInput = null;
  if (entry.package) {
    const imageField = managerTextField(
      'Immutable OCI image digest',
      'image',
      entry.package.image,
      {
        required: true,
        type: 'text',
        pattern: '.+@sha256:[a-fA-F0-9]{64}',
        placeholder: 'registry.example/app@sha256:…',
      },
    );
    imageInput = imageField.querySelector('input');
    imageInput.maxLength = 1024;
    const advancedDeployment = document.createElement('details');
    advancedDeployment.className = 'deployment-advanced';
    const advancedSummary = document.createElement('summary');
    advancedSummary.textContent = 'Advanced deployment options';
    const deploymentLabel = document.createElement('label');
    deploymentLabel.className = 'ui-field';
    deploymentLabel.textContent = 'Deployment definition (JSON)';
    deploymentInput = document.createElement('textarea');
    deploymentInput.className = 'ui-field-control';
    deploymentInput.name = 'deployment';
    deploymentInput.rows = 12;
    deploymentInput.spellcheck = false;
    deploymentInput.value = JSON.stringify(entry.package.deployment || {}, null, 2);
    const deploymentControls = deploymentEditor(deploymentInput, entry.runtime);
    deploymentLabel.append(deploymentInput);
    advancedDeployment.append(advancedSummary, deploymentLabel);
    fields.push(imageField, deploymentControls, advancedDeployment);
  }
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.hidden = !installed || !entry.package;
  warning.textContent =
    'The app may be unavailable briefly during replacement. Existing managed volumes are retained; new volume declarations are not removed if you later roll back.';
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const migrationStatus = document.createElement('p');
  migrationStatus.className = 'hint';
  migrationStatus.setAttribute('role', 'status');
  migrationStatus.setAttribute('aria-live', 'polite');
  migrationStatus.hidden = true;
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
  submit.textContent = installed ? 'Save and apply' : 'Save definition';
  actions.append(cancel, submit);
  form.append(...fields, warning, feedback, migrationStatus, actions);
  applyAppsFormPrimitives(form);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const nextEntry = {
      ...entry,
      name: String(fields.get('name')).trim(),
      description: String(fields.get('description')).trim(),
    };
    if (!nextEntry.name || nextEntry.name.length > 128 || nextEntry.description.length > 2048) {
      feedback.textContent = 'Enter a name and a description within the displayed limits.';
      feedback.hidden = false;
      return;
    }
    if (entry.package) {
      const nextImage = imageInput.value.trim();
      if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(nextImage) || nextImage.length > 1024) {
        feedback.textContent =
          'Enter an OCI image reference pinned to a 64-character SHA-256 digest.';
        feedback.hidden = false;
        return;
      }
      let nextDeployment;
      try {
        if (!deploymentInput.checkValidity()) {
          throw new Error(deploymentInput.validationMessage || 'Review the deployment fields.');
        }
        nextDeployment = JSON.parse(deploymentInput.value);
        if (
          nextDeployment === null ||
          Array.isArray(nextDeployment) ||
          typeof nextDeployment !== 'object'
        ) {
          throw new Error('Deployment settings must be a JSON object.');
        }
      } catch (error) {
        feedback.textContent = errorMessage(error, 'Deployment settings are not valid JSON.');
        feedback.hidden = false;
        return;
      }
      nextEntry.package = {
        ...entry.package,
        image: nextImage,
        deployment: nextDeployment,
      };
    }

    submit.disabled = true;
    cancel.disabled = true;
    feedback.hidden = true;
    migrationStatus.hidden = true;
    try {
      if (
        installed &&
        entry.package &&
        JSON.stringify(entry.package) !== JSON.stringify(nextEntry.package)
      ) {
        const nextDeployment = nextEntry.package.deployment || {};
        const unsupported = [
          ...unsupportedContainerDeviceRequest(nextDeployment, entry.runtime),
          ...(nextDeployment.requested_capabilities?.length ? ['extra runtime capabilities'] : []),
          ...(nextDeployment.networks || [])
            .filter((network) => network.exposure && network.exposure !== 'internal')
            .map((network) => `network exposure (${network.name})`),
        ];
        if (unsupported.length) {
          throw new Error(
            `Applying this definition is blocked until these settings are supported by the runtime: ${unsupported.join(', ')}.`,
          );
        }
        const runtimePlugin = runtimePluginId(entry.runtime);
        const nextVolumesByName = new Map(
          (nextDeployment.volumes || []).map((volume) => [volume.name, volume]),
        );
        const volumeCopies = (entry.package?.deployment?.volumes || []).filter((volume) => {
          const next = nextVolumesByName.get(volume.name);
          return next && (volume.storage_root || 'default') !== (next.storage_root || 'default');
        });
        const migrationDetails = volumeCopies
          .map((volume) => {
            const next = nextVolumesByName.get(volume.name);
            const source = volume.storage_root || 'default';
            const target = next.storage_root || 'default';
            const compression = next.btrfs_compression || 'default compression';
            return `${volume.name}: ${source} → ${target} (${compression})`;
          })
          .join('\n');
        const message = volumeCopies.length
          ? `Apply the revised ${entry.name} workload? The container will be replaced and briefly unavailable. These managed volumes will be copied; the source data is retained:\n\n${migrationDetails}\n\nNo source volume will be deleted.`
          : `Apply the revised ${entry.name} workload? The container will be replaced and existing managed data will be retained.`;
        if (!window.confirm(message)) {
          submit.disabled = false;
          cancel.disabled = false;
          return;
        }
        await updateCatalogWorkloadWithRollback(entry, nextEntry, runtimePlugin, (message) => {
          migrationStatus.textContent = message;
          migrationStatus.hidden = false;
        });
      } else {
        await pluginOperation('apps.core', 'upsert_catalog', nextEntry);
      }
      toast(installed ? `${nextEntry.name} definition saved.` : 'Catalog definition saved.');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Could not save this catalog definition.');
      feedback.hidden = false;
      submit.disabled = false;
      cancel.disabled = false;
    }
  };
  editor.append(title, help, form);
  root.append(editor);
}

export function dockerHubRepositoryFromDigest(image) {
  if (typeof image !== 'string') return null;
  const match = image.match(/^(.+)@sha256:[a-fA-F0-9]{64}$/);
  if (!match) return null;
  let repository = match[1];
  if (repository.startsWith('docker.io/')) repository = repository.slice('docker.io/'.length);
  if (repository.startsWith('index.docker.io/')) {
    repository = repository.slice('index.docker.io/'.length);
  }
  const parts = repository.split('/');
  if (parts.length === 1) parts.unshift('library');
  if (
    parts.length !== 2 ||
    parts.some(
      (part) =>
        !part || part.length > 128 || !/^[a-z0-9._-]+$/.test(part) || part === '.' || part === '..',
    ) ||
    parts[0].includes('.') ||
    parts[0].includes(':')
  ) {
    return null;
  }
  return parts.join('/');
}

export async function readCatalogImageUpdateSnapshot(entry, runtimePlugin) {
  const [catalog, apps, inventory] = await Promise.all([
    pluginOperation('apps.core', 'list_catalog', {}),
    pluginOperation('apps.core', 'list', {}),
    pluginOperation(runtimePlugin, 'list', {}),
  ]);
  if (!Array.isArray(catalog) || !Array.isArray(apps)) {
    throw new Error('Apps returned an invalid catalog or launcher inventory.');
  }
  const currentEntry = catalog.find((candidate) => candidate?.id === entry.id) || null;
  const launcher = apps.find((candidate) => candidate?.id === entry.id) || null;
  const runtimeName = runtimeNameForDeployment(entry.package?.deployment);
  const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, entry.id, runtimeName);
  const runtimePresent = runtimeIdentity !== null;
  const runtimeState = runtimePresent
    ? parseRuntimeContainerState(inventory, runtimeName || entry.id)
    : 'missing';
  let stacks = null;
  try {
    const result = await pluginOperation('apps.core', 'list_stacks', {});
    if (!Array.isArray(result)) throw new Error('Apps returned an invalid stack inventory.');
    stacks = result.filter(
      (stack) => Array.isArray(stack.app_ids) && stack.app_ids.includes(entry.id),
    );
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  let routes = [];
  if (state.visiblePluginIds?.has('vpn.reverse-proxy')) {
    const result = await pluginOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(result))
      throw new Error('Reverse proxy returned an invalid publication list.');
    routes = result.filter((route) => route?.app_id === entry.id);
  }
  return {
    catalogEntry: currentEntry,
    launcher,
    runtimeState,
    stacks,
    routes,
  };
}

export function catalogImageUpdatePreviewRows(entry, nextImage, snapshot) {
  const deployment = entry.package?.deployment || {};
  const volumes = (deployment.volumes || []).map((volume) => {
    const storage = volume.storage_root || 'default root';
    const compression = volume.btrfs_compression || 'default compression';
    return `${volume.name} → ${volume.mount_path} · ${storage} · ${compression}`;
  });
  const stacks =
    snapshot.stacks === null
      ? 'Stack membership hidden by current permissions.'
      : snapshot.stacks.length
        ? snapshot.stacks.map((stack) => stack.name || stack.id).join(', ')
        : 'Not a member of a managed stack.';
  const routes = snapshot.routes.length
    ? snapshot.routes
        .map((route) => `${route.hostname} · ${route.mode} · port ${route.upstream_port}`)
        .join('; ')
    : 'No managed reverse-proxy routes.';
  return [
    ['Current image', entry.package.image],
    ['Candidate image', nextImage],
    ['Runtime state', snapshot.runtimeState],
    ['Stack membership', stacks],
    ['Managed volumes retained', volumes.join('; ') || 'No managed volumes declared.'],
    [
      'Launcher preserved',
      snapshot.launcher
        ? `${snapshot.launcher.name} · ${snapshot.launcher.url}`
        : 'Launcher unavailable.',
    ],
    ['Proxy routes preserved', routes],
  ];
}

export function catalogImageUpdateRecoveryMessage(entry, nextEntry, before, after) {
  const expectedStacks =
    before.stacks === null ? null : before.stacks.map((stack) => stack.id).sort();
  const actualStacks = after.stacks === null ? null : after.stacks.map((stack) => stack.id).sort();
  const stableMetadata =
    JSON.stringify(after.catalogEntry?.package?.deployment || {}) ===
      JSON.stringify(entry.package?.deployment || {}) &&
    after.launcher?.url === before.launcher?.url &&
    JSON.stringify(actualStacks) === JSON.stringify(expectedStacks) &&
    JSON.stringify(after.routes) === JSON.stringify(before.routes);
  if (
    after.catalogEntry?.package?.image === entry.package.image &&
    after.runtimeState === before.runtimeState &&
    stableMetadata
  ) {
    return 'The previous image, runtime state, stack membership, volumes, launcher, and proxy routes are verified. You can retry after resolving the reported cause.';
  }
  const expectedCandidateState = before.runtimeState === 'running' ? 'running' : 'stopped';
  if (
    after.catalogEntry?.package?.image === nextEntry.package.image &&
    after.runtimeState === expectedCandidateState &&
    stableMetadata
  ) {
    return 'The candidate image appears committed and its stack, volumes, launcher, and proxy routes are intact. Do not retry; reload Apps and inspect the workload.';
  }
  return `Recovery needs inspection. Catalog image: ${after.catalogEntry?.package?.image || 'missing'}; runtime: ${after.runtimeState}; launcher: ${after.launcher?.url || 'missing'}; stack or proxy metadata differs from the preview.`;
}

export function catalogImageUpdateSnapshotMatches(before, after) {
  const normalizeRoutes = (routes) =>
    (routes || [])
      .map((route) => ({
        id: route?.id,
        app_id: route?.app_id,
        hostname: route?.hostname,
        mode: route?.mode,
        upstream_port: route?.upstream_port,
      }))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
  const normalizeStacks = (stacks) =>
    stacks === null
      ? null
      : stacks
          .map((stack) => ({
            id: stack.id,
            name: stack.name,
            runtime: stack.runtime,
            networks: stackNetworkIds(stack),
            app_ids: [...(stack.app_ids || [])].sort(),
          }))
          .sort((left, right) => String(left.id).localeCompare(String(right.id)));
  return (
    JSON.stringify(before.catalogEntry) === JSON.stringify(after.catalogEntry) &&
    before.runtimeState === after.runtimeState &&
    JSON.stringify(before.launcher) === JSON.stringify(after.launcher) &&
    JSON.stringify(normalizeStacks(before.stacks)) ===
      JSON.stringify(normalizeStacks(after.stacks)) &&
    JSON.stringify(normalizeRoutes(before.routes)) === JSON.stringify(normalizeRoutes(after.routes))
  );
}

export function renderCatalogImageUpdateEditor(root, entry) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const runtime = entry.runtime;
  const runtimePlugin = runtimePluginId(runtime);
  const unsupported = [
    ...unsupportedContainerDeviceRequest(deployment, runtime),
    ...(deployment.requested_capabilities?.length ? ['extra runtime capabilities'] : []),
    ...networks
      .filter((network) => network.exposure && network.exposure !== 'internal')
      .map((network) => [`network exposure (${network.name})`]),
  ].flat();

  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Update ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Pull a digest-pinned image, replace the container with the same declared ports, networks, and managed volumes, and preserve whether the workload was running. If replacement fails, HomeKhelper attempts to recreate the previous image and state.';
  editor.append(title, help);

  if (unsupported.length) {
    const warning = document.createElement('p');
    warning.className = 'ui-alert ui-alert--danger';
    warning.textContent = `Update is blocked because this workload requests unsupported settings: ${unsupported.join(', ')}. No runtime changes were made.`;
    const back = document.createElement('button');
    back.type = 'button';
    back.className = 'ui-button ui-button--ghost';
    back.textContent = 'Back to applications';
    back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
    editor.append(warning, back);
    root.append(editor);
    return;
  }

  const form = document.createElement('form');
  form.className = 'manager-form';
  const current = document.createElement('p');
  current.className = 'hint';
  current.textContent = `Current image: ${entry.package.image}`;
  const imageField = managerTextField('New immutable image digest', 'image', '', {
    required: true,
    type: 'text',
    pattern: '.+@sha256:[a-fA-F0-9]{64}',
    placeholder: 'registry.example/app@sha256:…',
  });
  const imageInput = imageField.querySelector('input');
  imageInput.maxLength = 1024;
  const dockerHubRepository = dockerHubRepositoryFromDigest(entry.package.image);
  let tagRequestId = 0;
  let previewSnapshot = null;
  let previewEntry = null;
  let updateRequestId = 0;
  const imageDiscovery = document.createElement('section');
  imageDiscovery.className = 'ui-card';
  const discoveryTitle = document.createElement('h3');
  discoveryTitle.textContent = 'Available Docker Hub versions';
  const discoveryHelp = document.createElement('p');
  discoveryHelp.className = 'hint';
  discoveryHelp.textContent = dockerHubRepository
    ? `Check recent tags for ${dockerHubRepository}. A selected tag is resolved to an immutable digest before it can be previewed.`
    : 'This image is not a recognizable Docker Hub digest. Enter another immutable digest manually.';
  const discover = document.createElement('button');
  discover.type = 'button';
  discover.className = 'ui-button ui-button--secondary';
  discover.textContent = 'Check for image updates';
  discover.disabled = !dockerHubRepository || !state.visiblePluginIds?.has('docker-hub.store');
  discover.title = discover.disabled
    ? !dockerHubRepository
      ? 'Automatic tag discovery is available for Docker Hub images.'
      : 'Install and enable the Docker Hub store plugin to discover tags.'
    : '';
  const tagResults = document.createElement('div');
  tagResults.className = 'docker-hub-results';
  const discoveryFeedback = document.createElement('p');
  discoveryFeedback.className = 'hint';
  discoveryFeedback.setAttribute('role', 'status');
  imageDiscovery.append(discoveryTitle, discoveryHelp, discover, discoveryFeedback, tagResults);
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview update';
  const preview = document.createElement('section');
  preview.className = 'ui-card manager-update-preview';
  preview.hidden = true;
  const reviewLabel = document.createElement('label');
  reviewLabel.className = 'field-label checkbox-field';
  const reviewed = document.createElement('input');
  reviewed.type = 'checkbox';
  const reviewText = document.createTextNode(
    ' I reviewed the image, workload state, managed volumes, launcher, stack, and proxy details.',
  );
  reviewLabel.append(reviewed, reviewText);
  const confirmation = managerTextField('Confirmation', 'update-confirmation', '', {
    placeholder: `UPDATE APP ${entry.id}`,
    autocomplete: 'off',
  });
  const confirmationInput = confirmation.querySelector('input');
  preview.append(reviewLabel, confirmation);
  const recoveryButton = document.createElement('button');
  recoveryButton.type = 'button';
  recoveryButton.className = 'ui-button ui-button--ghost';
  recoveryButton.textContent = 'Inspect recovery state';
  recoveryButton.hidden = true;
  const recoveryStatus = document.createElement('p');
  recoveryStatus.className = 'ui-alert ui-alert--warning';
  recoveryStatus.hidden = true;
  recoveryStatus.setAttribute('role', 'status');
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.textContent =
    'The workload will be briefly unavailable. This changes only the immutable image: stack membership, declared volumes, launcher URL, and proxy routes are retained. Managed data is never purged.';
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
  submit.textContent = 'Pull and update';
  submit.disabled = true;
  actions.append(cancel, submit);
  form.append(
    current,
    imageField,
    imageDiscovery,
    previewButton,
    preview,
    warning,
    feedback,
    recoveryButton,
    recoveryStatus,
    actions,
  );
  applyAppsFormPrimitives(form);

  const updateSubmitState = () => {
    submit.disabled =
      !previewEntry ||
      !reviewed.checked ||
      confirmationInput.value.trim() !== `UPDATE APP ${entry.id}` ||
      imageInput.value.trim() !== previewEntry.package.image;
  };
  const invalidatePreview = () => {
    previewSnapshot = null;
    previewEntry = null;
    preview.hidden = true;
    reviewed.checked = false;
    confirmationInput.value = '';
    feedback.hidden = true;
    updateSubmitState();
  };
  imageInput.addEventListener('input', invalidatePreview);
  reviewed.addEventListener('change', updateSubmitState);
  confirmationInput.addEventListener('input', updateSubmitState);

  discover.onclick = async () => {
    if (!dockerHubRepository || discover.disabled) return;
    const requestId = ++tagRequestId;
    discover.disabled = true;
    tagResults.replaceChildren();
    discoveryFeedback.textContent = 'Loading recent tags from Docker Hub…';
    try {
      const tags = await pluginOperation('docker-hub.store', 'tags', {
        repository: dockerHubRepository,
      });
      if (requestId !== tagRequestId) return;
      if (!Array.isArray(tags)) throw new Error('Docker Hub returned an invalid tag list.');
      discoveryFeedback.textContent = tags.length
        ? `${tags.length} recent tag${tags.length === 1 ? '' : 's'} found. Select one to resolve its digest.`
        : 'No recent tags were found.';
      for (const item of tags) {
        if (
          typeof item?.name !== 'string' ||
          !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(item.name)
        ) {
          continue;
        }
        const row = document.createElement('article');
        row.className = 'docker-hub-result';
        const details = document.createElement('div');
        const tagName = document.createElement('strong');
        tagName.textContent = item.name;
        const lastUpdated = document.createElement('span');
        lastUpdated.textContent = item.last_updated
          ? `Updated ${item.last_updated}`
          : 'Update date unavailable';
        details.append(tagName, lastUpdated);
        const choose = document.createElement('button');
        choose.type = 'button';
        choose.className = 'ui-button ui-button--ghost';
        choose.textContent = 'Resolve and preview';
        choose.onclick = async () => {
          const resolveRequest = ++tagRequestId;
          choose.disabled = true;
          discoveryFeedback.textContent = `Resolving ${item.name} to an immutable digest…`;
          try {
            const result = await pluginOperation('docker-hub.store', 'resolve', {
              repository: dockerHubRepository,
              tag: item.name,
            });
            if (resolveRequest !== tagRequestId) return;
            if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(result?.image || '')) {
              throw new Error('Docker Hub did not return a valid immutable digest.');
            }
            imageInput.value = result.image;
            invalidatePreview();
            discoveryFeedback.textContent = `${item.name} resolved. Preview the update before applying it.`;
          } catch (error) {
            if (resolveRequest === tagRequestId) {
              discoveryFeedback.textContent = errorMessage(error, 'Could not resolve this tag.');
            }
          } finally {
            if (resolveRequest === tagRequestId) choose.disabled = false;
          }
        };
        row.append(details, choose);
        tagResults.append(row);
      }
    } catch (error) {
      if (requestId === tagRequestId) {
        discoveryFeedback.textContent = errorMessage(error, 'Could not list Docker Hub tags.');
      }
    } finally {
      if (requestId === tagRequestId) discover.disabled = false;
    }
  };

  previewButton.onclick = async () => {
    const nextImage = imageInput.value.trim();
    if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(nextImage) || nextImage.length > 1024) {
      feedback.textContent = 'Enter or resolve an OCI image reference pinned to a SHA-256 digest.';
      feedback.hidden = false;
      return;
    }
    if (nextImage === entry.package.image) {
      feedback.textContent = 'This digest is already installed.';
      feedback.hidden = false;
      return;
    }
    previewButton.disabled = true;
    feedback.hidden = true;
    try {
      const nextEntry = {
        ...entry,
        package: { ...entry.package, image: nextImage },
      };
      const snapshot = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      if (JSON.stringify(snapshot.catalogEntry) !== JSON.stringify(entry)) {
        throw new Error('The catalog definition changed. Reload Apps before updating this image.');
      }
      if (!snapshot.launcher) {
        throw new Error('The installed workload has no launcher record to preserve.');
      }
      await pluginOperation('apps.core', 'preflight_catalog', { id: entry.id });
      await pluginOperation(runtimePlugin, 'preflight_pull', { image: nextImage });
      await pluginOperation(
        runtimePlugin,
        'preflight_create',
        catalogWorkloadCreateInput(nextEntry, nextImage),
      );
      previewSnapshot = snapshot;
      previewEntry = nextEntry;
      preview.replaceChildren();
      const rows = catalogImageUpdatePreviewRows(entry, nextImage, snapshot);
      for (const [labelText, valueText] of rows) {
        const row = document.createElement('div');
        row.className = 'setting-row';
        const label = document.createElement('strong');
        label.textContent = labelText;
        const value = document.createElement('span');
        value.textContent = valueText;
        row.append(label, value);
        preview.append(row);
      }
      preview.append(reviewLabel, confirmation);
      preview.hidden = false;
      reviewed.checked = false;
      confirmationInput.value = '';
      updateSubmitState();
    } catch (error) {
      previewSnapshot = null;
      previewEntry = null;
      feedback.textContent = errorMessage(error, 'Could not prepare the image update preview.');
      feedback.hidden = false;
      updateSubmitState();
    } finally {
      previewButton.disabled = false;
    }
  };

  recoveryButton.onclick = async () => {
    if (!previewSnapshot || !previewEntry) return;
    recoveryButton.disabled = true;
    recoveryStatus.textContent =
      'Checking catalog, runtime, stack, launcher, volume, and proxy state…';
    recoveryStatus.hidden = false;
    try {
      const current = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      recoveryStatus.textContent = catalogImageUpdateRecoveryMessage(
        entry,
        previewEntry,
        previewSnapshot,
        current,
      );
    } catch (error) {
      recoveryStatus.textContent = `${errorMessage(error, 'Recovery state could not be read.')} No further update was attempted.`;
    } finally {
      recoveryButton.disabled = false;
    }
  };

  form.onsubmit = async (event) => {
    event.preventDefault();
    const nextImage = imageInput.value.trim();
    if (
      !previewEntry ||
      !previewSnapshot ||
      nextImage !== previewEntry.package.image ||
      !reviewed.checked ||
      confirmationInput.value.trim() !== `UPDATE APP ${entry.id}`
    ) {
      feedback.textContent = 'Preview and confirm this exact image update before applying it.';
      feedback.hidden = false;
      return;
    }

    const requestId = ++updateRequestId;
    submit.disabled = true;
    cancel.disabled = true;
    previewButton.disabled = true;
    discover.disabled = true;
    feedback.hidden = true;
    recoveryButton.hidden = true;
    recoveryStatus.hidden = true;
    try {
      const currentSnapshot = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      if (!catalogImageUpdateSnapshotMatches(previewSnapshot, currentSnapshot)) {
        throw new Error(
          'The app, runtime state, stack membership, launcher, or proxy routes changed after preview. Review a fresh preview before updating.',
        );
      }
      await updateCatalogWorkloadWithRollback(entry, previewEntry, runtimePlugin);
    } catch (error) {
      if (requestId !== updateRequestId) return;
      feedback.textContent = errorMessage(error, 'Image update failed.');
      feedback.hidden = false;
      recoveryButton.hidden = false;
      submit.disabled = false;
      cancel.disabled = false;
      previewButton.disabled = false;
      discover.disabled = !dockerHubRepository || !state.visiblePluginIds?.has('docker-hub.store');
      return;
    }
    if (requestId !== updateRequestId) return;
    toast(`${entry.name} updated successfully.`);
    await renderAppsManager(root).catch((error) => renderPluginError(root, error));
    await refresh().catch((error) =>
      toast(errorMessage(error, 'Updated, but dashboard refresh failed.')),
    );
  };
  editor.append(form);
  root.append(editor);
}
