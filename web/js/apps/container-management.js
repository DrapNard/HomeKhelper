// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  parseRuntimeJsonRecords,
  parseRuntimeNetworkNames,
  pluginOperation,
  runtimePluginId,
  runtimeSupports,
} from './runtime.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderContainerManagement(root, runtimeOperations, runtimeNetworks = []) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Runtime resources';
  const viewSwitch = document.createElement('div');
  viewSwitch.className = 'admin-directory-switch';
  const containerTab = ui.button('Containers', { variant: 'ghost' });
  containerTab.type = 'button';
  containerTab.setAttribute('aria-pressed', 'true');
  const imageTab = ui.button('Images', { variant: 'ghost' });
  imageTab.type = 'button';
  imageTab.hidden = !['docker', 'podman'].some((runtime) =>
    runtimeSupports(runtimeOperations, runtime, 'list_images'),
  );
  imageTab.setAttribute('aria-pressed', 'false');
  const networksTab = ui.button('Networks', { variant: 'ghost' });
  networksTab.type = 'button';
  networksTab.hidden = !runtimeNetworks.length;
  networksTab.setAttribute('aria-pressed', 'false');
  viewSwitch.append(containerTab, imageTab, networksTab);
  const refreshButton = ui.button('Refresh', { variant: 'ghost', icon: 'refresh' });
  refreshButton.type = 'button';
  heading.append(title, refreshButton);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Inspect workloads and runtime resources. HomeKhelper checks your access before each action.';
  const search = ui.textField('Search containers', 'container-inventory-search', {
    type: 'search',
    placeholder: 'Name, image, state…',
  });
  search.classList.add('admin-directory-search');
  const searchInput = search.querySelector('input');
  const tableWrap = document.createElement('div');
  tableWrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', 'Containers');
  table.innerHTML =
    '<thead><tr><th scope="col">Runtime</th><th scope="col">Container</th><th scope="col">Image</th><th scope="col">State</th><th scope="col">Ports</th><th scope="col">Actions</th></tr></thead><tbody></tbody>';
  tableWrap.append(table);
  const body = table.tBodies[0];
  let activeInventory = 'containers';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  root.append(heading, viewSwitch, intro, search, status, tableWrap);

  const showRuntimeResult = (titleText, result) => {
    const dialog = document.createElement('dialog');
    dialog.className = 'ui-dialog container-result-dialog';
    dialog.setAttribute('aria-label', titleText);
    const card = document.createElement('section');
    card.className = 'ui-card';
    const dialogTitle = document.createElement('h2');
    dialogTitle.textContent = titleText;
    const output = document.createElement('pre');
    output.className = 'code-preview';
    output.textContent =
      typeof result?.output === 'string'
        ? result.output.slice(0, 128 * 1024)
        : JSON.stringify(result, null, 2).slice(0, 128 * 1024);
    const close = ui.button('Close', { variant: 'ghost' });
    close.type = 'button';
    close.onclick = () => dialog.close();
    card.append(dialogTitle, output, close);
    dialog.append(card);
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    document.body.append(dialog);
    dialog.showModal();
  };

  const load = async () => {
    activeInventory = 'containers';
    title.textContent = 'Containers';
    searchInput.placeholder = 'Name, image, state…';
    search.firstChild.textContent = 'Search containers';
    containerTab.setAttribute('aria-pressed', 'true');
    imageTab.setAttribute('aria-pressed', 'false');
    networksTab.setAttribute('aria-pressed', 'false');
    table.tHead.rows[0].innerHTML =
      '<th scope="col">Runtime</th><th scope="col">Container</th><th scope="col">Image</th><th scope="col">State</th><th scope="col">Ports</th><th scope="col">Actions</th>';
    refreshButton.disabled = true;
    body.replaceChildren();
    status.textContent = 'Loading container inventory…';
    let visible = 0;
    try {
      for (const runtime of ['docker', 'podman']) {
        if (!runtimeSupports(runtimeOperations, runtime, 'list')) continue;
        const pluginId = runtimePluginId(runtime);
        let records;
        try {
          records = parseRuntimeJsonRecords(
            await pluginOperation(pluginId, 'list', {}),
            'container',
          );
        } catch (error) {
          if (error.status === 403) continue;
          throw error;
        }
        for (const record of records) {
          const namesValue = record.Names ?? record.Name ?? record.name ?? record.names;
          const name =
            (Array.isArray(namesValue) ? namesValue : [namesValue])
              .filter((value) => typeof value === 'string')
              .map((value) => value.trim().replace(/^\/+/, ''))
              .filter(Boolean)[0] || 'Unnamed container';
          const containerId = String(record.ID ?? record.Id ?? record.id ?? '');
          if (!/^[a-f\d]{12,64}$/i.test(containerId)) continue;
          const image = String(record.Image ?? record.image ?? 'Unknown image');
          const state = String(
            record.State ?? record.state ?? record.Status ?? record.status ?? 'Unknown',
          );
          const portsValue = record.Ports ?? record.ports ?? '';
          const ports = Array.isArray(portsValue)
            ? portsValue
                .map((port) => (typeof port === 'string' ? port : JSON.stringify(port)))
                .join(', ')
            : String(portsValue);
          const row = body.insertRow();
          row.dataset.search = `${runtime} ${name} ${image} ${state} ${ports}`.toLocaleLowerCase();
          const runtimeCell = row.insertCell();
          runtimeCell.textContent = runtime === 'docker' ? 'Docker' : 'Podman';
          const nameCell = row.insertCell();
          const nameText = document.createElement('strong');
          nameText.textContent = name;
          const idText = document.createElement('small');
          idText.textContent = containerId.slice(0, 12);
          nameCell.append(nameText, document.createElement('br'), idText);
          row.insertCell().textContent = image;
          row.insertCell().textContent = state;
          row.insertCell().textContent = ports || 'Private';
          const actions = document.createElement('div');
          actions.className = 'app-manager-controls';
          const target = { id: containerId };
          const runAction = async (operation, label, destructive = false) => {
            if (
              destructive &&
              !(await ui.confirm(
                'Remove container',
                `Remove container ${name}? Its managed data is retained.`,
                { confirmLabel: 'Remove container', danger: true },
              ))
            )
              return;
            const button = actions.querySelector(`[data-container-action="${operation}"]`);
            if (button) button.disabled = true;
            try {
              if (['logs', 'inspect', 'stats'].includes(operation)) {
                const result = await pluginOperation(pluginId, operation, target);
                showRuntimeResult(`${label} · ${name}`, result);
              } else {
                await pluginOperation(pluginId, operation, target);
                toast(`${label} completed for ${name}.`);
                await load();
              }
            } catch (error) {
              toast(errorMessage(error, `Could not ${label.toLocaleLowerCase()} ${name}.`));
              if (button) button.disabled = false;
            }
          };
          const addAction = (operation, label, requiredCapability, destructive = false) => {
            if (!runtimeSupports(runtimeOperations, runtime, operation)) return;
            const button = ui.button(label, { variant: destructive ? 'danger' : 'ghost' });
            button.type = 'button';
            button.dataset.containerAction = operation;
            button.title = `HomeKhelper will check ${requiredCapability} before this operation.`;
            button.onclick = () => runAction(operation, label, destructive);
            actions.append(button);
          };
          const stateLower = state.toLocaleLowerCase();
          addAction(
            stateLower.includes('up') || stateLower.includes('running') ? 'stop' : 'start',
            stateLower.includes('up') || stateLower.includes('running') ? 'Stop' : 'Start',
            'containers.manage',
          );
          addAction('restart', 'Restart', 'containers.manage');
          addAction('logs', 'Logs', 'containers.logs.view');
          addAction('inspect', 'Details', 'containers.view');
          addAction('stats', 'Resources', 'containers.stats.view');
          addAction('remove', 'Remove', 'containers.manage', true);
          row.insertCell().append(actions);
          visible += 1;
        }
      }
      status.textContent = visible
        ? `${visible} container${visible === 1 ? '' : 's'} available from your authorized runtimes.`
        : 'No containers are visible, or Docker/Podman inventory access is not available for this account.';
    } finally {
      refreshButton.disabled = false;
    }
  };
  const loadImages = async () => {
    activeInventory = 'images';
    title.textContent = 'Images';
    searchInput.placeholder = 'Repository, tag, digest…';
    search.firstChild.textContent = 'Search images';
    containerTab.setAttribute('aria-pressed', 'false');
    imageTab.setAttribute('aria-pressed', 'true');
    networksTab.setAttribute('aria-pressed', 'false');
    table.tHead.rows[0].innerHTML =
      '<th scope="col">Runtime</th><th scope="col">Repository</th><th scope="col">Digest</th><th scope="col">Image ID</th><th scope="col">Size</th><th scope="col">Created</th><th scope="col">Actions</th>';
    refreshButton.disabled = true;
    body.replaceChildren();
    status.textContent = 'Loading local images…';
    let visible = 0;
    try {
      for (const runtime of ['docker', 'podman']) {
        if (!runtimeSupports(runtimeOperations, runtime, 'list_images')) continue;
        let records;
        try {
          records = parseRuntimeJsonRecords(
            await pluginOperation(runtimePluginId(runtime), 'list_images', {}),
            'image',
          );
        } catch (error) {
          if (error.status === 403) continue;
          throw error;
        }
        for (const record of records) {
          const namesValue =
            record.Repository ?? record.repository ?? record.Names ?? record.Name ?? record.name;
          const repository =
            (Array.isArray(namesValue) ? namesValue : [namesValue])
              .filter((value) => typeof value === 'string')
              .map((value) => value.trim())
              .filter(Boolean)[0] || 'Unknown image';
          const tag = String(record.Tag ?? record.tag ?? '');
          const digest = String(record.Digest ?? record.digest ?? '');
          const imageId = String(record.ID ?? record.Id ?? record.id ?? '');
          const size = String(record.Size ?? record.size ?? '');
          const created = String(record.CreatedAt ?? record.Created ?? record.created ?? '');
          const row = body.insertRow();
          row.dataset.search =
            `${runtime} ${repository} ${tag} ${digest} ${imageId} ${size} ${created}`.toLocaleLowerCase();
          row.insertCell().textContent = runtime === 'docker' ? 'Docker' : 'Podman';
          row.insertCell().textContent =
            tag && tag !== '<none>' ? `${repository}:${tag}` : repository;
          row.insertCell().textContent = digest || 'Digest unavailable';
          row.insertCell().textContent = imageId;
          row.insertCell().textContent = size;
          row.insertCell().textContent = created;
          const actions = document.createElement('div');
          actions.className = 'app-manager-controls';
          const normalizedImageId = imageId.replace(/^sha256:/, '');
          if (
            runtimeSupports(runtimeOperations, runtime, 'remove_image') &&
            /^[a-f\d]{64}$/i.test(normalizedImageId)
          ) {
            const remove = ui.button('Remove image', { variant: 'danger' });
            remove.type = 'button';
            remove.title =
              'Remove this unused image. Runtime refuses if a container still uses it.';
            remove.onclick = async () => {
              const phrase = `REMOVE IMAGE sha256:${normalizedImageId}`;
              if (
                window.prompt(
                  `This removes ${repository}${tag ? `:${tag}` : ''} from the local runtime. It does not remove containers or managed volumes. Type exactly:\n\n${phrase}`,
                ) !== phrase
              ) {
                return;
              }
              remove.disabled = true;
              try {
                await pluginOperation(runtimePluginId(runtime), 'remove_image', {
                  id: normalizedImageId,
                  confirmation: phrase,
                });
                toast(`Removed image ${repository}${tag ? `:${tag}` : ''}.`);
                await loadImages();
              } catch (error) {
                toast(errorMessage(error, 'Could not remove this image.'));
                remove.disabled = false;
              }
            };
            actions.append(remove);
          }
          row.insertCell().append(actions);
          visible += 1;
        }
      }
      status.textContent = visible
        ? `${visible} local image${visible === 1 ? '' : 's'} available from your authorized runtimes.`
        : 'No local images are visible, or image inventory access is not available for this account.';
    } finally {
      refreshButton.disabled = false;
    }
  };
  const loadNetworks = async () => {
    activeInventory = 'networks';
    title.textContent = 'Networks';
    searchInput.placeholder = 'Runtime or network name…';
    search.firstChild.textContent = 'Search networks';
    containerTab.setAttribute('aria-pressed', 'false');
    imageTab.setAttribute('aria-pressed', 'false');
    networksTab.setAttribute('aria-pressed', 'true');
    table.tHead.rows[0].innerHTML =
      '<th scope="col">Runtime</th><th scope="col">Network</th><th scope="col">Details</th>';
    refreshButton.disabled = true;
    body.replaceChildren();
    status.textContent = 'Loading runtime networks…';
    let visible = 0;
    try {
      for (const runtime of ['docker', 'podman', 'apple_container']) {
        if (!runtimeSupports(runtimeOperations, runtime, 'list_networks')) continue;
        let networks;
        try {
          networks = parseRuntimeNetworkNames(
            await pluginOperation(runtimePluginId(runtime), 'list_networks', {}),
          );
        } catch (error) {
          if (error.status === 403) continue;
          throw error;
        }
        for (const network of networks) {
          const row = body.insertRow();
          row.dataset.search = `${runtime} ${network}`.toLocaleLowerCase();
          row.insertCell().textContent =
            runtime === 'apple_container'
              ? 'Apple Container'
              : runtime[0].toUpperCase() + runtime.slice(1);
          row.insertCell().textContent = network;
          row.insertCell().textContent = 'Managed by the container runtime';
          visible += 1;
        }
      }
      status.textContent = visible
        ? `${visible} network${visible === 1 ? '' : 's'} from authorized runtimes.`
        : 'No runtime networks are visible for this account.';
    } finally {
      refreshButton.disabled = false;
    }
  };
  search.querySelector('input').oninput = (event) => {
    const needle = event.currentTarget.value.trim().toLocaleLowerCase();
    for (const row of body.rows) row.hidden = needle && !row.dataset.search.includes(needle);
  };
  refreshButton.onclick = () =>
    (activeInventory === 'images'
      ? loadImages()
      : activeInventory === 'networks'
        ? loadNetworks()
        : load()
    ).catch((error) => {
      status.textContent = errorMessage(error, `Could not load ${activeInventory} inventory.`);
    });
  containerTab.onclick = () =>
    load().catch((error) => {
      status.textContent = errorMessage(error, 'Could not load container inventory.');
    });
  imageTab.onclick = () =>
    loadImages().catch((error) => {
      status.textContent = errorMessage(error, 'Could not load local images.');
    });
  networksTab.onclick = () =>
    loadNetworks().catch((error) => {
      status.textContent = errorMessage(error, 'Could not load runtime networks.');
    });
  await load();
}
