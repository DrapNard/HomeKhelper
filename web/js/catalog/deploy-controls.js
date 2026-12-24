// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { accessSubjects, subjectLabel } from '../admin/acl.js';
import { pluginOperation, runtimePluginId } from '../apps/runtime.js';
import { composeDependencyDefinitions } from '../apps/stack-lifecycle.js';
import { managerTextField } from '../apps/stack-membership.js';
import { catalogPublishedPorts } from './proxy.js';
import { applyComposeProxyPlan } from '../compose/workload.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';

export function catalogDeploymentProxyPlan(entry, configuration) {
  const empty = { publications: [], exposures: [] };
  if (!configuration?.enabled) return empty;
  const providerId = configuration.providerId;
  if (!['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].includes(providerId)) {
    throw new Error('Choose an installed Caddy or Traefik provider.');
  }
  if (
    !state.visiblePluginIds?.has('vpn.reverse-proxy') ||
    !state.visiblePluginIds.has(providerId)
  ) {
    throw new Error('The selected reverse-proxy provider is unavailable.');
  }
  const exposure = configuration.exposure;
  if (!['vpn', 'external', 'both'].includes(exposure)) {
    throw new Error('Choose VPN-only, external HTTPS, or both exposures.');
  }
  const hostname = String(configuration.hostname || '').trim();
  if (!hostname) throw new Error('Enter a hostname for the proxy publication.');
  if (
    configuration.publicDnsZone &&
    hostname.toLocaleLowerCase() !== configuration.publicDnsZone.toLocaleLowerCase() &&
    !hostname.toLocaleLowerCase().endsWith(`.${configuration.publicDnsZone.toLocaleLowerCase()}`)
  ) {
    throw new Error(
      `Use a hostname inside the configured DNS zone ${configuration.publicDnsZone}.`,
    );
  }
  const publishedPort = catalogPublishedPorts(entry.package?.deployment || {}).find(
    (port) => port.protocol === 'tcp',
  );
  if (!publishedPort) {
    throw new Error('This workload has no published TCP port for a reverse-proxy route.');
  }
  const plan = { publications: [], exposures: [] };
  if (exposure === 'vpn' || exposure === 'both') {
    plan.publications.push({
      id: `${entry.id}-vpn`,
      app_id: entry.id,
      provider_id: providerId,
      hostname,
      bind_address: String(configuration.vpnBind || '').trim(),
      upstream_port: publishedPort.host_port,
      mode: 'vpn_only',
    });
  }
  if (exposure === 'external' || exposure === 'both') {
    if (!state.visiblePluginIds?.has('network.external-exposure')) {
      throw new Error(
        'Install and configure external exposure before publishing this app publicly.',
      );
    }
    const id = `${entry.id}-external`;
    const proxyAddress = String(configuration.externalBind || '').trim();
    const publicAddress = String(configuration.publicAddress || '').trim();
    const validIpv4 = (value) => {
      const parts = value.split('.');
      return (
        parts.length === 4 &&
        parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
      );
    };
    const privateIpv4 = (value) => {
      if (!validIpv4(value)) return false;
      const [first, second] = value.split('.').map(Number);
      return (
        first === 10 ||
        (first === 172 && second >= 16 && second <= 31) ||
        (first === 192 && second === 168)
      );
    };
    if (!privateIpv4(proxyAddress)) {
      throw new Error('Enter a private LAN IPv4 address for the reverse proxy listener.');
    }
    if (
      !validIpv4(publicAddress) ||
      publicAddress.startsWith('0.') ||
      publicAddress.startsWith('127.')
    ) {
      throw new Error('Enter a public IPv4 address for DNS.');
    }
    const publication = {
      id,
      app_id: entry.id,
      provider_id: providerId,
      hostname,
      bind_address: proxyAddress,
      upstream_port: publishedPort.host_port,
      // External exposure owns DNS/firewall ordering and changes this route to external_tls
      // only after those providers have accepted the desired state.
      mode: 'vpn_only',
    };
    plan.publications.push(publication);
    plan.exposures.push({
      id,
      publication_id: id,
      hostname,
      public_address: publicAddress,
      proxy_address: proxyAddress,
      external_port: 443,
      proxy_port: 443,
      protocol: 'tcp',
    });
  }
  return plan;
}

export async function preflightCatalogDeploymentProxy(plan) {
  const publications = plan.publications || [];
  const exposures = plan.exposures || [];
  if (!publications.length && !exposures.length) return;
  const current = await pluginOperation('vpn.reverse-proxy', 'list', {});
  if (!Array.isArray(current))
    throw new Error('Reverse proxy returned an invalid publication list.');
  const existingIds = new Set(current.map((item) => item?.id).filter(Boolean));
  const currentExposures = exposures.length
    ? await pluginOperation('network.external-exposure', 'list', {})
    : [];
  if (!Array.isArray(currentExposures)) {
    throw new Error('External exposure returned an invalid intent list.');
  }
  const existingExposureIds = new Set(currentExposures.map((item) => item?.id).filter(Boolean));
  const providers = new Set();
  for (const publication of publications) {
    if (existingIds.has(publication.id)) {
      throw new Error(
        `Proxy publication ${publication.id} already exists. Resolve it before deployment.`,
      );
    }
    existingIds.add(publication.id);
    await pluginOperation('vpn.reverse-proxy', 'preflight_upsert', publication);
    providers.add(publication.provider_id);
  }
  for (const exposure of exposures) {
    if (existingExposureIds.has(exposure.id)) {
      throw new Error(
        `External exposure ${exposure.id} already exists. Resolve it before deployment.`,
      );
    }
    existingExposureIds.add(exposure.id);
    const publication = publications.find((item) => item.id === exposure.publication_id);
    if (!publication) throw new Error('External exposure is missing its proxy route.');
    await pluginOperation('network.external-exposure', 'preflight_upsert', exposure);
    await pluginOperation('network.external-exposure', 'preflight_apply', {
      exposure,
      publication: { ...publication, mode: 'external_tls' },
    });
  }
  for (const providerId of providers) {
    await pluginOperation(providerId, 'preflight_apply', {});
  }
}

export async function applyCatalogDeploymentProxy(plan) {
  await applyComposeProxyPlan(plan.publications || [], plan.exposures || []);
}

export async function preflightCatalogWorkload(entry, createInput, invoke = pluginOperation) {
  await invoke('apps.core', 'preflight_workload', { id: entry.id });
  if (!['docker', 'podman'].includes(entry.runtime)) return;

  const runtimePlugin = runtimePluginId(entry.runtime);
  await invoke(runtimePlugin, 'preflight_pull', { image: entry.package.image });
  await invoke(runtimePlugin, 'preflight_create', createInput);
  for (const network of entry.package.deployment?.networks || []) {
    await invoke(runtimePlugin, 'preflight_network', { id: network.name });
  }
}

export function createDeploymentAccessFieldset() {
  const fieldset = document.createElement('fieldset');
  fieldset.className = 'manager-fieldset';
  const legend = document.createElement('legend');
  legend.textContent = 'App access';
  const hint = document.createElement('p');
  hint.className = 'hint';
  hint.textContent =
    'Optionally assign access while deploying. HomeKhelper applies the app and workspace ACLs after the workload is ready.';
  const subjectLabel = document.createElement('label');
  subjectLabel.className = 'ui-field';
  subjectLabel.append(document.createTextNode('Person or group'));
  const subject = document.createElement('select');
  subject.name = 'access_subject';
  subject.className = 'ui-field-control';
  subject.add(new Option('Set access later', ''));
  for (const candidate of accessSubjects()) {
    subject.add(new Option(candidate.label, `${candidate.kind}:${candidate.value}`));
  }
  subjectLabel.append(subject);
  const levelLabel = document.createElement('label');
  levelLabel.className = 'ui-field';
  levelLabel.append(document.createTextNode('Permission'));
  const level = document.createElement('select');
  level.name = 'access_level';
  level.className = 'ui-field-control';
  level.add(new Option('Can see this app', 'view'));
  level.add(new Option('Can see and open this app', 'open'));
  levelLabel.append(level);
  fieldset.append(legend, hint, subjectLabel, levelLabel);
  return fieldset;
}

export function renderCatalogComposeControls(deployment, runtime) {
  const root = document.createElement('section');
  root.className = 'catalog-compose-controls';
  const heading = document.createElement('h3');
  heading.textContent = 'Compose configuration';
  const help = document.createElement('p');
  help.className = 'hint';
  help.textContent =
    'Adjust supported Compose service settings before deployment. Secrets stay in SecretStore and storage uses HomeKhelper-managed roots. Host device access requires a separate elevated confirmation.';
  root.append(heading, help);
  const runtimeName = managerTextField(
    'Container name (optional)',
    'runtime_name',
    deployment.runtime_name || '',
    { pattern: '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}' },
  );
  const command = managerTextField(
    'Command arguments (one per line)',
    'command',
    Array.isArray(deployment.command) ? deployment.command.join('\n') : '',
    { multiline: true, placeholder: 'Leave empty to use the image defaults.' },
  );
  command.querySelector('textarea').rows = 3;
  root.append(runtimeName, command);

  const addList = (title, addLabel, initialRows, renderRow) => {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'manager-fieldset compose-option-list';
    const legend = document.createElement('legend');
    legend.textContent = title;
    const rows = document.createElement('div');
    rows.className = 'compose-option-rows';
    const add = ui.button(addLabel, { variant: 'ghost', icon: 'plus' });
    add.type = 'button';
    const appendRow = (value = {}) => {
      const row = renderRow(value, () => row.remove());
      row.classList.add('compose-option-row');
      rows.append(row);
    };
    for (const value of initialRows || []) appendRow(value);
    add.onclick = () => appendRow({});
    fieldset.append(legend, rows, add);
    root.append(fieldset);
    return () => [...rows.children].map((row) => row.readValue());
  };
  const field = (row, label, name, value, options = {}) => {
    const control = options.choices
      ? document.createElement('select')
      : document.createElement('input');
    control.className = 'ui-field-control';
    control.name = name;
    if (options.choices) {
      for (const [choice, text] of options.choices) control.add(new Option(text, choice));
    } else {
      control.type = options.checkbox ? 'checkbox' : options.type || 'text';
      if (options.min != null) control.min = String(options.min);
      if (options.max != null) control.max = String(options.max);
      if (options.placeholder) control.placeholder = options.placeholder;
    }
    if (options.checkbox) control.checked = Boolean(value);
    else if (value != null && !options.choices) control.value = String(value);
    else if (options.choices && value != null) control.value = String(value);
    const labelNode = document.createElement('label');
    labelNode.className = options.checkbox ? 'check-label' : 'ui-field';
    if (options.checkbox) {
      labelNode.append(control, document.createTextNode(` ${label}`));
    } else {
      labelNode.append(document.createTextNode(label), control);
    }
    row.append(labelNode);
    return control;
  };
  const makeRow = (fields) => (value, remove) => {
    const row = document.createElement('div');
    for (const definition of fields) {
      const control = field(row, ...definition(value));
      if (definition.key) control.dataset.composeField = definition.key;
    }
    const removeButton = ui.button('Remove', { variant: 'ghost', icon: 'close' });
    removeButton.type = 'button';
    removeButton.onclick = remove;
    row.append(removeButton);
    row.readValue = () =>
      Object.fromEntries(
        [...row.querySelectorAll('[data-compose-field]')].map((control) => [
          control.dataset.composeField,
          control.type === 'checkbox' ? control.checked : control.value.trim(),
        ]),
      );
    return row;
  };
  const ports = addList(
    'Ports',
    'Add port',
    deployment.ports,
    makeRow([
      Object.assign(
        (value) => [
          'Container port',
          'container_port',
          value.container_port,
          { type: 'number', min: 1, max: 65535 },
        ],
        { key: 'container_port' },
      ),
      Object.assign(
        (value) => [
          'Host port (optional)',
          'host_port',
          value.host_port ?? '',
          { type: 'number', min: 1, max: 65535 },
        ],
        { key: 'host_port' },
      ),
      Object.assign(
        (value) => [
          'Protocol',
          'protocol',
          value.protocol || 'tcp',
          {
            choices: [
              ['tcp', 'TCP'],
              ['udp', 'UDP'],
            ],
          },
        ],
        { key: 'protocol' },
      ),
    ]),
  );
  const volumes = addList(
    'Managed volumes',
    'Add volume',
    deployment.volumes,
    makeRow([
      Object.assign(
        (value) => ['Volume name', 'name', value.name || '', { placeholder: 'config' }],
        { key: 'name' },
      ),
      Object.assign(
        (value) => [
          'Container mount path',
          'mount_path',
          value.mount_path || '',
          { placeholder: '/config' },
        ],
        { key: 'mount_path' },
      ),
      Object.assign(
        (value) => [
          'Storage root ID',
          'storage_root',
          value.storage_root || 'default',
          { placeholder: 'default' },
        ],
        { key: 'storage_root' },
      ),
      Object.assign(
        (value) => [
          'Btrfs compression',
          'btrfs_compression',
          value.btrfs_compression || '',
          {
            choices: [
              ['', 'Default'],
              ['zstd', 'Zstandard'],
              ['lzo', 'LZO'],
              ['zlib', 'zlib'],
            ],
          },
        ],
        { key: 'btrfs_compression' },
      ),
      Object.assign((value) => ['Read only', 'read_only', value.read_only, { checkbox: true }], {
        key: 'read_only',
      }),
    ]),
  );
  const networks = addList(
    'Networks',
    'Add network',
    deployment.networks,
    makeRow([
      Object.assign(
        (value) => ['Network name', 'name', value.name || '', { placeholder: 'app-private' }],
        { key: 'name' },
      ),
      Object.assign(
        (value) => [
          'Exposure',
          'exposure',
          value.exposure || 'internal',
          { choices: [['internal', 'Internal']] },
        ],
        { key: 'exposure' },
      ),
    ]),
  );
  const secrets = addList(
    'Secret environment',
    'Add secret reference',
    deployment.secret_environment,
    makeRow([
      Object.assign(
        (value) => [
          'Environment variable',
          'environment',
          value.environment || '',
          { placeholder: 'DATABASE_PASSWORD' },
        ],
        { key: 'environment' },
      ),
      Object.assign(
        (value) => [
          'SecretStore key',
          'secret_ref',
          value.secret_ref || '',
          { placeholder: 'database-password' },
        ],
        { key: 'secret_ref' },
      ),
    ]),
  );
  const dependencies = addList(
    'Dependencies',
    'Add dependency',
    composeDependencyDefinitions(deployment),
    makeRow([
      Object.assign(
        (value) => ['Application ID', 'service', value.service || '', { placeholder: 'database' }],
        { key: 'service' },
      ),
      Object.assign(
        (value) => [
          'Ready when',
          'condition',
          value.condition || 'service_started',
          {
            choices: [
              ['service_started', 'Started'],
              ['service_healthy', 'Healthy'],
              ['service_completed_successfully', 'Completed successfully'],
            ],
          },
        ],
        { key: 'condition' },
      ),
    ]),
  );
  const devices = addList(
    'Host device access',
    'Add device',
    deployment.devices,
    makeRow([
      Object.assign(
        (value) => [
          'Exact device path',
          'host_path',
          value.host_path || '',
          { placeholder: '/dev/dri/renderD128' },
        ],
        { key: 'host_path' },
      ),
      Object.assign(
        (value) => ['Read only', 'read_only', value.read_only !== false, { checkbox: true }],
        { key: 'read_only' },
      ),
    ]),
  );
  return {
    root,
    read() {
      const containerPorts = ports().map((port) => {
        const containerPort = Number(port.container_port);
        const hostPort = port.host_port === '' ? null : Number(port.host_port);
        if (!Number.isInteger(containerPort) || containerPort < 1 || containerPort > 65535) {
          throw new Error('Each published container port must be between 1 and 65535.');
        }
        if (hostPort != null && (!Number.isInteger(hostPort) || hostPort < 1 || hostPort > 65535)) {
          throw new Error('Each host port must be between 1 and 65535.');
        }
        return { container_port: containerPort, host_port: hostPort, protocol: port.protocol };
      });
      const commandArgs = command
        .querySelector('textarea')
        .value.split('\n')
        .map((argument) => argument.trim())
        .filter(Boolean);
      if (commandArgs.some((argument) => argument.includes('\0') || argument.length > 4096)) {
        throw new Error('Command arguments contain invalid or oversized values.');
      }
      const dependencyRows = dependencies().map(({ service, condition }) => ({
        service,
        condition,
      }));
      for (const volume of volumes()) {
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(volume.name || '')) {
          throw new Error('Volume names must use letters, numbers, dots, underscores or hyphens.');
        }
        if (!volume.mount_path?.startsWith('/') || volume.mount_path.includes('..')) {
          throw new Error('Container mount paths must be absolute and cannot contain traversal.');
        }
      }
      for (const network of networks()) {
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(network.name || '')) {
          throw new Error('Network names must use letters, numbers, dots, underscores or hyphens.');
        }
      }
      for (const secret of secrets()) {
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(secret.environment || '') || !secret.secret_ref) {
          throw new Error('Each secret needs a valid environment name and SecretStore reference.');
        }
      }
      for (const dependency of dependencyRows) {
        if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(dependency.service || '')) {
          throw new Error('Dependency names must be valid HomeKhelper application IDs.');
        }
      }
      for (const device of devices()) {
        if (
          !/^\/dev\/[A-Za-z0-9._/-]+$/.test(device.host_path || '') ||
          device.host_path.includes('..')
        ) {
          throw new Error('Device access must use one exact path under /dev.');
        }
      }
      const values = {
        runtime_name: runtimeName.querySelector('input').value.trim() || null,
        command: commandArgs,
        ports: containerPorts,
        volumes: volumes().map((volume) => ({
          name: volume.name,
          mount_path: volume.mount_path,
          storage_root: volume.storage_root || 'default',
          btrfs_compression: volume.btrfs_compression || null,
          read_only: volume.read_only,
        })),
        networks: networks().map(({ name, exposure }) => ({ name, exposure })),
        secret_environment: secrets().map(({ environment, secret_ref }) => ({
          environment,
          secret_ref,
        })),
        depends_on: dependencyRows.map((dependency) => dependency.service),
        dependency_conditions: dependencyRows,
        devices: devices().map(({ host_path, read_only }) => ({ host_path, read_only })),
      };
      if (runtime === 'apple_container' && values.devices.length) {
        throw new Error('Apple Container does not support host device pass-through.');
      }
      if (runtime === 'docker' || runtime === 'podman') {
        values.depends_on = dependencyRows.map((dependency) => dependency.service);
        values.dependency_conditions = dependencyRows;
      }
      return values;
    },
  };
}
