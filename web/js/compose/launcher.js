// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { managerTextField, stackNetworkIds } from '../apps/stack-membership.js';
import { catalogPublishedPorts } from '../catalog/proxy.js';
import { state } from '../core/state.js';

export function composeReconciliationEntry(previous, desired, stacks) {
  if (!previous?.package) return desired;
  const oldDeployment = previous.package.deployment || {};
  const nextDeployment = desired.package?.deployment || {};
  if (oldDeployment.privileged_access?.length || oldDeployment.requested_capabilities?.length) {
    throw new Error(
      `${previous.id} uses host access or extra capabilities that constrained Compose cannot represent. Resolve that workload separately before reconciling it.`,
    );
  }
  const memberships = stacks.filter((stack) => stack.app_ids.includes(previous.id));
  if (memberships.some((stack) => stack.runtime !== desired.runtime)) {
    throw new Error(`${previous.id} belongs to a stack with a different runtime.`);
  }
  const networks = [...(nextDeployment.networks || [])];
  for (const stack of memberships) {
    if (!networks.length) {
      const fallbackNetwork = stackNetworkIds(stack)[0];
      if (fallbackNetwork) networks.push({ name: fallbackNetwork, exposure: 'internal' });
    }
  }
  const oldVolumes = oldDeployment.volumes || [];
  const desiredVolumes = nextDeployment.volumes || [];
  const oldByName = new Map(oldVolumes.map((volume) => [volume.name, volume]));
  const mergedVolumes = desiredVolumes.map((volume) => {
    const previousVolume = oldByName.get(volume.name);
    if (!previousVolume) return volume;
    oldByName.delete(volume.name);
    return {
      ...volume,
      // These are desired-state fields: omitting them means inherit the selected root defaults.
      // Falling back to the old values here made the editor's "use default" choice impossible.
      storage_root: volume.storage_root,
      btrfs_compression: volume.btrfs_compression,
      owner_uid: volume.owner_uid ?? previousVolume.owner_uid,
      owner_gid: volume.owner_gid ?? previousVolume.owner_gid,
      apfs: volume.apfs ?? previousVolume.apfs,
    };
  });
  // A Compose document may omit volumes that were added later in the catalog editor. Retain
  // those declarations and mounts; removing data requires the separate confirmed purge flow.
  mergedVolumes.push(...oldByName.values());
  return {
    ...desired,
    package: {
      ...desired.package,
      deployment: {
        ...nextDeployment,
        networks,
        volumes: mergedVolumes,
        launcher: oldDeployment.launcher ?? nextDeployment.launcher,
        requested_capabilities: oldDeployment.requested_capabilities || [],
        privileged_access: oldDeployment.privileged_access || [],
      },
    },
  };
}

export function composeLauncherUpdate(item, requestedUrl) {
  if (!item.app || requestedUrl == null) return null;
  const url = validateComposeLauncherUrl(requestedUrl, item.id);
  return url === item.app.url ? null : { ...item.app, url };
}

export async function applyComposeLauncherUpdate(item) {
  if (!item.nextApp) return;
  // Stage before dispatch because a lost response can still mean that the launcher was saved.
  item.launcherUpdateAttempted = true;
  await pluginOperation('apps.core', 'upsert', item.nextApp);
}

export async function restoreComposeLauncherUpdate(item) {
  if (!item.launcherUpdateAttempted || !item.app) return;
  await pluginOperation('apps.core', 'upsert', item.app);
  item.launcherUpdateAttempted = false;
}

export async function verifyComposeLauncherUpdates(plan) {
  const expected = plan.actions.filter((item) => item.nextApp);
  if (!expected.length) return;
  const apps = await pluginOperation('apps.core', 'list', {});
  if (!Array.isArray(apps)) {
    throw new Error('Compose could not verify the updated launcher inventory.');
  }
  for (const item of expected) {
    const current = apps.find((app) => app?.id === item.id);
    if (current?.url !== item.nextApp.url) {
      throw new Error(`Compose could not verify the updated launcher URL for ${item.id}.`);
    }
  }
}

export function composeProxyPublicationInputs(item, configuration) {
  if (!configuration?.enabled) return [];
  const publishedPorts = catalogPublishedPorts(item.next.package?.deployment || {}).filter(
    (port) => port.protocol === 'tcp',
  );
  if (!publishedPorts.length) {
    throw new Error(`${item.id} has no published host port for a reverse-proxy route.`);
  }
  const selectedHostPort = configuration.upstreamPort ?? publishedPorts[0].host_port;
  const matchingPorts = publishedPorts.filter((port) => port.host_port === selectedHostPort);
  if (matchingPorts.length !== 1) {
    throw new Error(
      `${item.id} must select one unambiguous published TCP port for its reverse-proxy route.`,
    );
  }
  const [publishedPort] = matchingPorts;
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
  const publications = [];
  if (exposure === 'vpn' || exposure === 'both') {
    const id = `${item.id}-vpn`;
    if (id.length > 96) throw new Error(`${item.id} is too long for a VPN publication identifier.`);
    publications.push({
      id,
      app_id: item.id,
      provider_id: providerId,
      hostname,
      bind_address: String(configuration.vpnBind || '').trim(),
      upstream_port: publishedPort.host_port,
      mode: 'vpn_only',
    });
  }
  if (exposure === 'external' || exposure === 'both') {
    const id = `${item.id}-external`;
    if (id.length > 96)
      throw new Error(`${item.id} is too long for an external publication identifier.`);
    const externalBind = String(configuration.externalBind || '').trim();
    const publicAddress = String(configuration.publicAddress || '').trim();
    const ipv4Pattern = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
    const isIpv6 = publicAddress.includes(':');
    const isGlobalIpv6Literal = (value) => {
      if (!value.includes(':')) return false;
      try {
        new URL(`http://[${value}]/`);
      } catch {
        return false;
      }
      const firstSegment = Number.parseInt(value.split(':', 1)[0] || '0', 16);
      return firstSegment >= 0x2000 && firstSegment <= 0x3fff;
    };
    if (isIpv6) {
      if (!isGlobalIpv6Literal(publicAddress)) {
        throw new Error('Enter a stable global IPv6 address assigned to the proxy host.');
      }
      if (!String(configuration.vpnBind || '').trim()) {
        throw new Error('Enter a private or VPN address for the IPv6 fallback listener.');
      }
    } else {
      if (!ipv4Pattern.test(externalBind)) {
        throw new Error('Enter the private LAN IPv4 address used by the external proxy listener.');
      }
      if (!ipv4Pattern.test(publicAddress)) {
        throw new Error('Enter the public IPv4 address for the DNS record.');
      }
    }
    publications.push({
      id,
      app_id: item.id,
      provider_id: providerId,
      hostname,
      bind_address: isIpv6 ? publicAddress : externalBind,
      upstream_port: publishedPort.host_port,
      // The DNS/proxy saga activates this route only after the desired DNS record is applied.
      mode: 'vpn_only',
    });
    item.proxyExposurePlan = [
      {
        id,
        publication_id: id,
        hostname,
        public_address: publicAddress,
        proxy_address: isIpv6 ? publicAddress : externalBind,
        vpn_bind_address: isIpv6 ? String(configuration.vpnBind || '').trim() : null,
        external_port: 443,
        proxy_port: 443,
        protocol: 'tcp',
      },
    ];
  } else {
    item.proxyExposurePlan = [];
  }
  return publications;
}

export function validateComposeLauncherUrl(value, appId) {
  if (typeof value !== 'string')
    throw new Error(`Enter an HTTP or HTTPS launcher URL for ${appId}.`);
  const url = value.trim();
  try {
    const parsed = new URL(url);
    if (
      !['http:', 'https:'].includes(parsed.protocol) ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password
    ) {
      throw new Error('invalid URL');
    }
  } catch {
    throw new Error(`Enter a valid HTTP or HTTPS launcher URL without credentials for ${appId}.`);
  }
  return url;
}

export function managedVolumeCopyReceiptsForIntent(receipts, copy) {
  if (!Array.isArray(receipts)) {
    throw new Error('Storage returned an invalid copy-receipt list.');
  }
  return receipts.filter(
    (receipt) =>
      receipt?.container === copy.container &&
      (receipt.shared_scope || null) === (copy.shared_scope || null) &&
      receipt.volume === copy.volume &&
      receipt.source_root === copy.source_root &&
      receipt.target_root === copy.target_root,
  );
}

export function managedVolumeCopyRollbackInput(copy, result) {
  const uuid = result?.target_subvolume_uuid;
  if (
    result?.container !== copy.container ||
    (result?.shared_scope || null) !== (copy.shared_scope || null) ||
    result?.volume !== copy.volume ||
    result?.source_root !== copy.source_root ||
    result?.target_root !== copy.target_root ||
    typeof uuid !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(uuid)
  ) {
    throw new Error(
      `Storage did not return a matching Btrfs copy receipt for ${copy.container}/${copy.volume}.`,
    );
  }
  return {
    runtime: copy.runtime,
    container: copy.container,
    shared_scope: copy.shared_scope || undefined,
    volume: copy.volume,
    source_root: copy.source_root,
    target_root: copy.target_root,
    target_subvolume_uuid: uuid,
    confirmation: `ROLL BACK MANAGED VOLUME COPY ${copy.container}/${copy.volume} FROM ${copy.source_root} TO ${copy.target_root} UUID ${uuid}${copy.shared_scope ? ` SHARED SCOPE ${copy.shared_scope}` : ''}`,
  };
}

export function renderComposeProxyFields(item) {
  const providers = [
    ['vpn.reverse-proxy.caddy', 'Caddy'],
    ['vpn.reverse-proxy.traefik', 'Traefik'],
  ].filter(([providerId]) => state.visiblePluginIds?.has(providerId));
  const deployment = item.next.package?.deployment || {};
  const publishedPorts = catalogPublishedPorts(deployment).filter(
    (port) => port.protocol === 'tcp',
  );
  if (
    !state.visiblePluginIds?.has('vpn.reverse-proxy') ||
    !providers.length ||
    !publishedPorts.length
  ) {
    return null;
  }

  const fieldset = document.createElement('fieldset');
  fieldset.className = 'manager-fieldset';
  const legend = document.createElement('legend');
  legend.textContent = 'Reverse proxy';
  const hint = document.createElement('p');
  hint.className = 'hint';
  hint.textContent =
    'Optional. Choose the published TCP port that serves this app. External HTTPS requires a configured DNS and firewall provider. IPv4 uses a private listener; IPv6 binds the exact stable global address and requires a separate VPN fallback. No network changes happen until you confirm deployment.';
  const enabled = document.createElement('input');
  enabled.type = 'checkbox';
  const enabledLabel = document.createElement('label');
  enabledLabel.className = 'check-label';
  enabledLabel.append(
    enabled,
    document.createTextNode(' Publish this service through reverse proxy'),
  );
  const upstreamPort = document.createElement('select');
  upstreamPort.name = 'proxy_upstream_port';
  for (const port of publishedPorts) {
    const option = document.createElement('option');
    option.value = String(port.host_port);
    option.textContent = `${port.host_port} → ${port.container_port} (${port.protocol.toUpperCase()})`;
    upstreamPort.append(option);
  }
  const upstreamPortLabel = document.createElement('label');
  upstreamPortLabel.className = 'ui-field';
  upstreamPortLabel.textContent = 'Published app port';
  upstreamPortLabel.append(upstreamPort);
  const provider = document.createElement('select');
  for (const [id, name] of providers) {
    const option = document.createElement('option');
    option.value = id;
    option.textContent = name;
    provider.append(option);
  }
  const providerLabel = document.createElement('label');
  providerLabel.className = 'ui-field';
  providerLabel.textContent = 'Provider';
  providerLabel.append(provider);
  const exposure = document.createElement('select');
  const externalExposureAvailable = state.visiblePluginIds?.has('network.external-exposure');
  const exposureOptions = [
    ['vpn', 'Internal / VPN only'],
    ...(externalExposureAvailable
      ? [
          ['external', 'External HTTPS'],
          ['both', 'Internal and external'],
        ]
      : []),
  ];
  for (const [value, label] of exposureOptions) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    exposure.append(option);
  }
  const exposureLabel = document.createElement('label');
  exposureLabel.className = 'ui-field';
  exposureLabel.textContent = 'Exposure';
  exposureLabel.append(exposure);
  if (!externalExposureAvailable) {
    const exposureHint = document.createElement('p');
    exposureHint.className = 'hint';
    exposureHint.textContent =
      'External HTTPS options appear after the external exposure provider is installed and available.';
    exposureLabel.append(exposureHint);
  }
  const hostname = managerTextField('Hostname', 'proxy-hostname', '', {
    placeholder: 'app.example.home',
  });
  const vpnBind = managerTextField('VPN bind address', 'proxy-vpn-bind', '', {
    placeholder: '100.64.0.1',
  });
  const externalBind = managerTextField(
    'Private LAN proxy bind address',
    'proxy-external-bind',
    '',
    { placeholder: '192.168.1.10' },
  );
  const publicAddress = managerTextField(
    'Public IPv4 or stable global IPv6 address',
    'proxy-public-address',
    '',
    { placeholder: '203.0.113.10 or 2001:4860:4860::8888' },
  );
  const fields = [
    upstreamPortLabel,
    providerLabel,
    exposureLabel,
    hostname,
    vpnBind,
    externalBind,
    publicAddress,
  ];
  const updateVisibility = () => {
    const ipv6 = publicAddress.querySelector('input').value.includes(':');
    for (const field of fields) field.hidden = !enabled.checked;
    upstreamPort.required = enabled.checked;
    hostname.querySelector('input').required = enabled.checked;
    vpnBind.hidden = !enabled.checked || (exposure.value === 'external' && !ipv6);
    vpnBind.querySelector('input').required =
      enabled.checked && (exposure.value !== 'external' || ipv6);
    externalBind.hidden = !enabled.checked || exposure.value === 'vpn' || ipv6;
    externalBind.querySelector('input').required =
      enabled.checked && exposure.value !== 'vpn' && !ipv6;
    publicAddress.hidden = !enabled.checked || exposure.value === 'vpn';
    publicAddress.querySelector('input').required = enabled.checked && exposure.value !== 'vpn';
  };
  enabled.onchange = updateVisibility;
  exposure.onchange = updateVisibility;
  publicAddress.querySelector('input').oninput = updateVisibility;
  updateVisibility();
  fieldset.append(legend, hint, enabledLabel, ...fields);
  return {
    fieldset,
    enabled,
    read: () => ({
      enabled: enabled.checked,
      upstreamPort: Number(upstreamPort.value),
      providerId: provider.value,
      exposure: exposure.value,
      hostname: hostname.querySelector('input').value.trim(),
      vpnBind: vpnBind.querySelector('input').value.trim(),
      externalBind: externalBind.querySelector('input').value.trim(),
      publicAddress: publicAddress.querySelector('input').value.trim(),
    }),
  };
}
