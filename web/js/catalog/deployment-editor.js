// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { attachPathPickerButton } from '../files/picker.js';
import { requestContainerDeviceGrant } from '../admin/security.js';
import { renderAppsManager } from '../apps/manager.js';
import {
  pluginOperation,
  runtimeContainerIdentityForWorkload,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeSupports,
  runtimeTargetInput,
} from '../apps/runtime.js';
import { composeDependencyDefinitions, waitForComposeDependency } from '../apps/stack-lifecycle.js';
import {
  applyAppsFormPrimitives,
  managerTextField,
  reconcileStackMembership,
} from '../apps/stack-membership.js';
import {
  applyCatalogDeploymentProxy,
  catalogDeploymentProxyPlan,
  createDeploymentAccessFieldset,
  preflightCatalogDeploymentProxy,
  preflightCatalogWorkload,
  renderCatalogComposeControls,
} from './deploy-controls.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { saveAppAccessAssignment } from '../home/app-dialog.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

export function renderCatalogDeploymentEditor(
  root,
  entry,
  apps = [],
  catalog = [],
  stacks = [],
  runtimeNetworks = [],
  publicDnsZone = '',
) {
  let deployment = structuredClone(entry.package?.deployment || {});
  let networks = deployment.networks || [];
  let dependencies = composeDependencyDefinitions(deployment);
  const dependencyEntries = dependencies.map(({ service }) =>
    catalog.find((candidate) => candidate.id === service),
  );
  const missingDependencyDefinitions = dependencies
    .map(({ service }) => service)
    .filter((_, index) => !dependencyEntries[index]);
  const pendingDependencies = dependencies
    .map(({ service }) => service)
    .filter((id) => !apps.some((app) => app.id === id));
  const runtime = entry.runtime;
  const proxyProviders = [
    ['vpn.reverse-proxy.caddy', 'Caddy'],
    ['vpn.reverse-proxy.traefik', 'Traefik'],
  ].filter(([id]) => state.visiblePluginIds?.has(id));
  const proxyAvailable =
    state.visiblePluginIds?.has('vpn.reverse-proxy') && proxyProviders.length > 0;
  const unsupportedExposures = networks
    .filter((network) => network.exposure && network.exposure !== 'internal')
    .map((network) => `${network.name} (${network.exposure})`);
  const unsupportedPrivilegedAccess = (deployment.privileged_access || []).filter(
    (access) => access !== 'managed_device_access',
  );
  let devices = deployment.devices || [];
  const unsupported = [
    ...(unsupportedPrivilegedAccess.length
      ? [
          `privileged access (${unsupportedPrivilegedAccess.join(', ')}; only managed_device_access is supported)`,
        ]
      : deployment.privileged_access?.length && !['docker', 'podman'].includes(runtime)
        ? [
            `managed_device_access (requires Docker or Podman runtime; ${runtime.replaceAll('_', ' ')} is unsupported)`,
          ]
        : deployment.privileged_access?.length && !devices.length
          ? ['managed_device_access (requires at least one declared device path)']
          : []),
    ...(unsupportedExposures.length
      ? [
          `non-internal network exposure (${unsupportedExposures.join(', ')}; requires a network exposure provider for non-internal networks)`,
        ]
      : []),
    ...(missingDependencyDefinitions.length
      ? [`missing catalog dependency definitions (${missingDependencyDefinitions.join(', ')})`]
      : []),
  ];
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Deploy ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Review the immutable image and launcher before HomeKhelper creates and starts this workload.';
  editor.append(title, help);
  if (typeof entry.description === 'string' && entry.description.trim()) {
    const description = document.createElement('p');
    description.className = 'workspace-intro';
    description.textContent = entry.description;
    editor.append(description);
  }
  if (unsupported.length) {
    const warning = document.createElement('p');
    warning.className = 'ui-alert ui-alert--danger';
    warning.textContent = `Deployment is blocked because this definition requires missing platform or runtime prerequisites: ${unsupported.join('; ')}. No fields will be ignored.`;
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
  const composeEditor = ['docker', 'podman'].includes(runtime)
    ? renderCatalogComposeControls(deployment, runtime)
    : null;
  const accessFieldset = state.currentSubject?.roles?.includes('administrator')
    ? createDeploymentAccessFieldset()
    : null;
  const image = document.createElement('p');
  image.className = 'hint';
  image.textContent = `Image: ${entry.package.image}`;
  if (composeEditor) {
    const composeTabs = document.createElement('div');
    composeTabs.className = 'admin-directory-switch compose-editor-tabs';
    composeTabs.setAttribute('role', 'tablist');
    composeTabs.setAttribute('aria-label', 'Container deployment editor');
    if (typeof ui !== 'undefined') ui.wireTablistKeyboard?.(composeTabs);
    const visualTab = ui.button('Visual configuration', { variant: 'ghost' });
    visualTab.type = 'button';
    visualTab.setAttribute('role', 'tab');
    visualTab.setAttribute('aria-selected', 'true');
    const textTab = ui.button('Text editor', { variant: 'ghost' });
    textTab.type = 'button';
    textTab.setAttribute('role', 'tab');
    textTab.setAttribute('aria-selected', 'false');
    const visualPanel = document.createElement('section');
    visualPanel.className = 'compose-editor-panel';
    visualPanel.setAttribute('role', 'tabpanel');
    visualPanel.append(composeEditor.root);
    const textPanel = document.createElement('section');
    textPanel.className = 'compose-editor-panel';
    textPanel.setAttribute('role', 'tabpanel');
    textPanel.hidden = true;
    const editorHint = document.createElement('p');
    editorHint.className = 'hint';
    editorHint.textContent = state.openVsCodeReadiness?.ready
      ? 'OpenVSCode is available for managed files. A temporary Compose document workspace is not available yet; use the visual editor for this deployment.'
      : 'This tab is reserved for the OpenVSCode integration. Use the visual editor for this deployment until the editor is installed.';
    const composePreview = document.createElement('pre');
    composePreview.className = 'code-preview compose-preview';
    composePreview.setAttribute('aria-label', 'Compose deployment preview');
    composePreview.textContent = JSON.stringify(deployment, null, 2);
    textPanel.append(editorHint, composePreview);
    const selectEditorTab = (selected) => {
      const isVisual = selected === 'visual';
      visualPanel.hidden = !isVisual;
      textPanel.hidden = isVisual;
      visualTab.setAttribute('aria-selected', String(isVisual));
      textTab.setAttribute('aria-selected', String(!isVisual));
    };
    visualTab.onclick = () => selectEditorTab('visual');
    textTab.onclick = () => {
      try {
        composePreview.textContent = JSON.stringify(composeEditor.read(), null, 2);
        selectEditorTab('text');
      } catch (error) {
        toast(errorMessage(error, 'Review the deployment fields first.'));
      }
    };
    composeTabs.append(visualTab, textTab);
    form.append(composeTabs, visualPanel, textPanel);
  }
  if (composeEditor) {
    const devicePolicyHint = document.createElement('p');
    devicePolicyHint.className = 'hint';
    devicePolicyHint.textContent =
      'Adding a host device is an elevated operation. HomeKhelper will show a separate review and require fresh confirmation before granting it.';
    form.append(devicePolicyHint);
  }
  if (devices.length) {
    const deviceWarning = document.createElement('p');
    deviceWarning.className = 'ui-alert ui-alert--warning';
    deviceWarning.textContent = `Elevated hardware access: this app requests ${devices.length} host device node(s): ${devices.map((device) => `${device.host_path} (${device.read_only === false ? 'read/write' : 'read-only'})`).join(', ')}. Device access can bypass file ACLs; writable block devices can modify or erase host data. Grant access only to an image you trust. A fresh password and, when configured, passkey confirmation are required. The grant is bound to this app and exact device list, lasts 60 seconds, and can be used once.`;
    form.append(deviceWarning);
  }
  let primaryNetwork = networks[0]?.name || '';
  let createStackName = '';
  const stackOptions = stacks.filter((stack) => stack.runtime === runtime);
  let selectedStack = null;
  const stackFieldset = document.createElement('fieldset');
  stackFieldset.className = 'manager-fieldset';
  const stackLegend = document.createElement('legend');
  stackLegend.textContent = 'Stack and network';
  const stackHelp = document.createElement('p');
  stackHelp.className = 'hint';
  const runtimeNetworkNames =
    runtimeNetworks.find((item) => item.runtime === runtime)?.networks || [];
  stackHelp.textContent = `Join an existing stack or create one with this app. Stack networks are attached before the app starts.${runtimeNetworkNames.length ? ` ${runtimeNetworkNames.length} runtime network(s) are already present.` : ''}`;
  const stackSelect = document.createElement('select');
  stackSelect.className = 'ui-field-control';
  stackSelect.name = 'stack_id';
  const addStackChoice = (label, value) => {
    const option = document.createElement('option');
    option.textContent = label;
    option.value = value;
    stackSelect.append(option);
  };
  addStackChoice('Install without a stack', '');
  for (const stack of stackOptions) {
    addStackChoice(`${stack.name} · ${stack.networks.join(', ')}`, stack.id);
  }
  addStackChoice('Create a new stack for this app', '__new__');
  const stackLabel = document.createElement('label');
  stackLabel.className = 'ui-field';
  stackLabel.textContent = 'Application stack';
  stackLabel.append(stackSelect);
  const newStackName = managerTextField('New stack name', 'new_stack_name', `${entry.name} stack`, {
    type: 'text',
  });
  const newStackNetwork = managerTextField(
    'Private network name',
    'new_stack_network',
    `${entry.id}-private`,
    { type: 'text' },
  );
  const stackDetails = document.createElement('p');
  stackDetails.className = 'hint';
  const updateStackChoice = () => {
    selectedStack = stackOptions.find((stack) => stack.id === stackSelect.value) || null;
    const creating = stackSelect.value === '__new__';
    newStackName.hidden = !creating;
    newStackNetwork.hidden = !creating;
    stackDetails.hidden = !selectedStack && !creating;
    if (selectedStack)
      stackDetails.textContent = `This app will join “${selectedStack.name}” and use its managed networks: ${selectedStack.networks.join(', ')}.`;
    else if (creating)
      stackDetails.textContent =
        'A private network and stack membership will be created before the app starts.';
  };
  stackSelect.addEventListener('change', updateStackChoice);
  updateStackChoice();
  stackFieldset.append(
    stackLegend,
    stackHelp,
    stackLabel,
    newStackName,
    newStackNetwork,
    stackDetails,
  );
  form.append(stackFieldset);
  if (networks.length) {
    const networkHint = document.createElement('p');
    networkHint.className = 'hint';
    networkHint.textContent = `Networks: ${networks.map((item) => item.name).join(', ')} (created if missing)`;
    form.append(networkHint);
  }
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
  submit.textContent = 'Deploy and start';
  submit.disabled = pendingDependencies.length > 0;
  if (pendingDependencies.length) {
    const dependencySection = document.createElement('section');
    dependencySection.className = 'ui-card';
    const dependencyHeading = document.createElement('strong');
    dependencyHeading.textContent = 'Deploy dependencies first';
    const dependencyHint = document.createElement('p');
    dependencyHint.className = 'hint';
    dependencyHint.textContent =
      'Each dependency is installed through its own reviewed deployment form.';
    dependencySection.append(dependencyHeading, dependencyHint);
    for (const dependencyId of pendingDependencies) {
      const dependencyEntry = catalog.find((candidate) => candidate.id === dependencyId);
      if (!dependencyEntry) continue;
      const dependencyButton = document.createElement('button');
      dependencyButton.type = 'button';
      dependencyButton.className = 'ui-button ui-button--ghost';
      dependencyButton.textContent = `Deploy ${dependencyEntry.name}`;
      dependencyButton.onclick = () =>
        renderCatalogDeploymentEditor(
          root,
          dependencyEntry,
          apps,
          catalog,
          stacks,
          runtimeNetworks,
          publicDnsZone,
        );
      dependencySection.append(dependencyButton);
    }
    editor.append(dependencySection);
  }
  actions.append(cancel, submit);
  if (proxyAvailable) {
    const proxy = document.createElement('fieldset');
    proxy.className = 'manager-fieldset';
    const legend = document.createElement('legend');
    legend.textContent = 'Reverse proxy publication';
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent =
      'Optional. VPN routes use the selected proxy provider. Public routes also require configured DNS, firewall and proxy providers; HomeKhelper applies them in order.';
    const enabled = document.createElement('input');
    enabled.type = 'checkbox';
    enabled.name = 'proxy_enabled';
    const enabledLabel = document.createElement('label');
    enabledLabel.className = 'check-label';
    enabledLabel.append(
      enabled,
      document.createTextNode(' Publish this application through reverse proxy'),
    );
    const provider = document.createElement('select');
    provider.name = 'proxy_provider';
    for (const [id, name] of proxyProviders) {
      const option = document.createElement('option');
      option.value = id;
      option.textContent = name;
      provider.append(option);
    }
    const providerLabel = document.createElement('label');
    providerLabel.className = 'ui-field';
    providerLabel.textContent = 'Provider';
    providerLabel.append(provider);
    const mode = document.createElement('select');
    mode.name = 'proxy_mode';
    for (const [value, label] of [
      ['vpn', 'Internal / VPN only'],
      ['external', 'External HTTPS'],
      ['both', 'Internal and external'],
    ]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      option.disabled =
        value !== 'vpn' && !state.visiblePluginIds?.has('network.external-exposure');
      mode.append(option);
    }
    const modeLabel = document.createElement('label');
    modeLabel.className = 'ui-field';
    modeLabel.textContent = 'Exposure';
    modeLabel.append(mode);
    const defaultHostLabel = entry.id
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '');
    const hostname = managerTextField(
      'Hostname',
      'proxy_hostname',
      publicDnsZone ? `${defaultHostLabel}.${publicDnsZone}` : '',
      {
        type: 'text',
        placeholder: publicDnsZone ? `app.${publicDnsZone}` : 'app.example.org',
      },
    );
    const dnsHint = document.createElement('p');
    dnsHint.className = 'hint';
    dnsHint.textContent = publicDnsZone
      ? `Configured public DNS zone: ${publicDnsZone}. External HTTPS publication will synchronize its record when applied.`
      : 'The configured public DNS provider synchronizes this hostname when external exposure is applied.';
    hostname.append(dnsHint);
    const vpnBind = managerTextField('VPN bind address', 'proxy_vpn_bind', '', {
      type: 'text',
      placeholder: '100.64.0.1',
    });
    const externalBind = managerTextField('Private LAN proxy address', 'proxy_external_bind', '', {
      type: 'text',
      placeholder: '192.168.1.10',
    });
    const publicAddress = managerTextField(
      'Public IPv4 address for DNS',
      'proxy_public_address',
      '',
      { type: 'text', placeholder: 'Your public WAN IPv4 address' },
    );
    const fields = [providerLabel, modeLabel, hostname, vpnBind, externalBind, publicAddress];
    const updateProxyFields = () => {
      const active = enabled.checked;
      fields.forEach((field) => {
        field.hidden = !active;
      });
      hostname.querySelector('input').required = active;
      vpnBind.hidden = !active || mode.value === 'external';
      vpnBind.querySelector('input').required = active && mode.value !== 'external';
      externalBind.hidden = !active || mode.value === 'vpn';
      externalBind.querySelector('input').required = active && mode.value !== 'vpn';
      publicAddress.hidden = !active || mode.value === 'vpn';
      publicAddress.querySelector('input').required = active && mode.value !== 'vpn';
    };
    enabled.onchange = updateProxyFields;
    mode.onchange = updateProxyFields;
    updateProxyFields();
    proxy.append(legend, hint, enabledLabel, ...fields);
    form.append(proxy);
  }
  form.append(
    image,
    ...(accessFieldset ? [accessFieldset] : []),
    managerTextField('Launcher URL', 'url', '', {
      required: true,
      type: 'url',
      placeholder: 'https://service.example',
    }),
    managerTextField('Embed URL (optional)', 'embed_url', '', {
      type: 'url',
      placeholder: 'https://service.example',
    }),
    managerTextField('Favicon URL (optional)', 'icon', '', {
      type: 'url',
      placeholder: 'https://service.example/favicon.ico',
    }),
    feedback,
    actions,
  );
  applyAppsFormPrimitives(form);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    try {
      if (composeEditor) {
        deployment = { ...deployment, ...composeEditor.read() };
        networks = deployment.networks || [];
        primaryNetwork = networks[0]?.name || '';
        dependencies = composeDependencyDefinitions(deployment);
        devices = deployment.devices || [];
      }
      const stackChoice = stackSelect.value;
      if (stackChoice && stackChoice !== '__new__') {
        selectedStack = stackOptions.find((stack) => stack.id === stackChoice) || null;
        if (!selectedStack)
          throw new Error('The selected stack is no longer available. Refresh Apps and try again.');
        if (!selectedStack.networks?.length)
          throw new Error(
            'The selected stack has no managed network. Add a network to the stack first.',
          );
        networks = selectedStack.networks.map((name) => ({ name, exposure: 'internal' }));
        deployment.networks = networks;
      } else if (stackChoice === '__new__') {
        const name = String(newStackName.querySelector('input').value || '').trim();
        let stackNetwork = String(newStackNetwork.querySelector('input').value || '').trim();
        if (!name || name.length > 128) throw new Error('Enter a stack name of 1–128 characters.');
        if (!stackNetwork) throw new Error('Enter a private network name for the new stack.');
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(stackNetwork)) {
          throw new Error(
            'Use letters, numbers, dots, underscores or hyphens for the network name.',
          );
        }
        if (!networks.length) networks = [{ name: stackNetwork, exposure: 'internal' }];
        else stackNetwork = networks[0].name;
        deployment.networks = networks;
        selectedStack = null;
        createStackName = name;
      } else {
        selectedStack = null;
        createStackName = '';
      }
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Review the container configuration.');
      feedback.hidden = false;
      submit.disabled = false;
      return;
    }
    const configuredEntry = {
      ...entry,
      package: { ...entry.package, deployment },
    };
    const ports = (deployment.ports || [])
      .filter((port) => port.host_port)
      .map((port) => ({
        host_port: port.host_port,
        container_port: port.container_port,
        protocol: port.protocol,
      }));
    const runtimePlugin = runtimePluginId(runtime);
    let stackPlan = null;
    if (stackSelect.value === '__new__') {
      const stackId = `${entry.id
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 44)}-stack`;
      if (!stackId) {
        feedback.textContent = 'This application cannot be used to create a valid stack name.';
        feedback.hidden = false;
        submit.disabled = false;
        return;
      }
      stackPlan = {
        manifest_version: 1,
        id: stackId,
        name: createStackName,
        runtime,
        app_ids: [entry.id],
        networks: networks.map((network) => network.name),
        enabled: true,
      };
    } else if (selectedStack) {
      stackPlan = {
        ...selectedStack,
        app_ids: [...new Set([...(selectedStack.app_ids || []), entry.id])],
      };
    }
    submit.disabled = true;
    feedback.hidden = true;
    let proxyPlan = { publications: [], exposures: [] };
    let stackCatalogForPlan = catalog;
    const createInput = {
      id: entry.id,
      ...(runtimeNameForDeployment(deployment)
        ? { runtime_name: runtimeNameForDeployment(deployment) }
        : {}),
      image: entry.package.image,
      ports,
      volumes: deployment.volumes || [],
      secret_environment: deployment.secret_environment || [],
      devices,
      command: deployment.command || [],
    };
    if (runtime === 'apple_container') {
      createInput.networks = networks.map((network) => network.name);
    } else {
      createInput.network = stackPlan ? undefined : primaryNetwork || undefined;
    }
    let workloadDeployed = false;
    let stackApplied = false;
    try {
      if (dependencies.length) {
        const dependencyInventory = await pluginOperation(runtimePlugin, 'list', {});
        for (const { service: dependencyId, condition } of dependencies) {
          const dependencyEntry = catalog.find((candidate) => candidate.id === dependencyId);
          const dependencyRuntimeName = runtimeNameForDeployment(
            dependencyEntry?.package?.deployment,
          );
          if (
            !runtimeContainerIdentityForWorkload(
              dependencyInventory,
              dependencyId,
              dependencyRuntimeName,
            )
          ) {
            throw new Error(`Deploy dependency ${dependencyId} before deploying ${entry.id}.`);
          }
          await waitForComposeDependency(
            runtimePlugin,
            dependencyId,
            condition,
            undefined,
            dependencyRuntimeName,
          );
        }
      }
      if (stackPlan) {
        const required =
          runtime === 'apple_container'
            ? ['ensure_network']
            : ['ensure_network', 'connect_network'];
        if (!runtimeSupports(runtimeOperations, runtime, ...required)) {
          throw new Error(
            'The installed runtime cannot safely attach this app to its stack networks.',
          );
        }
        if (stackSelect.value === '__new__' && stacks.some((stack) => stack.id === stackPlan.id)) {
          throw new Error(
            'A stack with this application name already exists. Choose a different stack or use it from the list.',
          );
        }
      }
      await preflightCatalogWorkload(configuredEntry, createInput);
      if (fields.get('proxy_enabled') === 'on') {
        proxyPlan = catalogDeploymentProxyPlan(configuredEntry, {
          enabled: true,
          providerId: String(fields.get('proxy_provider')),
          exposure: String(fields.get('proxy_mode')),
          hostname: String(fields.get('proxy_hostname')).trim(),
          vpnBind: String(fields.get('proxy_vpn_bind')).trim(),
          externalBind: String(fields.get('proxy_external_bind')).trim(),
          publicAddress: String(fields.get('proxy_public_address')).trim(),
          publicDnsZone,
        });
        await preflightCatalogDeploymentProxy(proxyPlan);
      }
      const secretCount = (deployment.secret_environment || []).length;
      const secretNote = secretCount
        ? ` The definition references ${secretCount} secret environment value${secretCount === 1 ? '' : 's'}; the runtime will apply its existing secret access policy.`
        : '';
      if (
        !window.confirm(
          `Deploy ${entry.name} from ${entry.package.image}? This will pull the immutable image, create the workload and start it.${accessFieldset?.querySelector('[name="access_subject"]').value ? ` The selected person or group will also receive ${accessFieldset.querySelector('[name="access_level"]').value === 'open' ? 'permission to see and open' : 'permission to see'} this app.` : ''}${secretNote}`,
        )
      ) {
        submit.disabled = false;
        return;
      }
      await pluginOperation(runtimePlugin, 'pull_image', { image: entry.package.image });
      if (!stackPlan) {
        for (const network of networks) {
          await pluginOperation(runtimePlugin, 'ensure_network', { id: network.name });
        }
      }
      const deviceGrant = createInput.devices.length
        ? await requestContainerDeviceGrant(entry.id, createInput.devices)
        : null;
      await pluginOperation(runtimePlugin, 'create', createInput, { deviceGrant });
      try {
        if (runtime !== 'apple_container') {
          if (stackPlan) {
            stackCatalogForPlan = catalog.map((item) =>
              item.id === entry.id
                ? { ...item, package: { ...item.package, deployment: { ...deployment, networks } } }
                : item,
            );
            await reconcileStackMembership(
              stackPlan,
              selectedStack,
              pluginOperation,
              stackCatalogForPlan,
            );
            stackApplied = true;
          } else {
            for (const network of networks.slice(1)) {
              await pluginOperation(runtimePlugin, 'connect_network', {
                ...runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
                network: network.name,
              });
            }
          }
        } else if (stackPlan) {
          await pluginOperation('apps.core', 'upsert_stack', stackPlan);
          stackApplied = true;
        }
        await pluginOperation('apps.core', 'upsert', {
          id: entry.id,
          name: entry.name,
          url: String(fields.get('url')).trim(),
          embed_url: String(fields.get('embed_url')).trim() || null,
          icon: String(fields.get('icon') || '').trim() || null,
          enabled: true,
        });
        await pluginOperation(
          runtimePlugin,
          'start',
          runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
        );
        await applyCatalogDeploymentProxy(proxyPlan);
      } catch (error) {
        if (error?.composeProxyReconciliationUncertain) {
          error.message = `${errorMessage(error, 'Proxy recovery needs review.')} The workload remains running so pending recovery can inspect its live route safely.`;
          throw error;
        }
        if (stackApplied) {
          try {
            if (selectedStack) {
              await reconcileStackMembership(
                selectedStack,
                stackPlan,
                pluginOperation,
                stackCatalogForPlan,
              );
            } else {
              if (runtime !== 'apple_container') {
                for (const network of networks) {
                  await pluginOperation(runtimePlugin, 'disconnect_network', {
                    ...runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
                    network: network.name,
                  });
                }
              }
              await pluginOperation('apps.core', 'remove_stack', { id: stackPlan.id });
            }
          } catch (rollbackError) {
            error.message = `${errorMessage(error, 'Deployment failed.')} Stack cleanup also needs review: ${errorMessage(rollbackError, 'rollback failed.')}`;
          }
        }
        await pluginOperation('apps.core', 'remove', { id: entry.id }).catch(() => {});
        await pluginOperation(
          runtimePlugin,
          'remove',
          runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
        ).catch(() => {});
        throw error;
      }
      workloadDeployed = true;
      const selectedSubject = accessFieldset?.querySelector('[name="access_subject"]').value;
      if (selectedSubject) {
        const separator = selectedSubject.indexOf(':');
        await saveAppAccessAssignment(
          entry.id,
          {
            kind: selectedSubject.slice(0, separator),
            value: selectedSubject.slice(separator + 1),
          },
          accessFieldset.querySelector('[name="access_level"]').value,
        );
      }
      toast('Workload deployed and started');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = workloadDeployed
        ? `The workload is running, but app access could not be completed: ${errorMessage(error, 'the ACL update failed.')}`
        : errorMessage(error, 'Could not deploy this workload.');
      feedback.hidden = false;
      if (workloadDeployed) {
        submit.textContent = 'Return to Apps';
        submit.type = 'button';
        submit.disabled = false;
        submit.onclick = () =>
          renderAppsManager(root).catch((reason) => renderPluginError(root, reason));
      } else {
        submit.disabled = false;
      }
    }
  };
  editor.append(form);
  root.append(editor);
}

export function deploymentEditorControl(labelText, value, options = {}) {
  const label = document.createElement('label');
  label.className = 'ui-field';
  label.textContent = labelText;
  const control = document.createElement(options.select ? 'select' : 'input');
  control.className = 'ui-field-control';
  control.dataset.deploymentField = options.field;
  if (options.select) {
    for (const choice of options.select) {
      const option = document.createElement('option');
      option.value = choice.value;
      option.textContent = choice.label;
      control.append(option);
    }
  } else {
    control.type = options.type || 'text';
    if (options.min != null) control.min = String(options.min);
    if (options.max != null) control.max = String(options.max);
    if (options.placeholder) control.placeholder = options.placeholder;
  }
  if (options.type === 'checkbox') {
    control.checked = Boolean(value);
    label.classList.add('deployment-check-field');
  } else if (value != null) {
    control.value = String(value);
  }
  label.append(control);
  return label;
}

export function deploymentEditor(rootDeploymentInput, runtime) {
  const fieldset = document.createElement('fieldset');
  fieldset.className = 'manager-fieldset deployment-fieldset';
  const legend = document.createElement('legend');
  legend.textContent = 'Deployment';
  const intro = document.createElement('p');
  intro.className = 'hint';
  intro.textContent =
    'Edit ports, managed storage, private app networks, and runtime options. Publish an app separately through its proxy and DNS settings. Host paths are never accepted as storage sources.';
  fieldset.append(legend, intro);
  const commandGroup = document.createElement('section');
  commandGroup.className = 'deployment-collection';
  commandGroup.hidden = !['docker', 'podman'].includes(runtime);
  const commandHeading = document.createElement('h3');
  commandHeading.textContent = 'Command override';
  const commandHint = document.createElement('p');
  commandHint.className = 'hint';
  commandHint.textContent =
    'Optional argv list, one argument per line. HomeKhelper passes arguments directly without a shell.';
  const commandInput = document.createElement('textarea');
  commandInput.className = 'ui-field-control';
  commandInput.rows = 3;
  commandInput.spellcheck = false;
  commandInput.setAttribute('aria-label', 'Container command arguments');
  commandGroup.append(commandHeading, commandHint, commandInput);
  fieldset.append(commandGroup);

  const collections = [
    {
      key: 'ports',
      limit: 16,
      title: 'Ports',
      addLabel: 'Add port',
      emptyLabel: 'No ports are published.',
      create: () => ({ host_port: null, container_port: 8080, protocol: 'tcp' }),
      controls: (item) => [
        deploymentEditorControl('Host port (blank keeps it private)', item.host_port, {
          field: 'host_port',
          type: 'number',
          min: 1,
          max: 65535,
        }),
        deploymentEditorControl('Container port', item.container_port, {
          field: 'container_port',
          type: 'number',
          min: 1,
          max: 65535,
        }),
        deploymentEditorControl('Protocol', item.protocol || 'tcp', {
          field: 'protocol',
          select: [
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
          ],
        }),
      ],
      read: (row, original) => {
        const hostPort = row.querySelector('[data-deployment-field="host_port"]').value;
        const containerPort = Number(
          row.querySelector('[data-deployment-field="container_port"]').value,
        );
        if (!Number.isInteger(containerPort) || containerPort < 1 || containerPort > 65535) {
          throw new Error('Container ports must be between 1 and 65535.');
        }
        if (
          hostPort &&
          (!/^\d+$/.test(hostPort) || Number(hostPort) > 65535 || Number(hostPort) < 1)
        ) {
          throw new Error(
            'Host ports must be between 1 and 65535, or blank to keep the port private.',
          );
        }
        return {
          ...original,
          host_port: hostPort ? Number(hostPort) : null,
          container_port: containerPort,
          protocol: row.querySelector('[data-deployment-field="protocol"]').value,
        };
      },
    },
    {
      key: 'volumes',
      limit: 32,
      title: 'Managed storage',
      addLabel: 'Add storage mount',
      emptyLabel: 'No managed storage mounts are configured.',
      create: () => ({ name: 'data', mount_path: '/data', read_only: false }),
      controls: (item) => [
        deploymentEditorControl('Volume name', item.name || '', {
          field: 'name',
          placeholder: 'config',
        }),
        deploymentEditorControl('Container mount path', item.mount_path || '', {
          field: 'mount_path',
          placeholder: '/config',
        }),
        (() => {
          const control = deploymentEditorControl('Storage root ID', item.storage_root || '', {
            field: 'storage_root',
            placeholder: 'default',
          });
          const input = control.querySelector('input');
          if (input) {
            attachPathPickerButton(input, {
              mode: 'folder',
              title: 'Choose volume or subvolume root',
            });
          }
          return control;
        })(),
        deploymentEditorControl('Compression', item.btrfs_compression || '', {
          field: 'btrfs_compression',
          select: [
            { value: '', label: 'Use storage root default' },
            { value: 'zstd', label: 'Zstandard' },
            { value: 'lzo', label: 'LZO' },
            { value: 'zlib', label: 'zlib' },
          ],
        }),
        deploymentEditorControl('Owner UID (new volume)', item.owner_uid ?? '', {
          field: 'owner_uid',
          type: 'number',
          min: 0,
          max: 4294967295,
          placeholder: 'Optional',
        }),
        deploymentEditorControl('Owner GID (new volume)', item.owner_gid ?? '', {
          field: 'owner_gid',
          type: 'number',
          min: 0,
          max: 4294967295,
          placeholder: 'Optional',
        }),
        deploymentEditorControl('Read-only mount', item.read_only, {
          field: 'read_only',
          type: 'checkbox',
        }),
      ],
      read: (row, original) => {
        const name = row.querySelector('[data-deployment-field="name"]').value.trim();
        const mountPath = row.querySelector('[data-deployment-field="mount_path"]').value.trim();
        if (!name || !mountPath)
          throw new Error('Each managed volume needs a name and mount path.');
        const volume = {
          ...original,
          name,
          mount_path: mountPath,
          read_only: row.querySelector('[data-deployment-field="read_only"]').checked,
        };
        const storageRoot = row
          .querySelector('[data-deployment-field="storage_root"]')
          .value.trim();
        const compression = row.querySelector('[data-deployment-field="btrfs_compression"]').value;
        const ownerUidText = row.querySelector('[data-deployment-field="owner_uid"]').value.trim();
        const ownerGidText = row.querySelector('[data-deployment-field="owner_gid"]').value.trim();
        if (Boolean(ownerUidText) !== Boolean(ownerGidText)) {
          throw new Error('Owner UID and GID must be provided together.');
        }
        const parseOwnerId = (value, label) => {
          if (!value) return undefined;
          if (!/^\d+$/.test(value) || Number(value) > 4294967295) {
            throw new Error(`${label} must be a numeric ID between 0 and 4294967295.`);
          }
          return Number(value);
        };
        const ownerUid = parseOwnerId(ownerUidText, 'Owner UID');
        const ownerGid = parseOwnerId(ownerGidText, 'Owner GID');
        if (storageRoot) volume.storage_root = storageRoot;
        else delete volume.storage_root;
        if (compression) volume.btrfs_compression = compression;
        else delete volume.btrfs_compression;
        if (ownerUid != null && ownerGid != null) {
          volume.owner_uid = ownerUid;
          volume.owner_gid = ownerGid;
        } else {
          delete volume.owner_uid;
          delete volume.owner_gid;
        }
        return volume;
      },
    },
    {
      key: 'networks',
      limit: 16,
      title: 'Networks',
      addLabel: 'Add network',
      emptyLabel: 'No app networks are declared.',
      create: () => ({ name: 'app-private', exposure: 'internal' }),
      controls: (item) => [
        deploymentEditorControl('Private network name', item.name || '', {
          field: 'name',
          placeholder: 'media-private',
        }),
      ],
      read: (row, original) => {
        const name = row.querySelector('[data-deployment-field="name"]').value.trim();
        if (!name) throw new Error('Each app network needs a name.');
        return {
          ...original,
          name,
          exposure: 'internal',
        };
      },
    },
    {
      key: 'devices',
      limit: 16,
      title: 'Container devices',
      addLabel: 'Add device',
      emptyLabel: 'No host devices are exposed to this app.',
      create: () => ({ host_path: '/dev/dri/renderD128', read_only: true }),
      controls: (item) => [
        deploymentEditorControl('Exact /dev path', item.host_path || '', {
          field: 'host_path',
          placeholder: '/dev/dri/renderD128',
        }),
        deploymentEditorControl('Read-only (recommended)', item.read_only !== false, {
          field: 'read_only',
          type: 'checkbox',
        }),
      ],
      read: (row, original) => {
        const hostPath = row.querySelector('[data-deployment-field="host_path"]').value.trim();
        if (!/^\/dev\/[A-Za-z0-9._/-]+$/.test(hostPath) || hostPath.includes('..')) {
          throw new Error('Use one exact device path under /dev; traversal is not allowed.');
        }
        return {
          ...original,
          host_path: hostPath,
          read_only: row.querySelector('[data-deployment-field="read_only"]').checked,
        };
      },
    },
  ];

  const listByKey = new Map();
  for (const collection of collections) {
    const section = document.createElement('section');
    section.className = 'deployment-collection';
    const header = document.createElement('div');
    header.className = 'deployment-collection-heading';
    const heading = document.createElement('h3');
    heading.textContent = collection.title;
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'ui-button ui-button--ghost deployment-add';
    add.textContent = collection.addLabel;
    const list = document.createElement('div');
    list.className = 'deployment-collection-list';
    list.dataset.deploymentList = collection.key;
    header.append(heading, add);
    section.append(header, list);
    fieldset.append(section);
    listByKey.set(collection.key, { collection, list, add });
  }

  const readSource = () => {
    try {
      const parsed = JSON.parse(rootDeploymentInput.value);
      return parsed && !Array.isArray(parsed) && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  };
  const writeControls = () => {
    const source = readSource();
    if (!source) return;
    try {
      for (const { collection, list } of listByKey.values()) {
        source[collection.key] = [...list.querySelectorAll('.deployment-row')].map((row) =>
          collection.read(row, JSON.parse(row.dataset.original || '{}')),
        );
      }
      if (!commandGroup.hidden) {
        const command = commandInput.value
          .split('\n')
          .map((argument) => argument.trim())
          .filter(Boolean);
        if (
          command.length > 128 ||
          command.some((argument) => argument.includes('\0') || argument.length > 4096)
        ) {
          throw new Error('Use up to 128 command arguments, each no longer than 4096 characters.');
        }
        if (command.length) source.command = command;
        else delete source.command;
      }
      const devices = Array.isArray(source.devices) ? source.devices : [];
      const access = Array.isArray(source.privileged_access) ? source.privileged_access : [];
      source.privileged_access = devices.length
        ? [...new Set([...access, 'managed_device_access'])]
        : access.filter((item) => item !== 'managed_device_access');
      rootDeploymentInput.value = JSON.stringify(source, null, 2);
      rootDeploymentInput.setCustomValidity('');
    } catch (error) {
      rootDeploymentInput.setCustomValidity(error.message);
    }
  };
  const renderControls = (source) => {
    commandInput.value = Array.isArray(source.command) ? source.command.join('\n') : '';
    for (const { collection, list, add } of listByKey.values()) {
      list.replaceChildren();
      const entries = Array.isArray(source[collection.key]) ? source[collection.key] : [];
      add.disabled = entries.length >= collection.limit;
      add.title = add.disabled
        ? `Maximum of ${collection.limit} ${collection.title.toLowerCase()}.`
        : '';
      if (entries.length === 0) {
        const empty = document.createElement('p');
        empty.className = 'hint deployment-empty';
        empty.textContent = collection.emptyLabel;
        list.append(empty);
      }
      entries.forEach((item) => {
        const row = document.createElement('div');
        row.className = 'deployment-row';
        row.dataset.original = JSON.stringify(item);
        row.append(...collection.controls(item));
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'ui-button ui-button--ghost deployment-remove';
        remove.textContent = 'Remove';
        remove.setAttribute('aria-label', `Remove ${collection.title.toLowerCase()} entry`);
        remove.addEventListener('click', () => {
          row.remove();
          writeControls();
          if (list.querySelectorAll('.deployment-row').length === 0) {
            const empty = document.createElement('p');
            empty.className = 'hint deployment-empty';
            empty.textContent = collection.emptyLabel;
            list.append(empty);
          }
        });
        row.append(remove);
        list.append(row);
        row.addEventListener('input', writeControls);
        row.addEventListener('change', writeControls);
      });
    }
  };

  // Keep add-button listeners outside the row renderer so JSON edits never duplicate them.
  for (const { collection, list, add } of listByKey.values()) {
    add.addEventListener('click', () => {
      const source = readSource() || {};
      try {
        source[collection.key] = [...list.querySelectorAll('.deployment-row')].map((row) =>
          collection.read(row, JSON.parse(row.dataset.original || '{}')),
        );
      } catch (error) {
        rootDeploymentInput.setCustomValidity(error.message);
        return;
      }
      source[collection.key].push(collection.create());
      rootDeploymentInput.value = JSON.stringify(source, null, 2);
      rootDeploymentInput.setCustomValidity('');
      renderControls(source);
    });
  }
  commandInput.addEventListener('input', writeControls);
  rootDeploymentInput.addEventListener('input', () => {
    const source = readSource();
    if (source) {
      rootDeploymentInput.setCustomValidity('');
      renderControls(source);
    }
  });
  const source = readSource();
  renderControls(source || {});
  return fieldset;
}
