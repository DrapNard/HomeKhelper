// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderAclRules } from './acl.js';
import { refreshServerDirectory } from './directory-tables.js';
import { renderAuditLog } from './directory-users.js';
import {
  renderApiToken,
  renderHostFilesystemElevation,
  renderPasskeyRegistration,
} from './security.js';
import { renderServerApps, renderServerNetwork } from './server-settings.js';
import { pluginOperation } from '../apps/runtime.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { renderGenerationJobs, settingsLaunchButton } from '../plugins/install.js';
import { errorMessage, selectWorkspaceSection, toast } from '../shell/router.js';
import { visibleTabDestination } from '../shell/workspace-tabs.js';

export function selectSettingsTab(name) {
  const targetTab = [...document.querySelectorAll('[data-settings-tab]')].find(
    (tab) => tab.dataset.settingsTab === name,
  );
  if (!targetTab || targetTab.hidden) return;
  document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
    const selected = tab.dataset.settingsTab === name;
    tab.classList.toggle('active', selected);
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll('[data-settings-section]').forEach((section) => {
    section.hidden = section.dataset.settingsSection !== name;
  });
}

export async function renderServerPower(root) {
  root.replaceChildren();
  const nodeMode = state.visiblePluginIds?.has('nodes.core');
  if (!nodeMode && !state.visiblePluginIds?.has('system.core')) return;

  const section = document.createElement('section');
  section.className = 'settings-card';
  const title = document.createElement('h2');
  title.textContent = 'Power management';
  const description = document.createElement('p');
  description.textContent = nodeMode
    ? 'Restart or shut down an enrolled node with a configured secure transport.'
    : 'Restart or shut down the HomeKhelper host.';
  section.append(title, description);

  if (nodeMode) {
    let status;
    try {
      status = await pluginOperation('nodes.core', 'status', {});
    } catch (error) {
      const notice = document.createElement('p');
      notice.className = 'ui-alert';
      notice.textContent = errorMessage(error, 'Node power controls are unavailable.');
      section.append(notice);
      root.append(section);
      return;
    }

    const peers = Array.isArray(status?.peers) ? status.peers : [];
    const transports = Array.isArray(status?.transports) ? status.transports : [];
    const configuredTransports = new Set(
      transports
        .filter((transport) => transport?.configured === true && transport?.revoked !== true)
        .map((transport) => transport.node_id)
        .filter((nodeId) => typeof nodeId === 'string' && nodeId.length > 0),
    );
    const localNodeId = status?.configuration?.local_node_id;
    const targets = peers.filter(
      (peer) =>
        typeof peer?.node_id === 'string' &&
        peer.node_id.length > 0 &&
        peer.node_id !== localNodeId &&
        peer.revoked !== true &&
        configuredTransports.has(peer.node_id),
    );

    if (!targets.length) {
      const notice = document.createElement('p');
      notice.className = 'hint';
      notice.textContent = 'No enrolled node has an active configured transport.';
      section.append(notice);
      root.append(section);
      return;
    }

    const targetLabel = document.createElement('label');
    targetLabel.textContent = 'Target node';
    const targetSelect = document.createElement('select');
    targetSelect.className = 'ui-input';
    targetSelect.setAttribute('aria-label', 'Target node');
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'Choose a node';
    targetSelect.append(placeholder);
    for (const peer of targets) {
      const option = document.createElement('option');
      option.value = peer.node_id;
      option.textContent = peer.node_id;
      targetSelect.append(option);
    }
    targetLabel.append(targetSelect);

    const controls = document.createElement('div');
    controls.className = 'ui-inline';
    const actions = [
      ['remote_reboot', 'Restart node', 'REBOOT NODE', 'power.reboot', 'reboot'],
      ['remote_shutdown', 'Shut down node', 'SHUT DOWN NODE', 'power.shutdown', 'poweroff'],
    ];
    for (const [operation, label, confirmationPrefix, capability, scheduledAction] of actions) {
      const button = document.createElement('button');
      button.type = 'button';
      button.type = 'button';
      button.className =
        operation === 'remote_shutdown' ? 'ui-button ui-button--danger' : 'ui-button';
      button.textContent = label;
      button.disabled = true;
      button.dataset.requiredCapability = capability;
      button.onclick = async () => {
        const nodeId = targetSelect.value;
        if (!targets.some((peer) => peer.node_id === nodeId)) {
          toast('Choose an enrolled node with a configured transport.');
          return;
        }
        const confirmation = `${confirmationPrefix} ${nodeId}`;
        const typed = window.prompt(`Type ${confirmation} to continue:`, '');
        if (typed !== confirmation) {
          if (typed !== null) toast('Confirmation did not match; no action was sent.');
          return;
        }

        button.disabled = true;
        try {
          const requestId =
            typeof crypto.randomUUID === 'function'
              ? crypto.randomUUID()
              : (() => {
                  const bytes = crypto.getRandomValues(new Uint8Array(16));
                  bytes[6] = (bytes[6] & 0x0f) | 0x40;
                  bytes[8] = (bytes[8] & 0x3f) | 0x80;
                  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0'));
                  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10).join('')}`;
                })();
          await pluginOperation('nodes.core', operation, {
            node_id: nodeId,
            request_id: requestId,
            confirmation,
          });
          toast(`${nodeId}: ${scheduledAction === 'reboot' ? 'restart' : 'shutdown'} scheduled`);
        } catch (error) {
          toast(errorMessage(error, `${label} was denied or could not be scheduled.`));
        } finally {
          button.disabled = false;
        }
      };
      controls.append(button);
    }
    targetSelect.onchange = () => {
      for (const button of controls.children) button.disabled = !targetSelect.value;
    };
    section.append(targetLabel, controls);
    root.append(section);
    return;
  }

  let descriptors;
  try {
    descriptors = await json('/api/v1/plugins/system.core/operations');
  } catch (error) {
    const notice = document.createElement('p');
    notice.className = 'ui-alert';
    notice.textContent = errorMessage(error, 'Power controls are unavailable.');
    section.append(notice);
    root.append(section);
    return;
  }

  const capabilities = new Map(
    (Array.isArray(descriptors) ? descriptors : []).map(({ operation }) => [
      operation?.id,
      operation?.capability,
    ]),
  );
  const actions = [
    ['reboot', 'Restart server', 'REBOOT THIS HOST', 'power.reboot'],
    ['poweroff', 'Shut down server', 'POWER OFF THIS HOST', 'power.shutdown'],
  ].filter(([operation, , , capability]) => capabilities.get(operation) === capability);
  if (!actions.length) {
    const unavailable = document.createElement('p');
    unavailable.className = 'hint';
    unavailable.textContent = 'Power controls are disabled for this server.';
    section.append(unavailable);
    root.append(section);
    return;
  }

  const controls = document.createElement('div');
  controls.className = 'ui-inline';
  for (const [operation, label, confirmation, capability] of actions) {
    const button = document.createElement('button');
    button.type = 'button';
    button.type = 'button';
    button.className = operation === 'poweroff' ? 'ui-button ui-button--danger' : 'ui-button';
    button.textContent = label;
    button.onclick = async () => {
      const typed = window.prompt(`Type ${confirmation} to continue:`, '');
      if (typed !== confirmation) {
        if (typed !== null) toast('Confirmation did not match; no action was sent.');
        return;
      }
      button.disabled = true;
      try {
        await pluginOperation('system.core', operation, { confirmation });
        toast(operation === 'reboot' ? 'Server restart scheduled' : 'Server shutdown scheduled');
      } catch (error) {
        toast(errorMessage(error, `${label} was denied or could not be scheduled.`));
        button.disabled = false;
      }
    };
    button.dataset.requiredCapability = capability;
    controls.append(button);
  }
  section.append(controls);
  root.append(section);
}

export function renderSettingsSectionFailure(root, label, error) {
  root.replaceChildren();
  const notice = document.createElement('p');
  notice.className = error?.status === 403 ? 'hint' : 'ui-alert';
  notice.textContent =
    error?.status === 403
      ? `You do not have permission to manage ${label}.`
      : `${label} could not be loaded: ${errorMessage(error, 'Request failed.')}`;
  root.append(notice);
}

export async function loadSettingsSection(root, label, load, render) {
  try {
    render(await load());
  } catch (error) {
    renderSettingsSectionFailure(root, label, error);
  }
}

export const legacyServerSettingsButton = document.querySelector('[data-action="settings"]');

export async function renderHostAccessPolicy(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Sensitive file access';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Set how long a verified elevation lasts and whether a passkey is required for protected system files.';
  heading.append(title, description);
  root.append(heading);

  const form = document.createElement('form');
  form.className = 'settings-create-form';
  const ttl = ui.textField('Elevation duration (seconds)', 'elevation_ttl_seconds', {
    type: 'number',
    value: '300',
    required: true,
  });
  const ttlInput = ttl.querySelector('input');
  ttlInput.min = '30';
  ttlInput.max = '900';
  ttlInput.step = '1';

  const factorRow = document.createElement('label');
  factorRow.className = 'setting-row setting-row--control';
  const factorLabel = document.createElement('span');
  factorLabel.textContent = 'Require passkey verification';
  const factor = document.createElement('input');
  factor.type = 'checkbox';
  factor.name = 'require_second_factor';
  factorRow.append(factorLabel, factor);

  const verifierStatus = document.createElement('p');
  verifierStatus.className = 'hint';
  verifierStatus.setAttribute('role', 'status');
  const warning = ui.alert(
    'When required, elevation stays unavailable until a passkey is registered and the server can verify it.',
    { variant: 'warning', icon: 'info' },
  );
  const feedback = document.createElement('p');
  feedback.className = 'hint';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;
  const submit = ui.button('Save security policy', { type: 'submit', variant: 'primary' });
  form.append(ttl, factorRow, warning, verifierStatus, feedback, submit);
  root.append(form);

  const load = async () => {
    const policy = await json('/api/v1/server/settings/host-access');
    ttlInput.value = String(policy.elevation_ttl_seconds);
    factor.checked = policy.require_second_factor === true;
    verifierStatus.textContent = policy.passkey_verifier_configured
      ? 'A passkey verifier is configured on this server.'
      : 'No passkey verifier is configured on this server.';
    return policy;
  };
  try {
    await load();
  } catch (error) {
    form.querySelectorAll('input, button').forEach((control) => (control.disabled = true));
    feedback.textContent = errorMessage(error, 'Could not load the security policy.');
    feedback.hidden = false;
    return;
  }
  form.onsubmit = async (event) => {
    event.preventDefault();
    feedback.hidden = true;
    submit.disabled = true;
    try {
      const policy = await json('/api/v1/server/settings/host-access', {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          elevation_ttl_seconds: Number(ttlInput.value),
          require_second_factor: factor.checked,
        }),
      });
      ttlInput.value = String(policy.elevation_ttl_seconds);
      factor.checked = policy.require_second_factor === true;
      verifierStatus.textContent = policy.passkey_verifier_configured
        ? 'A passkey verifier is configured on this server.'
        : 'No passkey verifier is configured on this server.';
      feedback.textContent = 'Security policy saved.';
      feedback.hidden = false;
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Security policy could not be saved.');
      feedback.hidden = false;
    } finally {
      submit.disabled = false;
    }
  };
}

export async function renderOidcProvider(root) {
  root.replaceChildren();
  const group = document.createElement('details');
  group.className = 'explorer-group';
  group.open = true;
  const summary = document.createElement('summary');
  summary.textContent = 'OIDC provider';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Register relying parties for HomeKhelper local accounts. Each user must explicitly consent before a client receives an authorization code.';
  group.append(summary, description);
  root.append(group);
  let clients;
  try {
    clients = await json('/api/v1/oidc/provider/clients');
  } catch (error) {
    const card = ui.card([], { className: 'oidc-unavailable-card' });
    const unavailable = document.createElement('p');
    unavailable.className = 'hint';
    unavailable.textContent =
      'The local OIDC provider is not enabled for this server. Configure an HTTPS issuer before registering clients.';
    const guideBtn = ui.button('Open External access plan', {
      variant: 'secondary',
      size: 'small',
      icon: 'network',
      onClick: () =>
        import('../shell/router.js').then((m) =>
          m.selectWorkspaceSection('network', 'external', 'External access plan'),
        ),
    });
    card.append(unavailable, guideBtn);
    group.append(card);
    return;
  }
  const create = document.createElement('div');
  create.className = 'settings-list settings-create-form';
  const name = document.createElement('input');
  name.className = 'ui-field-control';
  name.placeholder = 'Client name';
  name.maxLength = 128;
  const clientId = document.createElement('input');
  clientId.className = 'ui-field-control';
  clientId.placeholder = 'Client ID';
  clientId.maxLength = 128;
  const redirect = document.createElement('input');
  redirect.className = 'ui-field-control';
  redirect.placeholder = 'HTTPS redirect URI';
  redirect.type = 'url';
  const add = settingsLaunchButton('Register client', async () => {
    const id = clientId.value.trim();
    const redirectUri = redirect.value.trim();
    if (!id || !name.value.trim() || !redirectUri) {
      toast('Client name, ID, and redirect URI are required.');
      return;
    }
    add.disabled = true;
    try {
      await json('/api/v1/oidc/provider/clients', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id,
          name: name.value.trim(),
          redirect_uris: [redirectUri],
          allowed_scopes: ['openid', 'profile'],
        }),
      });
      toast('OIDC client registered.');
      await renderOidcProvider(root);
    } catch (error) {
      toast(errorMessage(error, 'OIDC client was rejected.'));
    } finally {
      add.disabled = false;
    }
  });
  create.append(name, clientId, redirect, add);
  group.append(create);
  if (!clients.length) {
    group.append(
      ui.emptyState(
        'No relying parties registered',
        'Register an OIDC client above to get started.',
      ),
    );
    return;
  }
  const list = document.createElement('div');
  list.className = 'settings-list';
  for (const client of clients) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const label = document.createElement('strong');
    label.textContent = client.name;
    const metadata = document.createElement('span');
    metadata.textContent = `${client.id} · ${[...client.redirect_uris].join(', ')}`;
    details.append(label, metadata);
    const remove = settingsLaunchButton('Remove', async () => {
      remove.disabled = true;
      try {
        await json(`/api/v1/oidc/provider/clients/${encodeURIComponent(client.id)}`, {
          method: 'DELETE',
        });
        toast('OIDC client and outstanding consent removed.');
        await renderOidcProvider(root);
      } catch (error) {
        remove.disabled = false;
        toast(errorMessage(error, 'OIDC client could not be removed.'));
      }
    });
    remove.classList.add('danger-button');
    row.append(details, remove);
    list.append(row);
  }
  group.append(list);
}

export function renderExternalPlugins(root, plugins) {
  if (!plugins.length) return;
  const heading = document.createElement('h3');
  heading.textContent = 'Generation plugins';
  root.append(heading);
  for (const plugin of plugins) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = plugin.name;
    const description = document.createElement('span');
    const dependencies = Array.isArray(plugin.dependencies) ? plugin.dependencies : [];
    const enabledDependents = Array.isArray(plugin.enabled_dependents)
      ? plugin.enabled_dependents
      : [];
    const state = plugin.loaded
      ? 'loaded'
      : plugin.enabled
        ? 'enabled · waiting for dependencies'
        : 'unloaded';
    const dependencySummary = dependencies.length
      ? ` · requires ${dependencies.join(', ')}${plugin.dependencies_ready ? '' : ' (not ready)'}`
      : '';
    const dependentSummary = enabledDependents.length
      ? ` · required by ${enabledDependents.join(', ')}`
      : '';
    description.textContent = `${plugin.id} · ${plugin.kind} · v${plugin.version} · ${state}${dependencySummary}${dependentSummary}`;
    details.append(name, description);
    const button = document.createElement('button');
    button.type = 'button';
    button.className =
      plugin.enabled && plugin.loaded
        ? 'ui-button ui-button--ghost'
        : 'ui-button ui-button--primary';
    button.type = 'button';
    button.textContent =
      plugin.enabled && plugin.loaded ? 'Disable' : plugin.enabled ? 'Retry load' : 'Enable';
    const blockedByDependency =
      !plugin.loaded && dependencies.length > 0 && !plugin.dependencies_ready;
    const blockedByDependent = plugin.enabled && enabledDependents.length > 0;
    button.disabled = Boolean(blockedByDependency || blockedByDependent);
    if (blockedByDependency) {
      button.title = `Enable its dependencies first: ${dependencies.join(', ')}`;
    } else if (blockedByDependent) {
      button.title = `Enabled plugins depend on this plugin: ${enabledDependents.join(', ')}`;
    }
    button.onclick = async () => {
      button.disabled = true;
      try {
        await json(`/api/v1/plugins/${encodeURIComponent(plugin.id)}/enabled`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ enabled: !(plugin.enabled && plugin.loaded) }),
        });
        toast(`${plugin.name} ${plugin.enabled ? 'disabled' : 'enabled'}.`);
        const updated = await json('/api/v1/plugins/external');
        root.replaceChildren();
        renderExternalPlugins(root, updated);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Plugin lifecycle change failed.'));
        button.disabled = false;
      }
    };
    row.append(details, button);
    root.append(row);
  }
}

export function wireSettingsSections() {
  document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
    tab.onclick = () => selectSettingsTab(tab.dataset.settingsTab);
    tab.onkeydown = (event) => {
      const tabs = [...document.querySelectorAll('[data-settings-tab]')];
      const next = visibleTabDestination(tabs, tab, event.key);
      if (!next) return;
      event.preventDefault();
      selectSettingsTab(next.dataset.settingsTab);
      next.focus();
    };
  });

  if (legacyServerSettingsButton)
    legacyServerSettingsButton.onclick = async () => {
      const root = document.querySelector('#server-settings');
      const powerRoot = document.querySelector('#server-power');
      const usersRoot = document.querySelector('#server-users');
      const groupsRoot = document.querySelector('#server-groups');
      const aclRoot = document.querySelector('#server-acl');
      const auditRoot = document.querySelector('#server-audit');
      const tokenRoot = document.querySelector('#server-api-token');
      const pluginsRoot = document.querySelector('#server-plugins');
      const generationsRoot = document.querySelector('#server-generations');
      const themeRoot = document.querySelector('#server-theme');
      const appsRoot = document.querySelector('#server-apps');
      const networkRoot = document.querySelector('#server-network');
      const oidcProviderRoot = document.querySelector('#server-oidc-provider');
      const securityRoot = document.querySelector('#server-security');
      const deploymentsTab = document.querySelector('[data-settings-tab="deployments"]');
      powerRoot.replaceChildren();
      const isAdministrator = state.currentSubject?.roles?.includes('administrator') === true;
      document.querySelector('[data-settings-tab="security"]').hidden = !isAdministrator;
      deploymentsTab.hidden = !isAdministrator;
      root.textContent = 'Loading server information…';
      usersRoot.replaceChildren();
      groupsRoot.replaceChildren();
      aclRoot.replaceChildren();
      auditRoot.replaceChildren();
      pluginsRoot.replaceChildren();
      generationsRoot.replaceChildren();
      themeRoot.replaceChildren();
      appsRoot.replaceChildren();
      networkRoot.replaceChildren();
      oidcProviderRoot.replaceChildren();
      securityRoot.replaceChildren();
      const globalThemeNotice = document.createElement('p');
      globalThemeNotice.className = 'ui-alert';
      globalThemeNotice.textContent =
        'Import a data-only JSON theme package. CSS, scripts and remote resources are intentionally rejected.';
      const importInput = document.createElement('input');
      importInput.type = 'file';
      importInput.className = 'ui-file-input';
      importInput.accept = 'application/json,.json,.hktheme';
      importInput.onchange = async () => {
        const file = importInput.files?.[0];
        if (!file) return;
        if (file.size > 1024 * 1024) {
          toast('Theme package must be 1 MiB or smaller.');
          return;
        }
        try {
          const packageData = JSON.parse(await file.text());
          await json('/api/v1/themes/global', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(packageData),
          });
          toast('Global theme imported');
          selectWorkspaceSection('management', 'appearance', 'Global appearance');
        } catch (error) {
          toast(errorMessage(error, 'Theme package could not be imported.'));
        }
      };
      themeRoot.append(globalThemeNotice, importInput);
      try {
        const packages = await json('/api/v1/themes/global');
        for (const packageData of packages) {
          const row = document.createElement('div');
          row.className = 'setting-row';
          const details = document.createElement('div');
          const name = document.createElement('strong');
          name.textContent = packageData.name;
          const identifier = document.createElement('span');
          identifier.textContent = packageData.id;
          details.append(name, identifier);
          row.append(details, document.createTextNode('Available'));
          themeRoot.append(row);
        }
      } catch (error) {
        themeRoot.append(
          document.createTextNode(errorMessage(error, 'Could not load global themes.')),
        );
      }
      renderApiToken(tokenRoot);
      selectSettingsTab('overview');
      document.querySelector('#server-settings-dialog').showModal();
      await renderServerPower(powerRoot);
      try {
        const health = await json('/api/v1/health');
        const rows = [
          ['Platform', `${health.platform.os} · ${health.platform.architecture}`],
          ['Secret store', health.platform.secret_store],
          ['Snapshot filesystem', health.platform.snapshot_fs],
        ].map(([label, value]) => {
          const row = document.createElement('div');
          row.className = 'setting-row';
          const span = document.createElement('span');
          span.textContent = label;
          const strong = document.createElement('strong');
          strong.textContent = String(value);
          row.append(span, strong);
          return row;
        });
        root.replaceChildren(...rows);
        await renderPasskeyRegistration(root);
        renderHostFilesystemElevation(root);
      } catch (error) {
        root.textContent = error.message;
      }
      await refreshServerDirectory();
      await Promise.all([
        loadSettingsSection(
          aclRoot,
          'access rules',
          () => json('/api/v1/policy/rules'),
          renderAclRules,
        ),
        loadSettingsSection(auditRoot, 'audit log', () => json('/api/v1/audit'), renderAuditLog),
        loadSettingsSection(
          pluginsRoot,
          'plugin management',
          () => json('/api/v1/plugins/external'),
          (plugins) => renderExternalPlugins(pluginsRoot, plugins),
        ),
        loadSettingsSection(
          appsRoot,
          'application management',
          () => renderServerApps(appsRoot),
          () => {},
        ),
        loadSettingsSection(
          networkRoot,
          'network provider settings',
          () => renderServerNetwork(networkRoot),
          () => {},
        ),
        loadSettingsSection(
          oidcProviderRoot,
          'OIDC provider settings',
          () => renderOidcProvider(oidcProviderRoot),
          () => {},
        ),
      ]);
      if (isAdministrator) {
        await loadSettingsSection(
          generationsRoot,
          'generation management',
          () => json('/api/v1/generations/jobs'),
          (jobs) => renderGenerationJobs(generationsRoot, jobs),
        );
      }
      if (isAdministrator) await renderHostAccessPolicy(securityRoot);
    };
}
