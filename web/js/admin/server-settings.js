// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { openAccessRuleForResource } from './acl.js';
import { pluginOperation } from '../apps/runtime.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { settingsLaunchButton } from '../plugins/install.js';
import { errorMessage, selectView, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export async function renderServerApps(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Application administration';
  heading.append(
    title,
    settingsLaunchButton('Open Apps workspace', () => {
      document.querySelector('#server-settings-dialog').close();
      selectView('apps', 'Apps');
    }),
  );
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Manage launchers, Compose stacks, catalog imports, runtime networks and visibility from one workspace. The list includes disabled apps you can manage; launcher visibility still follows each user’s app.view rule.';
  root.append(heading, description);
  let apps;
  try {
    apps = await pluginOperation('apps.core', 'list_managed', {});
  } catch (error) {
    root.append(
      ui.alert(
        error.status === 403
          ? 'App administration requires app.manage access for the Apps workspace and each managed app.'
          : errorMessage(error, 'Could not load manageable applications.'),
        { variant: error.status === 403 ? 'warning' : 'danger', icon: 'warning' },
      ),
    );
    return;
  }
  if (!apps.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No applications are manageable with the current app.manage policy.';
    root.append(empty);
    return;
  }
  for (const app of apps.slice().sort((left, right) => left.name.localeCompare(right.name))) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = app.name;
    const summary = document.createElement('span');
    summary.textContent = `${app.enabled ? 'Enabled' : 'Disabled'} · app:${app.id}`;
    details.append(name, summary);
    const open = settingsLaunchButton('Manage', () => {
      document.querySelector('#server-settings-dialog').close();
      selectView('apps', 'Apps');
    });
    const access = settingsLaunchButton('Access', () =>
      openAccessRuleForResource({
        id: `app-${app.id}`,
        resource: `app:${app.id}`,
        action: 'app.view',
        label: `${app.name} launcher visibility`,
      }),
    );
    access.setAttribute('aria-label', `Manage launcher visibility for ${app.name}`);
    const appOpenAccess = settingsLaunchButton('Open access', () =>
      openAccessRuleForResource({
        id: `app-${app.id}-open`,
        resource: `app:${app.id}`,
        action: 'app.open',
        label: `${app.name} launch access`,
      }),
    );
    appOpenAccess.setAttribute('aria-label', `Manage open access for ${app.name}`);
    row.append(details, access, appOpenAccess, open);
    root.append(row);
  }
}

export async function renderServerNetwork(root) {
  root.replaceChildren();
  const group = document.createElement('details');
  group.className = 'explorer-group';
  group.open = true;
  const summary = document.createElement('summary');
  summary.textContent = 'Host firewall provider';
  const card = ui.card([], { className: 'firewall-provider-settings' });
  const intro = document.createElement('p');
  intro.className = 'hint';
  intro.textContent =
    'Choose the provider used for managed external HTTPS rules. Firewall changes still require a separate, explicitly confirmed apply action.';
  card.append(intro);
  group.append(summary, card);
  root.append(group);
  if (state.visiblePluginIds?.has('network.external-exposure')) {
    const firewall = document.createElement('section');
    firewall.className = 'firewall-provider-settings';
    const firewallHeading = document.createElement('strong');
    firewallHeading.textContent = 'Linux host firewall';
    firewall.append(firewallHeading);
    try {
      const status = await pluginOperation('network.external-exposure', 'firewall_status', {});
      const selected = status.provider?.split('.').at(-1);
      const statusLine = document.createElement('p');
      statusLine.className = 'hint';
      statusLine.textContent = `Current provider: ${selected || 'unconfigured'}${status.environment_override ? ' (fixed by daemon environment)' : ''}.`;
      firewall.append(statusLine);
      if (state.currentSubject?.roles?.includes('administrator') && status.configurable) {
        const controls = document.createElement('div');
        controls.className = 'ui-inline';
        const provider = document.createElement('select');
        provider.className = 'ui-select';
        provider.setAttribute('aria-label', 'Linux host firewall provider');
        for (const [value, label] of [
          ['disabled', 'Disabled'],
          ['iptables', 'iptables'],
          ['nftables', 'nftables'],
        ]) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = label;
          provider.append(option);
        }
        provider.value = ['disabled', 'iptables', 'nftables'].includes(selected)
          ? selected
          : 'disabled';
        const save = document.createElement('button');
        save.type = 'button';
        save.className = 'ui-button';
        save.textContent = 'Save provider';
        save.onclick = async () => {
          if (
            !(await ui.confirm(
              'Change firewall provider',
              `Select ${provider.value} as the host firewall provider? This does not apply or remove host rules. Disable external HTTPS publications, then successfully run “Remove managed firewall rules” on the current provider before switching.`,
              { confirmLabel: 'Save provider' },
            ))
          )
            return;
          save.disabled = true;
          try {
            const result = await pluginOperation(
              'network.external-exposure',
              'configure_firewall',
              {
                provider: provider.value,
              },
            );
            toast(`Firewall provider saved: ${result.provider}. No host rules were changed.`);
            await renderServerNetwork(root);
          } catch (error) {
            toast(errorMessage(error, 'Firewall provider could not be saved.'));
            save.disabled = false;
          }
        };
        controls.append(provider, save);
        firewall.append(controls);
      } else if (status.environment_override) {
        const override = document.createElement('p');
        override.className = 'hint';
        override.textContent =
          'Provider selection is fixed by HOMEKHELPER_EXTERNAL_FIREWALL in the daemon environment.';
        firewall.append(override);
      } else if (!status.configurable) {
        const unavailable = document.createElement('p');
        unavailable.className = 'hint';
        unavailable.textContent =
          'Provider selection is unavailable because the privileged firewall provider is not configured on this host.';
        firewall.append(unavailable);
      }
    } catch (error) {
      const unavailable = document.createElement('p');
      unavailable.className = error?.status === 403 ? 'hint' : 'ui-alert';
      unavailable.textContent =
        error?.status === 403
          ? 'You do not have permission to view firewall settings.'
          : `Firewall settings are unavailable: ${errorMessage(error, 'Request failed.')}`;
      firewall.append(unavailable);
    }
    card.append(firewall);
  }
}
