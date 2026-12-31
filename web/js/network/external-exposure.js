// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { key, state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage } from '../shell/router.js';

// TODO(network): validate external-exposure against a live physical router/firewall/Cloudflare account (loopback HTTP/TLS, PCP, firewall, and proxy health saga are covered in Rust tests).
export async function renderExternalExposureWorkspace(root) {
  root.replaceChildren();
  const embedded = Boolean(root.closest('.file-workspace-page'));
  const workspace = document.createElement('section');
  workspace.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'External access plan';
  const refresh = ui.button('Refresh plan', { variant: 'ghost', icon: 'arrowUp' });
  if (embedded) refresh.hidden = true;
  heading.append(title, refresh);
  const explanation = document.createElement('p');
  explanation.className = 'workspace-intro';
  explanation.hidden = embedded;
  explanation.textContent =
    'Review and manage HTTPS exposures for installed reverse-proxy publications. Applying an exposure uses only explicitly configured proxy, DNS, PCP, and firewall providers; unsupported or missing providers fail closed.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const planRoot = document.createElement('div');
  const intentSection = document.createElement('section');
  intentSection.className = 'ui-card';
  const intentHeading = document.createElement('h3');
  intentHeading.textContent = 'Exposure intents';
  const intentHelp = document.createElement('p');
  intentHelp.className = 'hint';
  intentHelp.textContent =
    'IPv4 uses a private proxy address and an explicit router forward. IPv6 is direct: enter the exact stable global address on the proxy and a separate private/VPN address to restore when disabled. IPv6 never uses NAT or PCP.';
  const intentStatus = document.createElement('p');
  intentStatus.className = 'hint';
  intentStatus.setAttribute('role', 'status');
  intentStatus.setAttribute('aria-live', 'polite');
  const intentList = document.createElement('div');
  intentList.className = 'apps-manager-grid';
  const intentForm = document.createElement('form');
  intentForm.className = 'app-manager-editor-form';
  const publicationSelect = document.createElement('select');
  publicationSelect.required = true;
  publicationSelect.setAttribute('aria-label', 'Reverse-proxy publication');
  const publicAddressInput = document.createElement('input');
  publicAddressInput.required = true;
  publicAddressInput.type = 'text';
  publicAddressInput.inputMode = 'text';
  publicAddressInput.placeholder = 'Public IPv4 or IPv6 address';
  publicAddressInput.setAttribute('aria-label', 'Public IPv4 or IPv6 address');
  const vpnBindAddressInput = document.createElement('input');
  vpnBindAddressInput.type = 'text';
  vpnBindAddressInput.inputMode = 'text';
  vpnBindAddressInput.placeholder = 'VPN fallback address for IPv6';
  vpnBindAddressInput.setAttribute('aria-label', 'VPN fallback address for IPv6');
  vpnBindAddressInput.hidden = true;
  const saveIntent = ui.button('Save exposure intent', { variant: 'primary' });
  saveIntent.type = 'submit';
  intentForm.append(publicationSelect, publicAddressInput, vpnBindAddressInput, saveIntent);
  const intentData = { exposures: [], publications: [], feedbackById: new Map() };
  const renderIntents = async () => {
    intentStatus.textContent = 'Loading exposure intents…';
    intentList.replaceChildren();
    publicationSelect.replaceChildren();
    try {
      const [exposures, publications] = await Promise.all([
        pluginOperation('network.external-exposure', 'list', {}),
        state.visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      intentData.exposures = exposures;
      intentData.publications = publications;
      const available = publications.filter((item) =>
        ['vpn_only', 'external_tls'].includes(item.mode),
      );
      for (const publication of available) {
        const option = document.createElement('option');
        option.value = publication.id;
        option.textContent = `${publication.id} · ${publication.hostname}`;
        publicationSelect.append(option);
      }
      if (!available.length) {
        const option = document.createElement('option');
        option.value = '';
        option.textContent = 'Create a reverse-proxy publication first';
        option.disabled = true;
        option.selected = true;
        publicationSelect.append(option);
        saveIntent.disabled = true;
      } else {
        saveIntent.disabled = false;
      }
      for (const exposure of exposures) {
        const publication = publications.find((item) => item.id === exposure.publication_id);
        const card = ui.card([], { className: 'app-manager-card' });
        const name = document.createElement('strong');
        name.textContent = `${exposure.id} · ${exposure.hostname}`;
        const details = document.createElement('p');
        details.className = 'hint';
        const active = publication?.mode === 'external_tls';
        details.textContent = `Proxy: ${exposure.proxy_address}:443 · Public: ${exposure.public_address} · ${active ? 'Published' : 'Disabled'}`;
        const controls = document.createElement('div');
        controls.className = 'app-manager-controls';
        const applyExposure = ui.button(active ? 'Applied' : 'Apply exposure', {
          variant: 'primary',
        });
        applyExposure.disabled = active;
        const disableExposure = ui.button('Disable exposure', { variant: 'danger' });
        disableExposure.disabled = !active;
        const removeExposure = ui.button('Remove intent', { variant: 'ghost' });
        const result = document.createElement('p');
        result.className = 'hint';
        result.setAttribute('role', 'status');
        result.setAttribute('aria-live', 'polite');
        const savedFeedback = intentData.feedbackById.get(exposure.id);
        if (savedFeedback) {
          result.textContent = savedFeedback;
          intentData.feedbackById.delete(exposure.id);
        }
        applyExposure.onclick = async () => {
          if (
            !window.confirm(
              `Publish ${exposure.hostname} externally and synchronize its managed DNS record?`,
            )
          )
            return;
          applyExposure.disabled = true;
          disableExposure.disabled = true;
          removeExposure.disabled = true;
          result.textContent = 'Applying proxy, optional PCP, and DNS changes…';
          try {
            await pluginOperation('network.external-exposure', 'apply', { id: exposure.id });
            intentData.feedbackById.set(
              exposure.id,
              'Exposure applied through configured providers.',
            );
          } catch (error) {
            intentData.feedbackById.set(
              exposure.id,
              errorMessage(error, 'Exposure could not be applied.'),
            );
          }
          await renderIntents();
          await renderPlan();
        };
        disableExposure.onclick = async () => {
          if (!window.confirm(`Disable ${exposure.hostname} and remove its managed DNS record?`))
            return;
          applyExposure.disabled = true;
          disableExposure.disabled = true;
          removeExposure.disabled = true;
          result.textContent = 'Disabling proxy, optional PCP, and DNS publication…';
          try {
            await pluginOperation('network.external-exposure', 'disable', { id: exposure.id });
            intentData.feedbackById.set(exposure.id, 'Exposure disabled.');
          } catch (error) {
            intentData.feedbackById.set(
              exposure.id,
              errorMessage(error, 'Exposure could not be disabled.'),
            );
          }
          await renderIntents();
          await renderPlan();
        };
        removeExposure.onclick = async () => {
          if (active) {
            result.textContent = 'Disable the exposure before removing its intent.';
            return;
          }
          applyExposure.disabled = true;
          disableExposure.disabled = true;
          removeExposure.disabled = true;
          try {
            await pluginOperation('network.external-exposure', 'remove', { id: exposure.id });
            intentStatus.textContent = `Removed exposure intent ${exposure.id}.`;
            await renderIntents();
            await renderPlan();
          } catch (error) {
            result.textContent = errorMessage(error, 'Exposure intent could not be removed.');
            applyExposure.disabled = active;
            disableExposure.disabled = !active;
            removeExposure.disabled = false;
          }
        };
        controls.append(applyExposure, disableExposure, removeExposure);
        card.append(name, details, controls, result);
        intentList.append(card);
      }
      intentStatus.textContent = `${exposures.length} exposure intent(s) · proxy ${state.visiblePluginIds?.has('vpn.reverse-proxy') ? 'available' : 'missing'} · public DNS provider selection is shown in the plan · PCP configuration is reflected by the plan.`;
    } catch (error) {
      intentStatus.textContent = errorMessage(error, 'Exposure intents could not be loaded.');
    }
  };
  publicationSelect.onchange = () => {
    const publication = intentData.publications.find((item) => item.id === publicationSelect.value);
    if (!publication) return;
    publicAddressInput.dataset.hostname = publication.hostname;
    publicAddressInput.dataset.proxyAddress = publication.bind_address;
  };
  publicAddressInput.oninput = () => {
    const ipv6 = publicAddressInput.value.includes(':');
    vpnBindAddressInput.hidden = !ipv6;
    vpnBindAddressInput.required = ipv6;
    if (ipv6 && !vpnBindAddressInput.value) {
      const selected = intentData.publications.find((item) => item.id === publicationSelect.value);
      const vpnPublication = intentData.publications.find(
        (item) =>
          item.mode === 'vpn_only' &&
          item.app_id === selected?.app_id &&
          item.hostname === selected?.hostname,
      );
      vpnBindAddressInput.value = vpnPublication?.bind_address || '';
    }
  };
  intentForm.onsubmit = async (event) => {
    event.preventDefault();
    const publication = intentData.publications.find((item) => item.id === publicationSelect.value);
    if (!publication) return;
    const publicAddress = publicAddressInput.value.trim();
    const exposure = {
      id: publication.id,
      publication_id: publication.id,
      hostname: publication.hostname,
      public_address: publicAddress,
      proxy_address: publicAddress.includes(':') ? publicAddress : publication.bind_address,
      vpn_bind_address: publicAddress.includes(':') ? vpnBindAddressInput.value.trim() : null,
      external_port: 443,
      proxy_port: 443,
      protocol: 'tcp',
    };
    saveIntent.disabled = true;
    try {
      await pluginOperation('network.external-exposure', 'upsert', exposure);
      publicAddressInput.value = '';
      vpnBindAddressInput.value = '';
      vpnBindAddressInput.hidden = true;
      vpnBindAddressInput.required = false;
      await renderIntents();
      await renderPlan();
    } catch (error) {
      intentStatus.textContent = errorMessage(error, 'Exposure intent was rejected.');
    } finally {
      saveIntent.disabled = false;
    }
  };
  intentSection.append(intentHeading, intentHelp, intentStatus, intentForm, intentList);
  const actions = document.createElement('div');
  actions.className = 'app-manager-controls';
  const applyFirewall = ui.button('Apply host firewall rules', { variant: 'primary' });
  const rollbackFirewall = ui.button('Remove managed firewall rules', { variant: 'danger' });
  const firewallStatus = document.createElement('p');
  firewallStatus.className = 'hint';
  firewallStatus.setAttribute('role', 'status');
  firewallStatus.setAttribute('aria-live', 'polite');
  actions.append(applyFirewall, rollbackFirewall);

  const renderPlan = async () => {
    refresh.disabled = true;
    status.textContent = 'Loading the exposure plan…';
    planRoot.replaceChildren();
    applyFirewall.disabled = true;
    rollbackFirewall.disabled = true;
    try {
      const plan = await pluginOperation('network.external-exposure', 'plan', {});
      const provider = document.createElement('p');
      provider.className = 'hint';
      provider.textContent = `NAT provider: ${plan.nat_provider} · Host firewall provider: ${plan.firewall_provider}`;
      intentStatus.textContent = `${intentData.exposures.length} exposure intent(s) · NAT ${plan.nat_provider === 'router.unconfigured' ? 'manual forwarding' : plan.nat_provider} · public DNS ${plan.public_dns_provider} · reverse proxy ${state.visiblePluginIds?.has('vpn.reverse-proxy') ? 'available' : 'unavailable'}.`;
      const canApplyFirewall = plan.firewall_provider !== 'firewall.unconfigured';
      applyFirewall.disabled = !canApplyFirewall;
      rollbackFirewall.disabled = !canApplyFirewall;
      let tableCounter = 0;
      const tableSection = (headingText, rows, columns, emptyText) => {
        const section = document.createElement('section');
        section.className = 'ui-card';
        const sectionTitle = document.createElement('h3');
        sectionTitle.id = `external-exposure-table-${++tableCounter}`;
        sectionTitle.textContent = headingText;
        section.append(sectionTitle);
        if (!rows.length) {
          const empty = document.createElement('p');
          empty.className = 'hint';
          empty.textContent = emptyText;
          section.append(empty);
          return section;
        }
        const table = document.createElement('table');
        table.className = 'csv-preview-table';
        table.setAttribute('aria-labelledby', sectionTitle.id);
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        for (const [key, label] of columns) {
          const cell = document.createElement('th');
          cell.scope = 'col';
          cell.textContent = label;
          headRow.append(cell);
        }
        head.append(headRow);
        table.append(head);
        const body = document.createElement('tbody');
        for (const record of rows) {
          const row = document.createElement('tr');
          for (const [key] of columns) {
            const cell = document.createElement('td');
            cell.textContent = String(record[key] ?? '');
            row.append(cell);
          }
          body.append(row);
        }
        table.append(body);
        section.append(table);
        return section;
      };
      planRoot.append(
        provider,
        tableSection(
          plan.nat_provider === 'router.unconfigured'
            ? 'Router port forwards · configure manually'
            : `Router port forwards · ${plan.nat_provider}`,
          plan.port_forwards || [],
          [
            ['exposure_id', 'Exposure'],
            ['protocol', 'Protocol'],
            ['external_port', 'Router port'],
            ['internal_address', 'Proxy address'],
            ['internal_port', 'Proxy port'],
          ],
          'No external HTTPS exposures are configured.',
        ),
        tableSection(
          'Host firewall bindings',
          plan.firewall_bindings || [],
          [
            ['exposure_id', 'Exposure'],
            ['address', 'Private address'],
            ['port', 'TCP port'],
          ],
          'No host firewall bindings are needed.',
        ),
        tableSection(
          'Public DNS targets · synchronized on exposure apply',
          plan.dns_targets || [],
          [
            ['hostname', 'Hostname'],
            ['record_type', 'Record'],
            ['value', 'Address'],
          ],
          'No DNS records are needed.',
        ),
      );
      for (const note of plan.notes || []) {
        const noteNode = document.createElement('p');
        noteNode.className = 'hint';
        noteNode.textContent = note;
        planRoot.append(noteNode);
      }
      status.textContent = `Plan loaded · ${plan.port_forwards?.length || 0} router forward(s), ${plan.firewall_bindings?.length || 0} firewall binding(s), ${plan.dns_targets?.length || 0} DNS target(s).`;
      if (!canApplyFirewall)
        firewallStatus.textContent =
          'Firewall changes are unavailable because no host firewall provider is enabled.';
    } catch (error) {
      status.textContent = errorMessage(error, 'The external access plan could not be loaded.');
      planRoot.replaceChildren(
        ui.alert(status.textContent, { variant: 'danger', icon: 'warning' }),
      );
    } finally {
      refresh.disabled = false;
    }
  };
  refresh.onclick = async () => {
    await renderIntents();
    await renderPlan();
  };
  applyFirewall.onclick = async () => {
    if (
      !window.confirm(
        'Apply the exact private TCP 443 firewall bindings shown above? Router forwarding and DNS will remain unchanged.',
      )
    )
      return;
    applyFirewall.disabled = true;
    rollbackFirewall.disabled = true;
    firewallStatus.textContent = 'Applying managed host firewall rules…';
    try {
      const result = await pluginOperation('network.external-exposure', 'apply_firewall', {});
      firewallStatus.textContent = `Firewall rules applied through ${result.provider}.`;
    } catch (error) {
      firewallStatus.textContent = errorMessage(error, 'Host firewall rules could not be applied.');
    } finally {
      await renderPlan();
    }
  };
  rollbackFirewall.onclick = async () => {
    if (
      !window.confirm(
        'Remove only HomeKhelper-managed external HTTPS firewall rules? Administrator-owned rules are preserved.',
      )
    )
      return;
    applyFirewall.disabled = true;
    rollbackFirewall.disabled = true;
    firewallStatus.textContent = 'Removing HomeKhelper-managed firewall rules…';
    try {
      const result = await pluginOperation('network.external-exposure', 'rollback_firewall', {});
      firewallStatus.textContent = `Managed firewall rules removed through ${result.provider}.`;
    } catch (error) {
      firewallStatus.textContent = errorMessage(
        error,
        'Managed firewall rules could not be removed.',
      );
    } finally {
      await renderPlan();
    }
  };
  workspace.append(heading, explanation, intentSection, status, planRoot, actions, firewallStatus);
  root.append(workspace);
  await renderIntents();
  await renderPlan();
}
