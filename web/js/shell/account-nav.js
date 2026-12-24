// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderApiToken, renderPasskeyRegistration } from '../admin/security.js';
import { json } from '../core/api.js';
import { prefs, state } from '../core/state.js';
import { icon, navDefaults } from '../core/ui-kit.js';
import { workspaceGroupForPlugin } from '../plugins/nav.js';
import { errorMessage, selectView, toast } from './router.js';
import { applyProfilePhoto } from './session.js';
import { activeWorkspaceRoute } from './workspace-tabs.js';

export function openAccountMenu() {
  if (!state.currentSubject) return;
  applyProfilePhoto();
  document.querySelector('#account-name').textContent = state.currentSubject.username;
  document.querySelector('#account-detail').textContent = state.currentSubject.roles.includes(
    'administrator',
  )
    ? 'Administrator account'
    : 'HomeKhelper account';
  document.querySelector('#account-dialog').showModal();
  const passkeys = document.querySelector('#account-passkeys');
  passkeys.replaceChildren();
  if (state.passkeysConfigured && window.PublicKeyCredential) {
    void renderPasskeyRegistration(passkeys);
  } else {
    const unavailable = document.createElement('p');
    unavailable.className = 'hint';
    unavailable.textContent = 'Passkey sign-in is not enabled on this server.';
    passkeys.append(unavailable);
  }
  renderApiToken(document.querySelector('#account-api-token'));
  void renderAccountOidcConsents();
}

export async function renderAccountOidcConsents() {
  const section = document.querySelector('#account-oidc-consents');
  const list = document.querySelector('#account-oidc-consent-list');
  section.hidden = true;
  list.replaceChildren();
  if (!state.currentSubject) return;
  try {
    const consents = await json('/api/v1/oidc/provider/consents');
    section.hidden = false;
    if (!consents.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.setAttribute('role', 'status');
      empty.textContent = 'No connected apps have access to your HomeKhelper account.';
      list.append(empty);
      return;
    }
    for (const consent of consents) {
      const row = document.createElement('div');
      row.className = 'account-consent-row';
      const details = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = consent.client?.name || consent.client?.id || 'Connected app';
      const scopes = document.createElement('span');
      scopes.textContent = `Access: ${(consent.scopes || []).join(', ')}`;
      details.append(name, scopes);
      const revoke = document.createElement('button');
      revoke.type = 'button';
      revoke.className = 'link-button';
      revoke.textContent = 'Revoke';
      revoke.setAttribute(
        'aria-label',
        `Revoke HomeKhelper account access for ${name.textContent}`,
      );
      revoke.onclick = async () => {
        revoke.disabled = true;
        try {
          await json(`/api/v1/oidc/provider/consents/${encodeURIComponent(consent.client.id)}`, {
            method: 'DELETE',
          });
          toast(`Access for ${name.textContent} was revoked.`);
          await renderAccountOidcConsents();
        } catch (error) {
          revoke.disabled = false;
          toast(errorMessage(error, 'Could not revoke connected app access.'));
        }
      };
      row.append(details, revoke);
      list.append(row);
    }
  } catch (error) {
    if (error.status === 404) return;
    section.hidden = false;
    const message = document.createElement('p');
    message.className = 'hint';
    message.setAttribute('role', 'status');
    message.textContent =
      error.status === 403
        ? 'Your account is not permitted to view connected app access.'
        : errorMessage(error, 'Could not load connected app access.');
    list.append(message);
  }
}

export function renderNav() {
  const root = document.querySelector('#nav');
  root.innerHTML = '';
  if (
    state.currentSubject &&
    !state.sshTerminalPermissionChecked &&
    !state.sshTerminalPermissionCheck
  ) {
    const generation = ++state.sshTerminalPermissionGeneration;
    state.sshTerminalPermissionCheck = json('/api/v1/ssh/local/session')
      .then((session) => {
        if (generation !== state.sshTerminalPermissionGeneration) return;
        state.sshTerminalPermission = true;
        state.sshTerminalUsername = session.username;
      })
      .catch(() => {
        if (generation !== state.sshTerminalPermissionGeneration) return;
        state.sshTerminalPermission = false;
        state.sshTerminalUsername = '';
      })
      .finally(() => {
        if (generation !== state.sshTerminalPermissionGeneration) return;
        state.sshTerminalPermissionChecked = true;
        state.sshTerminalPermissionCheck = null;
        renderNav();
      });
  }
  for (const [id, iconName, label] of orderedNavDefaults()) {
    const requiredAdminEntry =
      id === 'management' && state.currentSubject?.roles?.includes('administrator');
    if ((!prefs.nav[id] && !requiredAdminEntry) || !defaultNavIsAvailable(id)) continue;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'nav-item' + (id === navRootForCurrentView() ? ' active' : '');
    const text = document.createElement('span');
    text.textContent = label;
    b.title = label;
    b.setAttribute('aria-label', label);
    b.append(icon(iconName), text);
    b.onclick = () => selectView(id, label);
    b.onauxclick = (event) => {
      if (event.button !== 1) return;
      event.preventDefault();
      selectView(id, label, `${id}:${crypto.randomUUID()}`);
    };
    root.append(b);
  }
}

export function defaultNavIsAvailable(id) {
  if (id === 'management') return state.currentSubject?.roles?.includes('administrator') === true;
  if (id === 'terminal') return state.sshTerminalPermission;
  if (!state.visiblePluginIds) return true;
  const plugin = { files: 'files.core', apps: 'apps.core' }[id];
  if (id === 'network') {
    return [...state.visiblePluginIds].some(
      (pluginId) => workspaceGroupForPlugin(pluginId) === 'network',
    );
  }
  return !plugin || state.visiblePluginIds.has(plugin);
}

export function orderedNavDefaults() {
  return prefs.navOrder
    .map((id) => navDefaults.find(([candidate]) => candidate === id))
    .filter(Boolean);
}

export function navRootForCurrentView() {
  const route = activeWorkspaceRoute();
  if (route.startsWith('plugin:')) {
    const pluginId = route.slice('plugin:'.length);
    return workspaceGroupForPlugin(pluginId) || 'management';
  }
  if (route.startsWith('workspace:')) return route.split(':')[1];
  return route;
}
