// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from './management-sections.js';
import { json } from '../core/api.js';
import { hostAccessExpiryKey, hostAccessTokenKey, state } from '../core/state.js';
import { renderHostFileBrowser } from '../files/host-browser.js';
import { credentialToJson, publicKeyOptionsFromJson, registerPasskey } from '../shell/auth.js';
import { errorMessage, toast } from '../shell/router.js';
import { activeWorkspaceRoute } from '../shell/workspace-tabs.js';

export async function renderPasskeyRegistration(root) {
  if (!state.passkeysConfigured || !window.PublicKeyCredential) return;
  root.querySelectorAll('.passkey-row').forEach((row) => row.remove());
  const row = document.createElement('div');
  row.className = 'setting-row passkey-row';
  const text = document.createElement('div');
  const label = document.createElement('strong');
  label.textContent = 'Passkeys';
  const description = document.createElement('span');
  description.textContent = 'Add a passkey to this signed-in account.';
  text.append(label, description);
  const button = document.createElement('button');
  button.className = 'ui-button ui-button--primary';
  button.type = 'button';
  button.textContent = 'Add passkey';
  button.onclick = async () => {
    button.disabled = true;
    try {
      await registerPasskey();
      toast('Passkey registered.');
      await renderPasskeyRegistration(root);
    } catch (error) {
      toast(errorMessage(error, 'Passkey registration was rejected.'));
    } finally {
      button.disabled = false;
    }
  };
  row.append(text, button);
  root.append(row);
  try {
    const registered = await json('/api/v1/auth/passkeys');
    for (const passkey of registered) {
      const item = document.createElement('div');
      item.className = 'setting-row passkey-row';
      const title = document.createElement('span');
      title.textContent = 'Registered passkey';
      const remove = document.createElement('button');
      remove.className = 'ui-button ui-button--ghost';
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.onclick = async () => {
        remove.disabled = true;
        try {
          await json(`/api/v1/auth/passkeys/${encodeURIComponent(passkey.id)}`, {
            method: 'DELETE',
          });
          await renderPasskeyRegistration(root);
          toast('Passkey removed.');
        } catch (error) {
          toast(errorMessage(error, 'Could not remove passkey.'));
          remove.disabled = false;
        }
      };
      item.append(title, remove);
      root.append(item);
    }
  } catch (error) {
    toast(errorMessage(error, 'Could not load passkeys.'));
  }
}

export function renderApiToken(root) {
  root.replaceChildren();
  const label = document.createElement('strong');
  label.textContent = 'API token';
  const description = document.createElement('span');
  description.textContent = 'Create an opaque token for homectl or automation. It is shown once.';
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'ui-button ui-button--primary';
  button.textContent = 'Create API token';
  const output = document.createElement('code');
  output.tabIndex = -1;
  output.hidden = true;
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'ui-button ui-button--ghost';
  copy.textContent = 'Copy token';
  copy.hidden = true;
  copy.onclick = async () => {
    const value = output.textContent;
    try {
      if (!value || !navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(value);
      toast('API token copied. Store it securely.');
    } catch {
      output.focus();
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(output);
      selection?.removeAllRanges();
      selection?.addRange(range);
      toast('Select and copy the token manually.');
    }
  };
  button.onclick = async () => {
    button.disabled = true;
    try {
      const token = await json('/api/v1/auth/tokens', { method: 'POST', body: '{}' });
      output.textContent = token.token;
      output.hidden = false;
      copy.hidden = false;
      toast('Copy the API token now; it will not be shown again.');
    } catch (error) {
      output.textContent = errorMessage(error, 'Could not create API token.');
      output.hidden = false;
    } finally {
      button.disabled = false;
    }
  };
  const row = document.createElement('div');
  row.className = 'setting-row';
  const text = document.createElement('div');
  text.append(label, description);
  row.append(text, button);
  root.append(row, output, copy);
}

export function clearHostFilesystemElevation() {
  sessionStorage.removeItem(hostAccessTokenKey);
  sessionStorage.removeItem(hostAccessExpiryKey);
}

export function hostFilesystemElevationActive() {
  const expiry = Number(sessionStorage.getItem(hostAccessExpiryKey));
  if (
    !sessionStorage.getItem(hostAccessTokenKey) ||
    !Number.isFinite(expiry) ||
    expiry <= Date.now() / 1000
  ) {
    clearHostFilesystemElevation();
    return false;
  }
  return true;
}

export function renderHostFilesystemElevation(root) {
  if (!state.currentSubject?.roles?.includes('administrator')) return;
  root.querySelector('.host-access-row')?.remove();
  const row = document.createElement('div');
  row.className = 'setting-row host-access-row';
  const text = document.createElement('div');
  const label = document.createElement('strong');
  label.textContent = 'Host filesystem';
  const description = document.createElement('span');
  description.textContent = hostFilesystemElevationActive()
    ? 'Protected host filesystem access is temporarily unlocked in this browser.'
    : 'Requires a fresh password confirmation before protected paths can be opened.';
  text.append(label, description);
  const button = document.createElement('button');
  button.type = 'button';
  button.className = hostFilesystemElevationActive()
    ? 'ui-button ui-button--danger'
    : 'ui-button ui-button--primary';
  button.textContent = hostFilesystemElevationActive() ? 'Lock now' : 'Unlock protected files';
  button.onclick = async () => {
    if (hostFilesystemElevationActive()) {
      button.disabled = true;
      try {
        await json('/api/v1/auth/host-access-token', {
          method: 'DELETE',
          headers: {
            'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
          },
        });
        clearHostFilesystemElevation();
        renderHostFilesystemElevation(root);
        if (activeWorkspaceRoute() === 'plugin:files.host') {
          const page = document.querySelector('#plugin-page');
          if (!page.hidden) await renderHostFileBrowser(page);
        }
        toast('Protected host filesystem access is locked.');
      } catch (error) {
        if (
          error.status === 403 &&
          /invalid or expired host filesystem elevation token/i.test(error.message || '')
        ) {
          clearHostFilesystemElevation();
          renderHostFilesystemElevation(root);
          toast('The elevation expired or was already locked; protected files are locked.');
        } else {
          toast(errorMessage(error, 'Could not lock protected host filesystem access.'));
        }
      } finally {
        button.disabled = false;
      }
    } else {
      document.querySelector('#host-access-error').hidden = true;
      document.querySelector('#host-access-form').reset();
      document.querySelector('#host-access-dialog').showModal();
    }
  };
  row.append(text, button);
  root.append(row);
}

export function requestContainerDeviceGrant(appId, devices) {
  if (!state.currentSubject?.roles?.includes('administrator')) {
    return Promise.reject(
      new Error('Container device access requires administrator confirmation.'),
    );
  }
  if (!Array.isArray(devices) || !devices.length || devices.length > 16) {
    return Promise.reject(new Error('Choose between one and sixteen exact device paths.'));
  }
  const dialog = document.querySelector('#container-device-access-dialog');
  const form = document.querySelector('#container-device-access-form');
  const requestDevices = devices.map((device) => ({
    host_path: String(device.host_path || ''),
    read_only: device.read_only !== false,
  }));
  if (
    requestDevices.some(
      (device) =>
        !/^\/dev\/[A-Za-z0-9._/-]+$/.test(device.host_path) || device.host_path.includes('..'),
    )
  ) {
    return Promise.reject(new Error('Only exact device paths below /dev are supported.'));
  }
  if (state.activeContainerDeviceGrantRequest) {
    return Promise.reject(new Error('Another device confirmation is already open.'));
  }
  form.reset();
  document.querySelector('#container-device-access-error').hidden = true;
  document.querySelector('#container-device-access-scope').textContent =
    `Application: ${appId}. Devices: ${requestDevices.map((device) => `${device.host_path} (${device.read_only ? 'read-only' : 'read/write'})`).join(', ')}.`;
  return new Promise((resolve, reject) => {
    const request = { appId, devices: requestDevices, resolve, reject, settled: false };
    state.activeContainerDeviceGrantRequest = request;
    dialog.addEventListener(
      'close',
      () => {
        if (!request.settled) {
          request.settled = true;
          if (state.activeContainerDeviceGrantRequest === request)
            state.activeContainerDeviceGrantRequest = null;
          reject(new Error('Container device access confirmation was cancelled.'));
        }
      },
      { once: true },
    );
    dialog.showModal();
  });
}

export function wireSecurity() {
  document.querySelectorAll('[data-action="close-host-access"]').forEach((button) => {
    button.onclick = () => document.querySelector('#host-access-dialog').close();
  });

  document.querySelector('#host-access-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#host-access-error');
    const submit = event.currentTarget.querySelector('[type="submit"]');
    error.hidden = true;
    submit.disabled = true;
    try {
      const challenge = await json('/api/v1/auth/host-access-token/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: form.get('password') }),
      });
      let result = challenge;
      if (challenge.requires_passkey) {
        if (!challenge.ceremony_id || !challenge.public_key || !navigator.credentials?.get) {
          throw new Error('A supported passkey is required to unlock protected system access.');
        }
        const credential = await navigator.credentials.get({
          publicKey: publicKeyOptionsFromJson(challenge.public_key),
        });
        if (!credential) throw new Error('No passkey was selected.');
        result = await json('/api/v1/auth/host-access-token', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            ceremony_id: challenge.ceremony_id,
            credential: credentialToJson(credential),
          }),
        });
      }
      if (!result.token || !Number.isFinite(result.expires_at_unix)) {
        throw new Error('The server did not return a valid elevation token.');
      }
      sessionStorage.setItem(hostAccessTokenKey, result.token);
      sessionStorage.setItem(hostAccessExpiryKey, String(result.expires_at_unix));
      document.querySelector('#host-access-dialog').close();
      toast('Protected host filesystem access is unlocked for the duration set by server policy.');
      if (activeWorkspaceRoute() === 'plugin:files.host') {
        renderHostFileBrowser(document.querySelector('#plugin-page')).catch((reason) =>
          renderPluginError(document.querySelector('#plugin-page'), reason),
        );
      }
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Host filesystem access could not be unlocked.');
      error.hidden = false;
    } finally {
      submit.disabled = false;
    }
  };

  document.querySelectorAll('[data-action="close-container-device-access"]').forEach((button) => {
    button.onclick = () => document.querySelector('#container-device-access-dialog').close();
  });

  document.querySelector('#container-device-access-form').onsubmit = async (event) => {
    event.preventDefault();
    const request = state.activeContainerDeviceGrantRequest;
    if (!request) return;
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#container-device-access-error');
    const submit = event.currentTarget.querySelector('[type="submit"]');
    error.hidden = true;
    submit.disabled = true;
    try {
      const challenge = await json('/api/v1/auth/container-device-grant/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          password: form.get('password'),
          app_id: request.appId,
          devices: request.devices,
        }),
      });
      let result = challenge;
      if (challenge.requires_passkey) {
        if (!challenge.ceremony_id || !challenge.public_key || !navigator.credentials?.get) {
          throw new Error('A supported passkey is required to approve container device access.');
        }
        const credential = await navigator.credentials.get({
          publicKey: publicKeyOptionsFromJson(challenge.public_key),
        });
        if (!credential) throw new Error('No passkey was selected.');
        result = await json('/api/v1/auth/container-device-grant', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            ceremony_id: challenge.ceremony_id,
            app_id: request.appId,
            devices: request.devices,
            credential: credentialToJson(credential),
          }),
        });
      }
      if (!result.token || !Number.isFinite(result.expires_at_unix)) {
        throw new Error('The server did not return a valid scoped device grant.');
      }
      request.settled = true;
      request.resolve(result.token);
      state.activeContainerDeviceGrantRequest = null;
      document.querySelector('#container-device-access-dialog').close();
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Device access could not be confirmed.');
      error.hidden = false;
    } finally {
      submit.disabled = false;
    }
  };
}
