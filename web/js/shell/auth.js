// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { json } from '../core/api.js';
import { csrfKey, state } from '../core/state.js';
import { refresh } from '../home/dashboard.js';
import { errorMessage, initialize } from './router.js';
import { loadPreferences, resetWorkspaceForSession, setCurrentSubject } from './session.js';
import { refreshSetupAssistantAvailability } from './setup-assistant.js';

export async function loadPasskeyAvailability() {
  const response = await fetch('/api/v1/auth/status', { credentials: 'same-origin' });
  if (!response.ok) return;
  state.passkeysConfigured = (await response.json()).passkeys_configured === true;
  setPasskeyLoginVisibility();
}

export function setPasskeyLoginVisibility() {
  const button = document.querySelector('#passkey-login');
  button.hidden = !state.passkeysConfigured || !window.PublicKeyCredential;
}

export function base64UrlToBytes(value) {
  const padded = value
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(value.length / 4) * 4, '=');
  const decoded = atob(padded);
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

export function bytesToBase64Url(bytes) {
  let binary = '';
  new Uint8Array(bytes).forEach((value) => {
    binary += String.fromCharCode(value);
  });
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

export function publicKeyOptionsFromJson(options) {
  const publicKey = structuredClone(options.publicKey || options);
  publicKey.challenge = base64UrlToBytes(publicKey.challenge);
  if (publicKey.user?.id) publicKey.user.id = base64UrlToBytes(publicKey.user.id);
  for (const collection of ['allowCredentials', 'excludeCredentials']) {
    for (const credential of publicKey[collection] || []) {
      credential.id = base64UrlToBytes(credential.id);
    }
  }
  return publicKey;
}

export function credentialToJson(credential) {
  if (typeof credential.toJSON === 'function') return credential.toJSON();
  const response = credential.response;
  const serialized = {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
    },
  };
  if (response.attestationObject) {
    serialized.response.attestationObject = bytesToBase64Url(response.attestationObject);
  } else {
    serialized.response.authenticatorData = bytesToBase64Url(response.authenticatorData);
    serialized.response.signature = bytesToBase64Url(response.signature);
    if (response.userHandle) serialized.response.userHandle = bytesToBase64Url(response.userHandle);
  }
  return serialized;
}

export async function establishPasskeySession(username) {
  const start = await fetch('/api/v1/auth/passkeys/login/start', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username }),
  });
  if (!start.ok) throw new Error('Passkey sign-in could not be started.');
  const ceremony = await start.json();
  const credential = await navigator.credentials.get({
    publicKey: publicKeyOptionsFromJson(ceremony.public_key),
  });
  if (!credential) throw new Error('No passkey was selected.');
  const finish = await fetch('/api/v1/auth/passkeys/login/finish', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({
      ceremony_id: ceremony.ceremony_id,
      credential: credentialToJson(credential),
    }),
  });
  if (!finish.ok) throw new Error('Passkey sign-in was rejected.');
  const session = await finish.json();
  sessionStorage.setItem(csrfKey, session.csrf_token);
  resetWorkspaceForSession();
  setCurrentSubject(session.subject);
  await loadPreferences();
  await refresh();
}

export async function registerPasskey() {
  const ceremony = await json('/api/v1/auth/passkeys/register/start', { method: 'POST' });
  const credential = await navigator.credentials.create({
    publicKey: publicKeyOptionsFromJson(ceremony.public_key),
  });
  if (!credential) throw new Error('No passkey was created.');
  await json('/api/v1/auth/passkeys/register/finish', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      ceremony_id: ceremony.ceremony_id,
      credential: credentialToJson(credential),
    }),
  });
}

export async function establishBrowserSession(username, password) {
  const response = await fetch('/api/v1/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username, password }),
  });
  if (!response.ok) throw new Error('Invalid username or password');
  const session = await response.json();
  sessionStorage.setItem(csrfKey, session.csrf_token);
  resetWorkspaceForSession();
  setCurrentSubject(session.subject);
  await loadPreferences();
  await refresh();
}

export function showBootstrap() {
  const dialog = document.querySelector('#bootstrap-dialog');
  if (!dialog.open) dialog.showModal();
}

export function showLogin() {
  const dialog = document.querySelector('#login-dialog');
  if (!dialog.open) dialog.showModal();
}

export async function loadOidcProvider() {
  const link = document.querySelector('#oidc-login');
  link.hidden = true;
  try {
    const response = await fetch('/api/v1/auth/oidc/providers', { credentials: 'same-origin' });
    if (!response.ok) return;
    const providers = await response.json();
    if (providers.length !== 1) return;
    link.href = `/api/v1/auth/oidc/${encodeURIComponent(providers[0].id)}/start`;
    link.hidden = false;
  } catch {
    // Local password login remains available if the optional OIDC provider cannot be discovered.
  }
}

export function wireAuth() {
  initialize();

  document.querySelector('#bootstrap-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#bootstrap-error');
    error.hidden = true;
    const password = form.get('password');
    if (password !== form.get('password_confirmation')) {
      error.textContent = 'Passwords do not match.';
      error.hidden = false;
      return;
    }
    try {
      const response = await fetch('/api/v1/auth/bootstrap', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          username: form.get('username'),
          display_name: form.get('display_name'),
          password,
        }),
      });
      if (!response.ok) throw new Error('The administrator could not be created.');
      await establishBrowserSession(form.get('username'), password);
      document.querySelector('#bootstrap-dialog').close();
      document.querySelector('#setup-assistant-dialog').showModal();
      await refreshSetupAssistantAvailability();
    } catch (reason) {
      error.textContent = errorMessage(reason, 'The administrator could not be created.');
      error.hidden = false;
    }
  };

  document.querySelector('[data-action="close-setup-assistant"]').onclick = () =>
    document.querySelector('#setup-assistant-dialog').close();
}
