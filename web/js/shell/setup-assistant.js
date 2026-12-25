// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { focusAdminError } from '../admin/directory-users.js';
import { clearHostFilesystemElevation } from '../admin/security.js';
import { pluginOperation } from '../apps/runtime.js';
import { json } from '../core/api.js';
import { csrfKey, prefs, state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { openAccountMenu } from './account-nav.js';
import { establishBrowserSession, establishPasskeySession, showLogin } from './auth.js';
import { errorMessage, selectWorkspaceSection, toast } from './router.js';
import { applyProfilePhoto, resetWorkspaceForSession, save, setCurrentSubject } from './session.js';

export async function refreshSetupAssistantAvailability() {
  const feedback = document.querySelector('#setup-assistant-feedback');
  const submit = document.querySelector('#setup-assistant-form [type="submit"]');
  submit.disabled = true;
  feedback.textContent = 'Checking whether HomeKhelper can prepare system packages…';
  feedback.className = 'hint';
  feedback.hidden = false;
  try {
    const operations = await json('/api/v1/plugins/system.core/operations');
    if (!operations.some((operation) => operation.id === 'packages.install')) {
      throw new Error(
        'This server has no connected privileged system helper, or your account cannot manage system packages. No packages will be changed. On this local preview the helper is not running; package installation requires the installed HomeKhelper system service.',
      );
    }
    feedback.hidden = true;
    submit.disabled = false;
  } catch (error) {
    feedback.textContent = errorMessage(error, 'System package setup is unavailable.');
    feedback.className = 'ui-alert ui-alert--warning';
  }
}

export const setupAssistantForm = document.querySelector('#setup-assistant-form');

export const setupAssistantVpn = setupAssistantForm.elements.vpn;

export const setupAssistantFields = document.createElement('div');

export function updateSetupAssistantFields() {
  const host = setupAssistantFields;
  if (!host) return;
  host.replaceChildren();
  const vpn = String(setupAssistantVpn.value || '');
  const addField = (name, title, type, value, hint) => {
    const label = document.createElement('label');
    label.className = 'field-label';
    label.append(document.createTextNode(title));
    const input = document.createElement('input');
    input.name = name;
    input.type = type;
    input.value = value;
    input.autocomplete = type === 'password' ? 'new-password' : 'url';
    input.spellcheck = false;
    label.append(input);
    host.append(label);
    if (hint) {
      const description = document.createElement('small');
      description.className = 'hint';
      description.textContent = hint;
      host.append(description);
    }
    return input;
  };
  if (vpn === 'tailscale-client') {
    addField(
      'tailnet-login-server',
      'Tailscale control URL',
      'url',
      'https://controlplane.tailscale.com',
      'Use a single-use or ephemeral preauth key below. The container runs in userspace and exposes only a loopback SOCKS5 proxy.',
    );
    addField(
      'tailnet-auth-secret',
      'Single-use preauth key',
      'password',
      '',
      'The key is saved directly to SecretStore, used for enrollment, then removed there. Container inspect metadata retains TS_AUTHKEY until you remove the container.',
    );
  } else if (vpn === 'headscale-tailscale') {
    addField(
      'headscale-server-url',
      'Headscale HTTPS address',
      'url',
      '',
      'Required for client enrollment later. Headscale will bind to loopback only; configure an authorized HTTPS reverse proxy and create a single-use preauth key before connecting clients.',
    );
  }
}

export async function signOut() {
  try {
    await json('/api/v1/auth/logout', { method: 'POST' });
  } catch (error) {
    toast(errorMessage(error, 'Session closed locally.'));
  } finally {
    sessionStorage.removeItem(csrfKey);
    sessionStorage.removeItem('homekhelper.openvscode-session');
    sessionStorage.removeItem('homekhelper.pendingPluginInstall');
    clearHostFilesystemElevation();
    state.preferencesLoaded = false;
    resetWorkspaceForSession();
    setCurrentSubject(null);
    document.querySelector('#account-dialog')?.close();
    showLogin();
  }
}

export function wireSetupAssistant() {
  setupAssistantFields.id = 'setup-assistant-fields';

  setupAssistantFields.className = 'stacked-form-fields';

  setupAssistantForm.insertBefore(
    setupAssistantFields,
    document.querySelector('#setup-assistant-feedback'),
  );

  setupAssistantVpn.addEventListener('change', updateSetupAssistantFields);

  updateSetupAssistantFields();

  document.querySelector('[data-action="skip-setup-assistant"]').onclick = () => {
    const username = state.currentSubject?.username || 'unknown';
    localStorage.setItem(`homekhelper-setup-dismissed:${username}`, 'true');
    document.querySelector('#setup-assistant-dialog').close();
  };

  setupAssistantForm.onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const runtime = String(form.get('runtime') || '');
    const vpn = String(form.get('vpn') || '');
    const tailnetChoice = ['tailscale-client', 'headscale-tailscale'].includes(vpn);
    const feedback = document.querySelector('#setup-assistant-feedback');
    const loginServer = String(form.get('tailnet-login-server') || '').trim();
    const headscaleServerUrl = String(form.get('headscale-server-url') || '').trim();
    const authInput = setupAssistantForm.elements['tailnet-auth-secret'];
    if (tailnetChoice && !runtime) {
      feedback.textContent =
        'Choose Docker or Podman to run Tailscale and Headscale as containers.';
      feedback.className = 'ui-alert ui-alert--warning';
      feedback.hidden = false;
      return;
    }
    if (vpn === 'tailscale-client' && (!loginServer || !authInput?.value.trim())) {
      feedback.textContent = 'Enter the HTTPS control URL and a single-use Tailscale preauth key.';
      feedback.className = 'ui-alert ui-alert--warning';
      feedback.hidden = false;
      return;
    }
    if (vpn === 'headscale-tailscale' && !headscaleServerUrl) {
      feedback.textContent = 'Enter the HTTPS address clients will use for Headscale.';
      feedback.className = 'ui-alert ui-alert--warning';
      feedback.hidden = false;
      return;
    }
    const vpnPackageSets = {
      wireguard: ['wireguard'],
      openvpn: ['openvpn'],
    };
    const packageSets = [runtime, ...(vpnPackageSets[vpn] || (vpn ? [vpn] : []))].filter(Boolean);
    if (!packageSets.length) {
      localStorage.setItem(
        `homekhelper-setup-dismissed:${state.currentSubject?.username || 'unknown'}`,
        'true',
      );
      document.querySelector('#setup-assistant-dialog').close();
      return;
    }
    const labels = packageSets.map((id) => id[0].toUpperCase() + id.slice(1));
    if (vpn === 'tailscale-client') labels.push('Tailscale client enrollment');
    if (vpn === 'headscale-tailscale') labels.push('Headscale server preparation');
    if (
      !window.confirm(
        `Prepare ${labels.join(' and ')} on this server now? This installs the selected packages and creates the requested container after the administrator confirmation.`,
      )
    )
      return;
    const submit = setupAssistantForm.querySelector('[type="submit"]');
    submit.disabled = true;
    feedback.textContent = 'Preparing the selected system components…';
    feedback.className = 'hint';
    feedback.hidden = false;
    try {
      const operations = await json('/api/v1/plugins/system.core/operations');
      if (!operations.some((operation) => operation.id === 'packages.install')) {
        throw new Error(
          'Package setup is unavailable because this server has no connected privileged system helper. No packages were changed. Install and configure the HomeKhelper system helper, then restart the server.',
        );
      }
      if (packageSets.length) {
        const sorted = [...packageSets].sort();
        await pluginOperation('system.core', 'packages.install', {
          package_sets: packageSets,
          confirmation: `INSTALL HOMEKHELPER DEBIAN PACKAGES ${sorted.join(',')}`,
        });
      }
      if (
        runtime === 'podman' &&
        operations.some((operation) => operation.id === 'podman.configure')
      ) {
        await pluginOperation('system.core', 'podman.configure', { enabled: true });
      }
      if (tailnetChoice) {
        const tailnetOperations = await json('/api/v1/plugins/vpn.tailnet/operations');
        const required =
          vpn === 'tailscale-client'
            ? ['store_client_auth_key', 'setup_client']
            : ['setup_headscale'];
        if (!required.every((id) => tailnetOperations.some((operation) => operation.id === id))) {
          throw new Error(
            `${runtime[0].toUpperCase()}${runtime.slice(1)} packages were prepared, but the Tailnet container provider is not active in this daemon session. Enable the runtime and restart HomeKhelper, then reopen setup. No Tailnet container was created.`,
          );
        }
        if (vpn === 'tailscale-client') {
          let authSecret = authInput.value;
          try {
            await pluginOperation('vpn.tailnet', 'store_client_auth_key', {
              auth_secret: authSecret,
            });
          } finally {
            authSecret = '';
            authInput.value = '';
          }
          await pluginOperation('vpn.tailnet', 'setup_client', {
            runtime,
            login_server: loginServer,
            socks_port: 1055,
          });
          feedback.textContent =
            'Tailscale userspace client is running. It provides a loopback SOCKS5 proxy only; it does not create a system VPN interface or host routes.';
          feedback.className = 'ui-alert ui-alert--success';
        } else {
          await pluginOperation('vpn.tailnet', 'setup_headscale', {
            runtime,
            server_url: headscaleServerUrl,
            host_port: 8080,
          });
          feedback.textContent =
            'Headscale is prepared on a loopback-only port. To connect clients, publish it through the authorized HTTPS reverse proxy and create a single-use preauth key. No client has been enrolled yet.';
          feedback.className = 'ui-alert ui-alert--warning';
        }
        feedback.hidden = false;
        const continueToVpn = ui.button('Open VPN setup', {
          variant: 'secondary',
          onClick: () => {
            document.querySelector('#setup-assistant-dialog').close();
            selectWorkspaceSection('network', 'vpn', 'VPN');
          },
        });
        feedback.append(continueToVpn);
        if (vpn === 'tailscale-client') {
          localStorage.setItem(
            `homekhelper-setup-dismissed:${state.currentSubject?.username || 'unknown'}`,
            'true',
          );
        }
      } else if (vpn) {
        feedback.textContent = `System packages for ${vpn} were prepared. VPN credentials and server settings still need to be configured in Network → VPN.`;
        feedback.className = 'ui-alert ui-alert--warning';
        feedback.hidden = false;
      } else {
        feedback.textContent = 'Selected runtime packages were prepared.';
        feedback.className = 'ui-alert ui-alert--success';
        feedback.hidden = false;
        localStorage.setItem(
          `homekhelper-setup-dismissed:${state.currentSubject?.username || 'unknown'}`,
          'true',
        );
      }
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The selected components could not be prepared.');
      feedback.className = 'ui-alert ui-alert--danger';
      feedback.hidden = false;
    } finally {
      submit.disabled = false;
    }
  };

  document.querySelector('#login-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#login-error');
    error.hidden = true;
    try {
      await establishBrowserSession(form.get('username'), form.get('password'));
      document.querySelector('#login-dialog').close();
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Invalid username or password.');
      error.hidden = false;
    }
  };

  document.querySelector('#browser-recovery-open').onclick = () => {
    const username = document.querySelector('#login-username').value.trim();
    const form = document.querySelector('#browser-recovery-form');
    form.reset();
    form.elements.username.value = username;
    state.browserRecoveryCsrfToken = null;
    const error = document.querySelector('#browser-recovery-error');
    error.textContent = '';
    error.hidden = true;
    document.querySelector('#login-dialog').close();
    document.querySelector('#browser-recovery-dialog').showModal();
  };

  document.querySelector('#browser-recovery-cancel').onclick = () => {
    state.browserRecoveryCsrfToken = null;
    document.querySelector('#browser-recovery-form').reset();
    const error = document.querySelector('#browser-recovery-error');
    error.textContent = '';
    error.hidden = true;
    document.querySelector('#browser-recovery-dialog').close();
    showLogin();
  };

  document.querySelector('#browser-recovery-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const error = document.querySelector('#browser-recovery-error');
    error.hidden = true;
    if (values.get('new_password') !== values.get('password_confirmation')) {
      error.textContent = 'Passwords do not match.';
      error.hidden = false;
      return;
    }

    try {
      if (!state.browserRecoveryCsrfToken) {
        const challengeResponse = await fetch('/api/v1/auth/recovery/challenge', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify({
            username: values.get('username'),
            recovery_code: values.get('recovery_code'),
          }),
        });
        const challenge = await challengeResponse.json().catch(() => ({}));
        if (!challengeResponse.ok || typeof challenge.csrf_token !== 'string') {
          state.browserRecoveryCsrfToken = null;
          throw new Error(challenge.error || 'The recovery code could not be used.');
        }
        state.browserRecoveryCsrfToken = challenge.csrf_token;
      }

      const response = await fetch('/api/v1/auth/recovery/password', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-csrf-token': state.browserRecoveryCsrfToken,
        },
        credentials: 'same-origin',
        body: JSON.stringify({
          username: values.get('username'),
          recovery_code: values.get('recovery_code'),
          new_password: values.get('new_password'),
        }),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(result.error || 'The recovery code could not be used.');
      }
      state.browserRecoveryCsrfToken = null;
      document.querySelector('#login-username').value = values.get('username');
      document.querySelector('#login-password').value = '';
      form.reset();
      document.querySelector('#browser-recovery-dialog').close();
      showLogin();
      toast('Password reset. Sign in with your new password.');
    } catch (reason) {
      state.browserRecoveryCsrfToken = null;
      error.textContent = errorMessage(reason, 'The password could not be reset.');
      error.hidden = false;
    }
  };

  document.querySelector('#passkey-login').onclick = async () => {
    const error = document.querySelector('#login-error');
    error.hidden = true;
    const username = document.querySelector('#login-username').value.trim();
    if (!username) {
      error.textContent = 'Enter your username before using a passkey.';
      error.hidden = false;
      return;
    }
    try {
      await establishPasskeySession(username);
      document.querySelector('#login-dialog').close();
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Passkey sign-in was rejected.');
      error.hidden = false;
    }
  };

  document.querySelector('#logout').onclick = openAccountMenu;

  document.querySelector('#account-close').onclick = () =>
    document.querySelector('#account-dialog').close();

  document.querySelector('#profile-photo-change').onclick = () =>
    document.querySelector('#profile-photo-input').click();

  document.querySelector('#profile-photo-remove').onclick = () => {
    prefs.profilePhoto = null;
    applyProfilePhoto();
    save();
  };

  document.querySelector('#profile-photo-input').onchange = async (event) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file || !state.currentSubject) return;
    if (
      !['image/jpeg', 'image/png', 'image/webp'].includes(file.type) ||
      file.size > 8 * 1024 * 1024
    ) {
      toast('Choose a JPEG, PNG, or WebP image smaller than 8 MiB.');
      return;
    }
    try {
      const bitmap = await createImageBitmap(file);
      const scale = Math.min(1, 256 / Math.max(bitmap.width, bitmap.height));
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      bitmap.close();
      const photo = canvas.toDataURL('image/jpeg', 0.82);
      if (photo.length > 180 * 1024) throw new Error('The resized photo is still too large.');
      prefs.profilePhoto = photo;
      applyProfilePhoto();
      save();
      toast('Profile photo updated.');
    } catch (error) {
      toast(errorMessage(error, 'The profile photo could not be loaded.'));
    }
  };

  document.querySelector('#account-change-password').onclick = () => {
    document.querySelector('#account-dialog').close();
    document.querySelector('#change-own-password-form').reset();
    document.querySelector('#change-own-password-error').hidden = true;
    document.querySelector('#change-own-password-dialog').showModal();
    document.querySelector('#change-own-password-form').elements.current_password.focus();
  };

  document.querySelectorAll('[data-action="close-own-password"]').forEach((button) => {
    button.onclick = () => document.querySelector('#change-own-password-dialog').close();
  });

  document.querySelector('#change-own-password-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const error = document.querySelector('#change-own-password-error');
    const submit = form.querySelector('[type="submit"]');
    error.hidden = true;
    if (values.get('new_password') !== values.get('password_confirmation')) {
      error.textContent = 'New passwords do not match.';
      error.hidden = false;
      return;
    }
    const username = state.currentSubject?.username || '';
    submit.disabled = true;
    try {
      await json('/api/v1/auth/password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          current_password: values.get('current_password'),
          new_password: values.get('new_password'),
        }),
      });
      form.reset();
      document.querySelector('#change-own-password-dialog').close();
      sessionStorage.removeItem(csrfKey);
      clearHostFilesystemElevation();
      state.preferencesLoaded = false;
      resetWorkspaceForSession();
      setCurrentSubject(null);
      document.querySelector('#login-username').value = username;
      showLogin();
      toast('Password changed. Sign in again with your new password.');
    } catch (reason) {
      error.textContent = errorMessage(reason, 'The password could not be changed.');
      error.hidden = false;
      focusAdminError(error);
    } finally {
      submit.disabled = false;
    }
  };

  document.querySelector('#account-logout').onclick = signOut;
}
