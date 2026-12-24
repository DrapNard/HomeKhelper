// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from './runtime.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderPodmanRuntimeManager(operations, target) {
  const declared = new Map(operations.map((operation) => [operation.id, operation]));
  if (!declared.has('podman.status') || !declared.has('podman.configure')) return;

  const card = ui.card([], { className: 'podman-runtime-manager ui-animate-in' });
  const heading = document.createElement('h3');
  heading.textContent = 'Podman runtime';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Enable Podman as an application runtime. HomeKhelper applies this setting through its privileged helper and restarts the daemon.';
  const state = document.createElement('p');
  state.className = 'hint';
  state.setAttribute('role', 'status');
  state.setAttribute('aria-live', 'polite');
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  feedback.setAttribute('aria-atomic', 'true');
  const toggle = ui.button('Loading…', {
    variant: 'primary',
    onClick: async () => {
      if (!runtimeStatus?.installed || busy) return;
      const desired = !runtimeStatus.enabled;
      const previous = runtimeStatus.enabled;
      busy = true;
      toggle.disabled = true;
      feedback.replaceChildren();
      state.textContent = `Applying Podman ${desired ? 'activation' : 'deactivation'} and waiting for HomeKhelper to restart…`;

      let requestError = null;
      try {
        await pluginOperation('system.core', 'podman.configure', { enabled: desired });
      } catch (error) {
        // Restarting homekhelperd can close the HTTP connection before its response reaches the
        // browser. Confirm the actual state through the new daemon before treating that as a
        // failed configuration.
        requestError = error;
      }

      let observed = null;
      let previousStateObservations = 0;
      // The helper closes its IPC response before asking systemd to restart HomeKhelper. Wait
      // through that handoff, then allow the bounded restart and rollback window to complete.
      await new Promise((resolve) => window.setTimeout(resolve, 2200));
      for (let attempt = 0; attempt < 200; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        try {
          const current = await pluginOperation('system.core', 'podman.status', {});
          if (
            current &&
            typeof current.enabled === 'boolean' &&
            typeof current.installed === 'boolean'
          ) {
            observed = current;
            if (current.enabled === desired) {
              requestError = null;
              break;
            }
            previousStateObservations =
              current.enabled === previous ? previousStateObservations + 1 : 0;
            if (previousStateObservations >= 3) break;
          }
        } catch (error) {
          requestError = requestError || error;
        }
      }

      if (observed) runtimeStatus = observed;
      renderState();
      if (runtimeStatus?.enabled === desired) {
        feedback.replaceChildren(
          ui.alert(`Podman is now ${desired ? 'enabled' : 'disabled'} for HomeKhelper.`, {
            variant: 'success',
            icon: 'check',
          }),
        );
        toast(`Podman ${desired ? 'enabled' : 'disabled'}`);
      } else {
        feedback.replaceChildren(
          ui.alert(
            errorMessage(
              requestError,
              'HomeKhelper returned to the previous Podman state. The runtime change was rolled back.',
            ),
            { variant: 'danger', icon: 'warning' },
          ),
        );
      }
      busy = false;
      toggle.disabled = !runtimeStatus?.installed;
    },
  });
  let runtimeStatus = null;
  let busy = false;
  const renderState = () => {
    if (!runtimeStatus) return;
    if (!runtimeStatus.installed) {
      state.textContent = 'Podman is not installed at the supported Linux system path.';
      toggle.textContent = 'Podman unavailable';
      toggle.disabled = true;
      return;
    }
    state.textContent = `Status: ${runtimeStatus.enabled ? 'enabled' : 'disabled'}`;
    toggle.textContent = runtimeStatus.enabled ? 'Disable Podman' : 'Enable Podman';
    toggle.disabled = busy;
  };
  card.append(heading, description, state, toggle, feedback);
  target.append(card);

  try {
    const result = await pluginOperation('system.core', 'podman.status', {});
    if (!result || typeof result.enabled !== 'boolean' || typeof result.installed !== 'boolean') {
      throw new Error('The server returned an invalid Podman runtime status.');
    }
    runtimeStatus = result;
    renderState();
  } catch (error) {
    state.textContent = 'Podman runtime status is unavailable.';
    toggle.textContent = 'Unavailable';
    toggle.disabled = true;
    feedback.replaceChildren(
      ui.alert(errorMessage(error, 'Could not read Podman runtime status.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}
