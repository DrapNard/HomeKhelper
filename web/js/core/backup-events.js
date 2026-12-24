// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderRemovableBackupsManager } from '../backup/removable.js';
import { REMOVABLE_BACKUP_EVENT_MAX_RETRIES, state } from './state.js';
import { activeWorkspaceRoute } from '../shell/workspace-tabs.js';

export function stopRemovableBackupEventStream() {
  state.removableBackupEventGeneration += 1;
  state.removableBackupEventRetryAttempt = 0;
  window.clearTimeout(state.removableBackupEventRetryTimer);
  window.clearTimeout(state.removableBackupEventRefreshTimer);
  state.removableBackupEventRetryTimer = null;
  state.removableBackupEventRefreshTimer = null;
  if (state.removableBackupEventSocket) {
    state.removableBackupEventSocket.onclose = null;
    state.removableBackupEventSocket.onerror = null;
    state.removableBackupEventSocket.onmessage = null;
    state.removableBackupEventSocket.close();
    state.removableBackupEventSocket = null;
  }
}

export function startRemovableBackupEventStream(root) {
  stopRemovableBackupEventStream();
  if (typeof window.WebSocket !== 'function') return;
  const generation = state.removableBackupEventGeneration;
  let connectionAttempted = false;

  const connect = () => {
    if (
      generation !== state.removableBackupEventGeneration ||
      activeWorkspaceRoute() !== 'plugin:backup.removable'
    ) {
      return;
    }
    const reconnecting = connectionAttempted;
    connectionAttempted = true;
    const url = new URL('/api/v1/events', window.location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    let socket;
    try {
      socket = new window.WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }
    state.removableBackupEventSocket = socket;
    socket.onopen = () => {
      if (
        generation !== state.removableBackupEventGeneration ||
        activeWorkspaceRoute() !== 'plugin:backup.removable'
      ) {
        socket.close();
        return;
      }
      state.removableBackupEventRetryAttempt = 0;
      if (reconnecting) {
        window.clearTimeout(state.removableBackupEventRefreshTimer);
        state.removableBackupEventRefreshTimer = window.setTimeout(() => {
          if (
            generation === state.removableBackupEventGeneration &&
            activeWorkspaceRoute() === 'plugin:backup.removable'
          ) {
            renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error));
          }
        }, 0);
      }
    };
    socket.onmessage = (message) => {
      if (
        generation !== state.removableBackupEventGeneration ||
        activeWorkspaceRoute() !== 'plugin:backup.removable'
      ) {
        return;
      }
      let event;
      try {
        event = JSON.parse(message.data);
      } catch {
        return;
      }
      if (
        event?.topic !== 'backup.removable.media.changed' &&
        event?.topic !== 'storage.mount.changed'
      )
        return;
      window.clearTimeout(state.removableBackupEventRefreshTimer);
      state.removableBackupEventRefreshTimer = window.setTimeout(() => {
        if (
          generation === state.removableBackupEventGeneration &&
          activeWorkspaceRoute() === 'plugin:backup.removable'
        ) {
          renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error));
        }
      }, 250);
    };
    socket.onclose = () => {
      if (state.removableBackupEventSocket === socket) state.removableBackupEventSocket = null;
      scheduleReconnect();
    };
    socket.onerror = () => socket.close();
  };

  function scheduleReconnect() {
    if (
      generation !== state.removableBackupEventGeneration ||
      activeWorkspaceRoute() !== 'plugin:backup.removable' ||
      state.removableBackupEventRetryTimer !== null ||
      state.removableBackupEventRetryAttempt >= REMOVABLE_BACKUP_EVENT_MAX_RETRIES
    ) {
      return;
    }
    const delay = Math.min(
      30_000,
      1_000 * 2 ** Math.min(state.removableBackupEventRetryAttempt, 5),
    );
    state.removableBackupEventRetryAttempt += 1;
    state.removableBackupEventRetryTimer = window.setTimeout(() => {
      state.removableBackupEventRetryTimer = null;
      connect();
    }, delay);
  }

  connect();
}
