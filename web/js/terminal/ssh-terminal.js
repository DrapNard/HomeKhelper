// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { activeWorkspaceRoute } from '../shell/workspace-tabs.js';

export function loadSshTerminalAssets() {
  if (window.Terminal) return Promise.resolve();
  if (state.sshTerminalAssetsPromise) return state.sshTerminalAssetsPromise;
  state.sshTerminalAssetsPromise = new Promise((resolve, reject) => {
    if (!document.querySelector('#ssh-xterm-styles')) {
      const stylesheet = document.createElement('link');
      stylesheet.id = 'ssh-xterm-styles';
      stylesheet.rel = 'stylesheet';
      stylesheet.href = '/assets/ssh/xterm.css';
      document.head.append(stylesheet);
    }
    const script = document.createElement('script');
    script.src = '/assets/ssh/xterm.js';
    script.async = true;
    script.onload = () =>
      window.Terminal ? resolve() : reject(new Error('Terminal module did not load'));
    script.onerror = () => reject(new Error('Terminal module could not be loaded'));
    document.head.append(script);
  }).catch((error) => {
    state.sshTerminalAssetsPromise = null;
    throw error;
  });
  return state.sshTerminalAssetsPromise;
}

export async function renderSshTerminalWorkspace(root) {
  root.replaceChildren();
  const content = document.createElement('div');
  content.className = 'ssh-workspace-content';
  root.append(content);

  let session;
  try {
    session = await json('/api/v1/ssh/local/session');
  } catch (error) {
    content.append(
      ui.emptyState(
        error.status === 403 ? 'Terminal access is not allowed' : 'Unix account unavailable',
        error.status === 403
          ? 'Ask an administrator to grant the ssh.connect permission.'
          : 'The matching Unix account or local SSH service is unavailable. Ask an administrator to check the account and SSH server.',
        { icon: 'terminal' },
      ),
    );
    return;
  }
  if (activeWorkspaceRoute() !== 'terminal') return;

  const openSession = async () => {
    try {
      await loadSshTerminalAssets();
      if (activeWorkspaceRoute() !== 'terminal') return;
      content.querySelector('.ssh-terminal-window')?.remove();
      const windowPanel = document.createElement('section');
      windowPanel.className = 'ssh-terminal-window';
      const toolbar = document.createElement('div');
      toolbar.className = 'ssh-terminal-toolbar';
      const title = document.createElement('strong');
      title.textContent = session.username;
      const status = document.createElement('span');
      status.textContent = 'Connecting…';
      const close = ui.button('Close', { variant: 'secondary' });
      close.type = 'button';
      toolbar.append(title, status, close);
      const screen = document.createElement('div');
      screen.className = 'ssh-terminal-screen';
      windowPanel.append(toolbar, screen);
      content.append(windowPanel);
      let socket;
      let terminal;
      let resizeObserver;
      const closeSocket = () => {
        if (socket && socket.readyState < WebSocket.CLOSING)
          socket.close(1000, 'User closed terminal');
        status.textContent = 'Disconnected';
        terminal?.dispose();
        terminal = null;
        resizeObserver?.disconnect();
      };
      close.onclick = closeSocket;
      terminal = new window.Terminal({
        cursorBlink: true,
        convertEol: false,
        scrollback: 5000,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        fontSize: 14,
        theme: {
          background: '#090a0d',
          foreground: '#e6e5ed',
          cursor: '#b4a8ff',
          selectionBackground: '#534b74',
        },
      });
      terminal.open(screen);
      terminal.focus();
      const wsUrl = new URL('/api/v1/ssh/local/terminal', window.location.href);
      wsUrl.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      socket = new WebSocket(wsUrl);
      socket.binaryType = 'arraybuffer';
      const sendControl = (message) => {
        if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(message));
      };
      socket.onopen = () => {
        status.textContent = 'Connected';
        sendControl({ type: 'resize', columns: terminal.cols, rows: terminal.rows });
      };
      socket.onmessage = (event) => {
        if (!terminal) return;
        if (event.data instanceof ArrayBuffer) terminal.write(new Uint8Array(event.data));
        else if (typeof event.data === 'string') terminal.write(event.data);
      };
      socket.onerror = () => {
        status.textContent = 'Connection error';
        terminal?.write(
          '\r\n\x1b[31mThe Unix session could not be opened. Check your account and ssh.connect permission.\x1b[0m\r\n',
        );
      };
      socket.onclose = () => {
        status.textContent = 'Disconnected';
        terminal?.write('\r\n\x1b[90mSession closed.\x1b[0m\r\n');
        resizeObserver?.disconnect();
      };
      terminal.onData((data) => {
        if (socket?.readyState === WebSocket.OPEN)
          socket.send(JSON.stringify({ type: 'input', data }));
      });
      terminal.onResize(({ cols, rows }) => sendControl({ type: 'resize', columns: cols, rows }));
      const measureAndResize = () => {
        const canvas = document.createElement('canvas');
        const context = canvas.getContext('2d');
        if (!context) return;
        context.font = `${terminal.options.fontSize}px ${terminal.options.fontFamily}`;
        const cellWidth = Math.max(1, context.measureText('W').width);
        const cellHeight = Math.max(1, terminal.options.fontSize * 1.25);
        terminal.resize(
          Math.max(20, Math.min(240, Math.floor(screen.clientWidth / cellWidth))),
          Math.max(5, Math.min(120, Math.floor(screen.clientHeight / cellHeight))),
        );
      };
      resizeObserver = new ResizeObserver(measureAndResize);
      resizeObserver.observe(screen);
      measureAndResize();
      const panelObserver = new MutationObserver(() => {
        if (!windowPanel.isConnected) {
          closeSocket();
          panelObserver.disconnect();
        }
      });
      panelObserver.observe(content, { childList: true });
    } catch (error) {
      renderPluginError(content, error);
    }
  };
  await openSession();
}
