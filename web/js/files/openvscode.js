// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function saveOpenVsCodeSessionState() {
  if (state.openVsCodeSessionState) {
    sessionStorage.setItem(
      'homekhelper.openvscode-session',
      JSON.stringify(state.openVsCodeSessionState),
    );
  } else {
    sessionStorage.removeItem('homekhelper.openvscode-session');
  }
}

// TODO(files): qualify OpenVSCode end-to-end edit/save and conflict preservation in a live Debian VM gate.
export function renderOpenVsCodeSession(root, path, launchUrl = null) {
  const editor = root.querySelector('#file-editor');
  editor.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'OpenVSCode editor';
  heading.append(title);
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = `Editing a private copy of /${path}. Changes reach the managed file only when you publish them.`;
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  if (launchUrl) {
    const launch = document.createElement('a');
    launch.className = 'ui-button ui-button--primary';
    launch.href = launchUrl;
    launch.target = '_blank';
    launch.rel = 'noopener noreferrer';
    launch.textContent = 'Open editor in a new tab';
    actions.append(launch);
  } else {
    const unavailable = document.createElement('p');
    unavailable.textContent = 'The one-time launch link is no longer available.';
    const reopen = ui.button('Reopen editor', {
      variant: 'primary',
      onClick: async () => {
        const editorWindow = window.open('about:blank', '_blank');
        if (!editorWindow) {
          toast('Allow a new tab to reopen the editor.');
          return;
        }
        editorWindow.opener = null;
        reopen.disabled = true;
        try {
          const session = await json(
            `/api/v1/openvscode/sessions/${encodeURIComponent(state.openVsCodeSessionState.id)}/launch`,
            { method: 'POST' },
          );
          editorWindow.location.replace(session.launch_url);
        } catch (error) {
          editorWindow.close();
          toast(errorMessage(error, 'Could not reopen the editor session.'));
        } finally {
          reopen.disabled = false;
        }
      },
    });
    actions.append(unavailable, reopen);
  }
  const save = ui.button('Publish changes', {
    variant: 'primary',
    onClick: async () => {
      save.disabled = true;
      try {
        const result = await json(
          `/api/v1/openvscode/sessions/${encodeURIComponent(state.openVsCodeSessionState.id)}/commit`,
          { method: 'POST' },
        );
        toast(
          result.conflict
            ? 'The managed file changed after editing started. The editor copy is kept for manual recovery.'
            : 'Editor changes published to the managed file.',
        );
      } catch (error) {
        toast(errorMessage(error, 'Could not publish editor changes.'));
      } finally {
        save.disabled = false;
      }
    },
  });
  const stop = ui.button('Stop editor and discard its copy', {
    variant: 'ghost',
    onClick: async () => {
      stop.disabled = true;
      try {
        const result = await json(
          `/api/v1/openvscode/sessions/${encodeURIComponent(state.openVsCodeSessionState.id)}`,
          { method: 'DELETE' },
        );
        if (!result.stopped) throw new Error('This editor session has already expired.');
        state.openVsCodeSessionState = null;
        saveOpenVsCodeSessionState();
        editor.replaceChildren();
        toast('Editor stopped and its temporary copy removed.');
      } catch (error) {
        toast(errorMessage(error, 'Could not stop the editor session.'));
        stop.disabled = false;
      }
    },
  });
  actions.append(save, stop);
  editor.append(heading, description, actions);
}

export async function startOpenVsCodeSession(root, path) {
  if (state.openVsCodeSessionState) {
    if (state.openVsCodeSessionState.path !== path) {
      toast('Stop the existing editor session before opening another file.');
      return;
    }
    renderOpenVsCodeSession(root, path);
    return;
  }
  renderOpenVsCodeSession(root, path, null);
  const editor = root.querySelector('#file-editor');
  const progress = document.createElement('p');
  progress.textContent = 'Checking file permissions and starting the private editor…';
  editor.append(progress);
  try {
    const session = await json('/api/v1/openvscode/sessions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ selected_file: path }),
    });
    state.openVsCodeSessionState = { id: session.id, path };
    saveOpenVsCodeSessionState();
    renderOpenVsCodeSession(root, path, session.launch_url);
  } catch (error) {
    editor.replaceChildren();
    toast(errorMessage(error, 'Could not start OpenVSCode for this file.'));
  }
}
