// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  pluginOperation,
  runtimeNameForDeployment,
  runtimePluginId,
  runtimeTargetInput,
} from './runtime.js';
import { renderStackManagementEditor } from './stack-management.js';
import { errorMessage } from '../shell/router.js';

export function renderContainerLogs(root, stack, catalog, runtimeOperations, id) {
  const runtimeName = runtimeNameForDeployment(
    catalog.find((entry) => entry?.id === id)?.package?.deployment,
  );
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `${id} logs`;
  const hint = document.createElement('p');
  hint.className = 'workspace-intro';
  hint.textContent =
    'The runtime returns a bounded recent log window. Refresh performs one on-demand request.';
  const output = document.createElement('pre');
  output.className = 'runtime-log-output';
  output.textContent = 'Loading…';
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const refreshLogs = document.createElement('button');
  refreshLogs.type = 'button';
  refreshLogs.className = 'ui-button ui-button--primary';
  refreshLogs.textContent = 'Refresh logs';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to stack';
  back.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
  actions.append(back, refreshLogs);
  const load = async () => {
    refreshLogs.disabled = true;
    try {
      const result = await pluginOperation(
        runtimePluginId(stack.runtime),
        'logs',
        runtimeTargetInput(id, runtimeName),
      );
      output.textContent =
        typeof result?.output === 'string' ? result.output : JSON.stringify(result, null, 2);
    } catch (error) {
      output.textContent = errorMessage(error, 'Could not load container logs.');
    } finally {
      refreshLogs.disabled = false;
    }
  };
  refreshLogs.onclick = load;
  editor.append(title, hint, output, actions);
  root.append(editor);
  load();
}
