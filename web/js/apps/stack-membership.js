// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderPluginError } from '../admin/management-sections.js';
import { renderAppsManager } from './manager.js';
import { pluginOperation, runtimePluginId, runtimeSupportsStack } from './runtime.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export async function reconcileStackMembership(
  stack,
  existingStack,
  operation = pluginOperation,
  catalog = [],
) {
  const runtimePlugin = runtimePluginId(stack.runtime);
  const oldNetworks = stackNetworkIds(existingStack);
  const newNetworks = stackNetworkIds(stack);
  if (!newNetworks.length) throw new Error('A stack must own at least one network.');
  for (const id of newNetworks) await operation(runtimePlugin, 'ensure_network', { id });

  const oldMembers = new Set(existingStack?.app_ids || []);
  const newMembers = new Set(stack.app_ids);
  const workloadNetworks = (id, ownedNetworks) => {
    const declaration = catalog.find((entry) => entry?.id === id)?.package?.deployment?.networks;
    const declared = Array.isArray(declaration)
      ? [...new Set(declaration.map((network) => network?.name).filter(Boolean))]
      : [];
    if (declared.some((network) => !ownedNetworks.includes(network))) {
      throw new Error(`Workload ${id} declares a network outside its application stack.`);
    }
    // Older/manual stack records have no per-service declaration. Keep them on one explicit
    // default network; never bridge every workload to the stack-wide network union.
    return declared.length ? declared : ownedNetworks.slice(0, 1);
  };
  const stackPairs = (members, ownedNetworks) =>
    [...members].flatMap((id) =>
      workloadNetworks(id, ownedNetworks).map((network) => ({ id, network })),
    );
  const oldPairs = stackPairs(oldMembers, oldNetworks);
  const newPairs = stackPairs(newMembers, newNetworks);
  const pairKey = ({ id, network }) => `${id}\0${network}`;
  const oldPairKeys = new Set(oldPairs.map(pairKey));
  const newPairKeys = new Set(newPairs.map(pairKey));
  const attachPairs = newPairs.filter((pair) => !oldPairKeys.has(pairKey(pair)));
  const detachPairs = oldPairs.filter((pair) => !newPairKeys.has(pairKey(pair)));
  const attachAttempts = [];
  const detachAttempts = [];
  try {
    if (stack.runtime !== 'apple_container') {
      for (const pair of attachPairs) {
        attachAttempts.push(pair);
        await operation(runtimePlugin, 'connect_network', pair);
      }
    }
    try {
      await operation('apps.core', 'upsert_stack', stack);
    } catch (writeError) {
      // A timeout can happen after SQLite committed the upsert. Read back the exact record before
      // deciding whether to compensate; otherwise retrying the form can obscure a successful save.
      const currentStacks = await operation('apps.core', 'list_stacks', {});
      if (
        !Array.isArray(currentStacks) ||
        !currentStacks.some((item) => stackMatches(item, stack))
      ) {
        throw writeError;
      }
    }
    if (stack.runtime !== 'apple_container') {
      for (const pair of detachPairs) {
        detachAttempts.push(pair);
        await operation(runtimePlugin, 'disconnect_network', pair);
      }
    }
  } catch (error) {
    const rollbackFailures = [];
    const compensate = async (pluginId, operationId, input) => {
      try {
        await operation(pluginId, operationId, input);
      } catch (rollbackError) {
        rollbackFailures.push(rollbackError?.message || String(rollbackError));
      }
    };
    try {
      const currentStacks = await operation('apps.core', 'list_stacks', {});
      if (!Array.isArray(currentStacks)) {
        throw new Error('stack inventory is malformed');
      }
      const currentStack = currentStacks.find((item) => item?.id === stack.id);
      if (stackMatches(currentStack, stack)) {
        if (existingStack) {
          await compensate('apps.core', 'upsert_stack', existingStack);
        } else {
          await compensate('apps.core', 'remove_stack', { id: stack.id });
        }
      } else if (
        existingStack ? !stackMatches(currentStack, existingStack) : Boolean(currentStack)
      ) {
        throw new Error('stack metadata changed concurrently and was left untouched');
      }
    } catch (inspectionError) {
      rollbackFailures.push(inspectionError?.message || String(inspectionError));
    }
    if (stack.runtime !== 'apple_container') {
      // The privileged provider inspects the runtime's attachment map before each operation, so
      // applying the inverse to every attempted mutation also recovers from a lost response after
      // the runtime committed its state change.
      for (const pair of detachAttempts.reverse()) {
        await compensate(runtimePlugin, 'connect_network', {
          ...pair,
        });
      }
      for (const pair of attachAttempts.reverse()) {
        await compensate(runtimePlugin, 'disconnect_network', {
          ...pair,
        });
      }
    }
    if (rollbackFailures.length) {
      const reason = error?.message || String(error);
      throw new Error(
        `Stack update failed: ${reason}. Rollback was incomplete: ${rollbackFailures.join('; ')}`,
      );
    }
    throw error;
  }
}

export function stackMatches(left, right) {
  return Boolean(
    left &&
    right &&
    left.manifest_version === right.manifest_version &&
    left.id === right.id &&
    left.name === right.name &&
    left.runtime === right.runtime &&
    JSON.stringify(stackNetworkIds(left)) === JSON.stringify(stackNetworkIds(right)) &&
    left.enabled === right.enabled &&
    Array.isArray(left.app_ids) &&
    Array.isArray(right.app_ids) &&
    left.app_ids.length === right.app_ids.length &&
    left.app_ids.every((id, index) => id === right.app_ids[index]),
  );
}

export function stackNetworkIds(stack) {
  const networks = Array.isArray(stack?.networks)
    ? stack.networks
    : typeof stack?.network === 'string'
      ? [stack.network]
      : [];
  return [...new Set(networks.filter((network) => typeof network === 'string' && network))].sort(
    (left, right) => left.localeCompare(right),
  );
}

export function parseStackNetworkField(value) {
  if (typeof value !== 'string') throw new Error('Network names must be text.');
  const networks = value
    .split(',')
    .map((network) => network.trim())
    .filter(Boolean);
  if (
    networks.length < 1 ||
    networks.length > 32 ||
    networks.some((network) => !/^[A-Za-z0-9._-]{1,128}$/.test(network)) ||
    new Set(networks).size !== networks.length
  ) {
    throw new Error(
      'Use 1–32 unique network names with letters, numbers, dots, underscores, or hyphens.',
    );
  }
  return networks.sort((left, right) => left.localeCompare(right));
}

export function mergeVisibleStackMembership(existingStack, selectedAppIds, eligibleAppIds) {
  const selected = [...new Set(selectedAppIds)];
  if (!existingStack) return selected;
  const eligible = new Set(eligibleAppIds);
  const wanted = new Set(selected);
  const previousIds = new Set(existingStack.app_ids);
  const retained = existingStack.app_ids.filter((id) => !eligible.has(id) || wanted.has(id));
  return [...retained, ...selected.filter((id) => !previousIds.has(id))];
}

export function syncVisibleStackSelection(selectedAppIds, visibleAppIds, selectedVisibleAppIds) {
  for (const id of visibleAppIds) selectedAppIds.delete(id);
  for (const id of selectedVisibleAppIds) selectedAppIds.add(id);
}

export function renderStackEditor(root, apps, catalog, runtimeOperations, existingStack = null) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = existingStack ? `Edit ${existingStack.name}` : 'Create application stack';
  const complexNetworkStack = stackNetworkIds(existingStack).length > 1;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'A stack can own several isolated runtime networks. Compose keeps each workload attached only to its declared networks; workload data and application ACLs are preserved.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Stack identifier', 'id', existingStack?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'media',
      readOnly: Boolean(existingStack),
    }),
    managerTextField('Name', 'name', existingStack?.name || '', {
      required: true,
      placeholder: 'Media',
    }),
    managerTextField('Network names', 'networks', '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+(?:\\s*,\\s*[A-Za-z0-9._-]+)*',
      placeholder: 'media-private, media-backend',
      readOnly: existingStack?.runtime === 'apple_container' || complexNetworkStack,
    }),
  );
  form.elements.networks.value = stackNetworkIds(existingStack).join(', ');
  const runtimeLabel = document.createElement('label');
  runtimeLabel.className = 'ui-field';
  runtimeLabel.textContent = 'Runtime';
  const runtime = document.createElement('select');
  runtime.name = 'runtime';
  runtime.className = 'ui-field-control';
  for (const value of ['docker', 'podman', 'apple_container'].filter((runtime) =>
    runtimeSupportsStack(runtimeOperations, runtime),
  )) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value[0].toUpperCase() + value.slice(1);
    runtime.append(option);
  }
  runtime.value = existingStack?.runtime || runtime.value;
  runtime.disabled = Boolean(existingStack);
  runtimeLabel.append(runtime);
  const appsLabel = document.createElement('label');
  appsLabel.className = 'ui-field';
  appsLabel.textContent = 'Applications';
  const appIds = document.createElement('select');
  appIds.name = 'app_ids';
  appIds.className = 'ui-field-control';
  appIds.multiple = true;
  appIds.required = true;
  appIds.size = Math.min(Math.max(apps.length, 2), 8);
  appIds.disabled = existingStack?.runtime === 'apple_container';
  const appsById = new Map(apps.map((app) => [app.id, app]));
  let eligibleAppIds = new Set();
  const selectedAppIds = new Set(existingStack?.app_ids || []);
  let visibleAppIds = new Set();
  const updateEligibleApps = () => {
    syncVisibleStackSelection(
      selectedAppIds,
      visibleAppIds,
      [...appIds.selectedOptions].map((option) => option.value),
    );
    appIds.replaceChildren();
    let selectedNetworks = [];
    try {
      selectedNetworks = parseStackNetworkField(form.elements.networks?.value || '');
    } catch {
      selectedNetworks = [];
    }
    const eligible = catalog.filter(
      (entry) =>
        entry.runtime === runtime.value &&
        entry.package &&
        appsById.has(entry.id) &&
        (runtime.value !== 'apple_container' ||
          entry.package.deployment?.networks?.some((network) =>
            selectedNetworks.includes(network.name),
          )),
    );
    eligibleAppIds = new Set(eligible.map((entry) => entry.id));
    for (const entry of eligible) {
      const option = document.createElement('option');
      option.value = entry.id;
      option.textContent = appsById.get(entry.id).name;
      option.selected = selectedAppIds.has(entry.id);
      appIds.append(option);
    }
    visibleAppIds = eligibleAppIds;
    appIds.required = eligible.length > 0;
    appIds.disabled = existingStack?.runtime === 'apple_container' || eligible.length === 0;
  };
  appIds.onchange = () =>
    syncVisibleStackSelection(
      selectedAppIds,
      visibleAppIds,
      [...appIds.selectedOptions].map((option) => option.value),
    );
  runtime.onchange = updateEligibleApps;
  form.elements.networks.oninput = updateEligibleApps;
  updateEligibleApps();
  const hiddenExistingMembers = (existingStack?.app_ids || []).filter(
    (id) => !eligibleAppIds.has(id),
  );
  if (hiddenExistingMembers.length && existingStack?.runtime !== 'apple_container') {
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent = `${hiddenExistingMembers.length} existing stack member(s) are hidden by your access or deployment state and will be preserved when saving.`;
    form.append(hint);
  }
  if (existingStack?.runtime === 'apple_container') {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent =
      'Apple Container workloads cannot be attached or detached from a network after creation, so this stack’s membership is read-only.';
    form.append(note);
  }
  if (complexNetworkStack) {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent =
      'This Compose stack has several isolated networks. Edit workload membership and network assignments in its Compose editor to preserve service isolation.';
    form.append(note);
    appIds.disabled = true;
  }
  appsLabel.append(appIds);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'ui-button ui-button--primary';
  save.textContent = existingStack ? 'Save changes' : 'Create stack';
  save.disabled = runtime.options.length === 0;
  actions.append(cancel, save);
  form.append(runtimeLabel, appsLabel, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const runtimeName = runtime.value;
    let networks;
    try {
      networks = parseStackNetworkField(String(fields.get('networks') || ''));
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Enter one or more valid network names.');
      feedback.hidden = false;
      return;
    }
    const stack = {
      manifest_version: 1,
      id: String(fields.get('id')).trim(),
      name: String(fields.get('name')).trim(),
      runtime: runtimeName,
      app_ids:
        appIds.disabled && existingStack
          ? [...existingStack.app_ids]
          : mergeVisibleStackMembership(
              existingStack,
              fields.getAll('app_ids').map(String),
              eligibleAppIds,
            ),
      networks,
      enabled: existingStack?.enabled ?? true,
    };
    save.disabled = true;
    feedback.hidden = true;
    try {
      await reconcileStackMembership(stack, existingStack, pluginOperation, catalog);
      toast(existingStack ? 'Application stack updated' : 'Application stack created');
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Could not create application stack.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

export function managerHeading(kicker, title, actionLabel, action) {
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const details = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = kicker;
  const headingTitle = document.createElement('h2');
  headingTitle.textContent = title;
  details.append(eyebrow, headingTitle);
  const button = ui.button(actionLabel, { variant: 'primary', onClick: action });
  heading.append(details, button);
  return heading;
}

// Apps owns these forms, while managerTextField is also used by other workspaces. Decorate the
// resulting native controls here rather than silently changing unrelated plugin pages.
export function applyAppsFormPrimitives(form) {
  form.querySelectorAll('.field-label').forEach((label) => label.classList.add('ui-field'));
  form
    .querySelectorAll("input:not([type='checkbox']), textarea, select")
    .forEach((control) => control.classList.add('ui-field-control'));
}

export function managerTextField(labelText, name, value = '', options = {}) {
  const label = document.createElement('label');
  label.className = 'field-label ui-field';
  label.textContent = labelText;
  const input = document.createElement(options.multiline ? 'textarea' : 'input');
  input.name = name;
  if (options.readOnly) input.readOnly = true;
  input.className = 'ui-field-control';
  input.value = value;
  if (!options.multiline) input.type = options.type || 'text';
  if (options.placeholder) input.placeholder = options.placeholder;
  if (options.required) input.required = true;
  if (options.pattern) input.pattern = options.pattern;
  if (options.maxLength) input.maxLength = options.maxLength;
  if (options.min) input.min = options.min;
  if (options.max) input.max = options.max;
  label.append(input);
  return label;
}
