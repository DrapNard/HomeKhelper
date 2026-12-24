// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { json } from '../core/api.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage } from '../shell/router.js';

export async function renderNodeIdentityMappings(target, status = null) {
  const section = document.createElement('section');
  section.id = 'nodes-identity-mappings';
  section.className = 'settings-card';
  const heading = document.createElement('h3');
  heading.textContent = 'Peer identity mappings';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Map a peer account UUID to an enabled local account. Peer names and usernames are not used as identity.';
  section.append(heading, help);

  const feedback = document.createElement('p');
  feedback.className = 'hint';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;

  let nodeStatus = status;
  try {
    nodeStatus ||= await pluginOperation('nodes.core', 'status', {});
  } catch (error) {
    const denied = ui.alert(errorMessage(error, 'Node identity mappings are unavailable.'), {
      variant: error.status === 403 ? 'warning' : 'danger',
      icon: 'warning',
    });
    section.append(denied);
    target.append(section);
    return;
  }

  let users = null;
  let userDirectoryAvailable = false;
  try {
    users = await json('/api/v1/users');
    userDirectoryAvailable = Array.isArray(users);
  } catch (error) {
    if (error.status !== 403) {
      feedback.hidden = false;
      feedback.textContent = errorMessage(error, 'Could not load local accounts.');
    }
  }

  let mappingsResult;
  try {
    mappingsResult = await pluginOperation('nodes.core', 'list_remote_user_mappings', {});
  } catch (error) {
    const denied = ui.alert(
      error.status === 403
        ? 'Managing peer identity mappings requires nodes.manage for this node.'
        : errorMessage(error, 'Could not load peer identity mappings.'),
      { variant: error.status === 403 ? 'warning' : 'danger', icon: 'warning' },
    );
    section.append(denied);
    const current = target.querySelector('#nodes-identity-mappings');
    if (current) current.replaceWith(section);
    else target.append(section);
    return;
  }

  const peers = Array.isArray(nodeStatus?.peers) ? nodeStatus.peers : [];
  const issuerSelect = document.createElement('select');
  issuerSelect.className = 'ui-input';
  issuerSelect.required = true;
  issuerSelect.setAttribute('aria-label', 'Peer node');
  const issuerPlaceholder = document.createElement('option');
  issuerPlaceholder.value = '';
  issuerPlaceholder.textContent = 'Choose peer';
  issuerSelect.append(issuerPlaceholder);
  for (const peer of peers.filter(
    (candidate) =>
      candidate?.revoked !== true &&
      candidate?.node_id !== nodeStatus?.configuration?.local_node_id,
  )) {
    const option = document.createElement('option');
    option.value = peer.node_id;
    option.textContent = peer.node_id;
    issuerSelect.append(option);
  }

  const form = document.createElement('form');
  form.className = 'settings-create-form';
  const issuerField = document.createElement('label');
  issuerField.textContent = 'Peer node';
  issuerField.append(issuerSelect);

  const sourceField = document.createElement('label');
  sourceField.textContent = 'Source account UUID';
  const sourceInput = document.createElement('input');
  sourceInput.type = 'text';
  sourceInput.name = 'source_subject_id';
  sourceInput.required = true;
  sourceInput.autocomplete = 'off';
  sourceInput.className = 'ui-input';
  sourceInput.placeholder = 'UUID from the peer account';
  sourceInput.pattern =
    '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
  sourceInput.setAttribute('aria-label', 'Source account UUID');
  sourceField.append(sourceInput);

  const targetField = document.createElement('label');
  targetField.textContent = 'Local account';
  let targetInput;
  const enabledUsers = Array.isArray(users) ? users.filter((user) => user?.enabled === true) : [];
  if (userDirectoryAvailable) {
    targetInput = document.createElement('select');
    targetInput.className = 'ui-input';
    targetInput.required = true;
    targetInput.setAttribute('aria-label', 'Local account');
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = enabledUsers.length
      ? 'Choose local account'
      : 'No enabled local accounts';
    targetInput.append(placeholder);
    for (const user of enabledUsers) {
      const option = document.createElement('option');
      option.value = String(user.id);
      option.textContent = `${user.display_name} (${user.username})`;
      targetInput.append(option);
    }
  } else {
    targetInput = document.createElement('input');
    targetInput.type = 'text';
    targetInput.name = 'target_user_id';
    targetInput.required = true;
    targetInput.autocomplete = 'off';
    targetInput.className = 'ui-input';
    targetInput.placeholder = 'Local account UUID';
    targetInput.pattern =
      '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
    targetInput.setAttribute('aria-label', 'Local account UUID');
    targetField.append(document.createElement('small'));
    targetField.lastChild.textContent =
      'Account listing is not available; enter an enabled local account UUID.';
  }
  targetField.append(targetInput);
  if (userDirectoryAvailable && !enabledUsers.length) {
    const noUsers = document.createElement('small');
    noUsers.textContent = 'Create or enable a local account before adding a mapping.';
    targetField.append(noUsers);
  }

  const submit = ui.button('Save identity mapping', { variant: 'primary' });
  submit.type = 'submit';
  form.append(issuerField, sourceField, targetField, submit, feedback);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const issuerNodeId = issuerSelect.value;
    const sourceSubjectId = sourceInput.value.trim();
    const targetUserId = targetInput.value.trim();
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const knownPeer = peers.some((peer) => peer.node_id === issuerNodeId && peer.revoked !== true);
    const knownUser = userDirectoryAvailable
      ? enabledUsers.some((user) => String(user.id) === targetUserId)
      : true;
    if (
      !knownPeer ||
      !uuidPattern.test(sourceSubjectId) ||
      !uuidPattern.test(targetUserId) ||
      !knownUser
    ) {
      feedback.hidden = false;
      feedback.textContent =
        'Choose a valid peer and enabled local account, and enter both account UUIDs.';
      return;
    }

    submit.disabled = true;
    feedback.hidden = true;
    try {
      await json('/api/v1/nodes/identity-mappings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          issuer_node_id: issuerNodeId,
          source_subject_id: sourceSubjectId,
          target_user_id: targetUserId,
        }),
      });
      feedback.hidden = false;
      feedback.textContent = 'Identity mapping saved.';
      const refreshed = await pluginOperation('nodes.core', 'status', {});
      await renderNodeIdentityMappings(target, refreshed);
    } catch (error) {
      feedback.hidden = false;
      feedback.textContent =
        error.status === 403
          ? 'This action requires nodes.manage for the selected peer.'
          : errorMessage(
              error,
              'Could not save this identity mapping. You can correct the fields and retry.',
            );
      if (error.status === 403) {
        form.hidden = true;
        for (const button of section.querySelectorAll('button')) button.hidden = true;
      }
    } finally {
      submit.disabled = false;
    }
  };

  const mappings = Array.isArray(mappingsResult)
    ? mappingsResult
    : Array.isArray(mappingsResult?.mappings)
      ? mappingsResult.mappings
      : [];
  const list = document.createElement('div');
  list.className = 'settings-list';
  if (!mappings.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No peer identity mappings have been approved.';
    list.append(empty);
  }
  for (const mapping of mappings) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const peerName = document.createElement('strong');
    peerName.textContent = mapping.issuer_node_id;
    const localUser = enabledUsers.find((user) => String(user.id) === mapping.target_user_id);
    const identity = document.createElement('span');
    identity.textContent = `Source UUID ${mapping.source_subject_id} → ${localUser ? `${localUser.display_name} (${localUser.username})` : `local UUID ${mapping.target_user_id}`}`;
    details.append(peerName, identity);
    const remove = ui.button('Remove mapping', { variant: 'ghost', icon: 'trash' });
    remove.onclick = async () => {
      if (!window.confirm(`Remove the identity mapping for ${mapping.issuer_node_id}?`)) return;
      remove.disabled = true;
      try {
        await json(
          `/api/v1/nodes/identity-mappings/${encodeURIComponent(mapping.issuer_node_id)}/${encodeURIComponent(mapping.source_subject_id)}`,
          { method: 'DELETE' },
        );
        const refreshed = await pluginOperation('nodes.core', 'status', {});
        await renderNodeIdentityMappings(target, refreshed);
      } catch (error) {
        feedback.hidden = false;
        feedback.textContent =
          error.status === 403
            ? 'This action requires nodes.manage for the selected peer.'
            : errorMessage(error, 'Could not remove this mapping. You can retry.');
        remove.disabled = false;
        if (error.status === 403) {
          form.hidden = true;
          for (const button of section.querySelectorAll('button')) button.hidden = true;
        }
      }
    };
    row.append(details, remove);
    list.append(row);
  }
  section.append(form, list);
  const current = target.querySelector('#nodes-identity-mappings');
  if (current) current.replaceWith(section);
  else target.append(section);
}
