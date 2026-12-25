// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { refresh } from '../home/dashboard.js';
import { luksRecoveryFlows } from '../plugins/operations.js';
import { errorMessage, toast } from '../shell/router.js';

export function validLuksSecretReference(value) {
  return /^[A-Za-z0-9._-]{1,128}$/.test(value);
}

export async function renderLuksRecoveryManager(operations, target) {
  const declared = new Map(operations.map((operation) => [operation.id, operation]));
  const flows = luksRecoveryFlows.filter((flow) => {
    const example = declared.get(flow.id)?.input_example;
    return (
      example &&
      ['device', 'device_identity', 'confirmation', ...flow.fields.map(([name]) => name)].every(
        (name) => Object.hasOwn(example, name),
      )
    );
  });
  if (!flows.length) return;

  const section = ui.card([], { className: 'luks-recovery-manager' });
  const heading = document.createElement('h3');
  heading.textContent = 'Recovery keys';
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage recovery credentials stored in SecretStore. Enter key references only; raw key material is never requested in this page.';
  section.append(heading, intro);

  const form = document.createElement('form');
  form.className = 'manager-form luks-recovery-form';
  const deviceField = ui.element('label', 'ui-field');
  deviceField.append(document.createTextNode('Encrypted device'));
  const device = document.createElement('select');
  device.name = 'device';
  device.required = true;
  device.className = 'ui-field-control';
  device.setAttribute('aria-label', 'Encrypted device');
  deviceField.append(device);

  const flowField = ui.element('label', 'ui-field');
  flowField.append(document.createTextNode('Recovery-key action'));
  const flowSelect = document.createElement('select');
  flowSelect.name = 'flow';
  flowSelect.required = true;
  flowSelect.className = 'ui-field-control';
  flowSelect.setAttribute('aria-label', 'Recovery-key action');
  for (const flow of flows) {
    const option = document.createElement('option');
    option.value = flow.id;
    option.textContent = flow.title;
    flowSelect.append(option);
  }
  flowField.append(flowSelect);
  const flowDescription = document.createElement('p');
  flowDescription.className = 'hint luks-recovery-description';

  const referenceFields = document.createElement('div');
  referenceFields.className = 'luks-recovery-fields';
  const confirmationHint = document.createElement('p');
  confirmationHint.className = 'hint';
  const confirmationField = ui.textField('Exact confirmation', 'confirmation', {
    required: true,
    placeholder: 'Select a device to see the required text',
  });
  const confirmationInput = confirmationField.querySelector('input');
  confirmationInput.autocomplete = 'off';
  confirmationInput.spellcheck = false;
  const feedback = document.createElement('div');
  feedback.setAttribute('aria-live', 'polite');
  const submit = ui.button('Continue', { variant: 'primary' });
  submit.type = 'submit';
  form.append(
    deviceField,
    flowField,
    flowDescription,
    referenceFields,
    confirmationHint,
    confirmationField,
    submit,
    feedback,
  );
  section.append(form);

  const renderReferenceFields = () => {
    const flow = flows.find((candidate) => candidate.id === flowSelect.value) || flows[0];
    flowDescription.textContent = flow.description;
    referenceFields.replaceChildren();
    for (const [name, label] of flow.fields) {
      // Only reference names are accepted. The browser never asks for a credential value.
      const field = ui.textField(label, name, {
        required: true,
        placeholder: 'SecretStore reference ID',
      });
      const input = field.querySelector('input');
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.pattern = '[A-Za-z0-9._\\-]{1,128}';
      input.maxLength = 128;
      referenceFields.append(field);
    }
    const devicePath = device.value ? `/dev/${device.value}` : '';
    const expected = devicePath ? flow.confirmation(devicePath) : '';
    confirmationHint.replaceChildren();
    if (expected) {
      confirmationHint.append(document.createTextNode('Type exactly: '));
      const code = document.createElement('code');
      code.textContent = expected;
      confirmationHint.append(code);
      confirmationInput.placeholder = expected;
    } else {
      confirmationInput.placeholder = 'Select a device to see the required text';
    }
    confirmationInput.value = '';
  };
  flowSelect.onchange = renderReferenceFields;
  device.onchange = renderReferenceFields;
  renderReferenceFields();

  submit.disabled = true;
  const loading = ui.alert('Loading live storage devices…', { variant: 'info' });
  section.append(loading);
  try {
    const devices = await pluginOperation('storage.core', 'list', {});
    device.replaceChildren();
    const prompt = document.createElement('option');
    prompt.value = '';
    prompt.textContent = 'Choose an attached device';
    prompt.disabled = true;
    prompt.selected = true;
    device.append(prompt);
    for (const item of devices) {
      if (!item || typeof item.id !== 'string' || typeof item.identity !== 'string') continue;
      const option = document.createElement('option');
      option.value = item.id;
      option.dataset.identity = item.identity;
      option.textContent = `${item.id} · ${displayBytes(item.size_bytes || 0)}`;
      device.append(option);
    }
    loading.remove();
    if (!device.options.length || device.options.length === 1) {
      device.disabled = true;
      section.append(
        ui.emptyState(
          'No eligible device inventory',
          'No attached block devices with a live identity were reported by Storage.',
          { icon: 'folder' },
        ),
      );
    } else {
      device.disabled = false;
      submit.disabled = false;
    }
  } catch (error) {
    loading.replaceWith(
      ui.alert(errorMessage(error, 'Live storage inventory is unavailable.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }

  form.onsubmit = async (event) => {
    event.preventDefault();
    feedback.replaceChildren();
    const selected = device.selectedOptions[0];
    const flow = flows.find((candidate) => candidate.id === flowSelect.value);
    if (!selected?.value || !selected.dataset.identity || !flow || !declared.has(flow.id)) {
      feedback.append(
        ui.alert('Choose a device and an available recovery-key action.', { variant: 'danger' }),
      );
      return;
    }
    const references = Object.fromEntries(
      [...referenceFields.querySelectorAll('input')].map((input) => [
        input.name,
        input.value.trim(),
      ]),
    );
    if (flow.fields.some(([name]) => !validLuksSecretReference(references[name]))) {
      feedback.append(
        ui.alert('Enter a valid SecretStore reference ID for every key.', { variant: 'danger' }),
      );
      return;
    }
    if (new Set(Object.values(references)).size !== flow.fields.length) {
      feedback.append(
        ui.alert('Use a different SecretStore reference for each key.', { variant: 'danger' }),
      );
      return;
    }
    const devicePath = `/dev/${selected.value}`;
    const confirmation = flow.confirmation(devicePath);
    if (confirmationInput.value !== confirmation) {
      feedback.append(
        ui.alert('The confirmation text does not match the selected device and action.', {
          variant: 'danger',
        }),
      );
      confirmationInput.focus();
      return;
    }
    if (
      !window.confirm(
        `${flow.title} for ${selected.value}? HomeKhelper will resolve the selected SecretStore references and update LUKS keyslots.`,
      )
    ) {
      return;
    }
    submit.disabled = true;
    try {
      const result = await pluginOperation('storage.luks', flow.id, {
        device: devicePath,
        device_identity: selected.dataset.identity,
        ...references,
        confirmation,
      });
      feedback.append(
        ui.alert(
          `${flow.title} completed for ${selected.value}. The SecretStore entries were kept.`,
          { variant: 'success', icon: 'check' },
        ),
      );
      toast(`${flow.title} completed`);
      form.reset();
      device.value = '';
      flowSelect.value = flows[0].id;
      renderReferenceFields();
      // Do not render provider JSON or any secret value into the page.
      void result;
    } catch (error) {
      feedback.append(
        ui.alert(errorMessage(error, 'The recovery-key action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
  target.append(section);
}

export async function renderLuksBootUnlockManager(operations, target) {
  const declared = new Set(operations.map((operation) => operation.id));
  if (!declared.has('enable_boot_unlock') || !declared.has('disable_boot_unlock')) return;

  const section = ui.card([], { className: 'luks-recovery-manager' });
  const heading = document.createElement('h3');
  heading.textContent = 'Boot unlock';
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Use a SecretStore key encrypted by the machine TPM. Disabling removes the boot credential but keeps the mounted volume and SecretStore entry.';
  const form = document.createElement('form');
  form.className = 'manager-form luks-recovery-form';
  const deviceLabel = ui.element('label', 'ui-field');
  deviceLabel.append(document.createTextNode('Encrypted device'));
  const device = document.createElement('select');
  device.className = 'ui-field-control';
  device.required = true;
  device.setAttribute('aria-label', 'Encrypted device');
  deviceLabel.append(device);
  const actionLabel = ui.element('label', 'ui-field');
  actionLabel.append(document.createTextNode('Action'));
  const action = document.createElement('select');
  action.className = 'ui-field-control';
  action.setAttribute('aria-label', 'Boot-unlock action');
  for (const [value, title] of [
    ['enable_boot_unlock', 'Enable TPM-backed boot unlock'],
    ['disable_boot_unlock', 'Disable boot unlock'],
  ]) {
    if (!declared.has(value)) continue;
    const option = document.createElement('option');
    option.value = value;
    option.textContent = title;
    action.append(option);
  }
  actionLabel.append(action);
  const details = document.createElement('div');
  details.className = 'luks-recovery-fields';
  const confirmationHint = document.createElement('p');
  confirmationHint.className = 'hint';
  const confirmation = ui.textField('Exact confirmation', 'confirmation', {
    required: true,
    placeholder: 'Select a device and mount id to see the required text',
  });
  const confirmationInput = confirmation.querySelector('input');
  confirmationInput.autocomplete = 'off';
  confirmationInput.spellcheck = false;
  const feedback = document.createElement('div');
  feedback.setAttribute('aria-live', 'polite');
  const submit = ui.button('Continue', { variant: 'primary' });
  submit.type = 'submit';
  form.append(deviceLabel, actionLabel, details, confirmationHint, confirmation, submit, feedback);
  section.append(heading, intro, form);
  target.append(section);

  const mountId = document.createElement('input');
  const secretKey = document.createElement('input');
  const filesystemUuid = document.createElement('input');
  const filesystem = document.createElement('select');
  const addField = (labelText, input, placeholder) => {
    const label = ui.element('label', 'ui-field');
    label.append(document.createTextNode(labelText));
    input.className = 'ui-field-control';
    input.required = true;
    if (placeholder) input.placeholder = placeholder;
    label.append(input);
    details.append(label);
  };
  mountId.autocomplete = 'off';
  addField('Storage mount id', mountId, 'for example encrypted-media');
  secretKey.autocomplete = 'off';
  secretKey.spellcheck = false;
  secretKey.pattern = '[A-Za-z0-9._\\-]{1,128}';
  secretKey.maxLength = 128;
  addField('SecretStore key reference', secretKey, 'Reference ID only');
  filesystemUuid.autocomplete = 'off';
  addField('Filesystem UUID', filesystemUuid, 'UUID of the registered filesystem');
  filesystem.required = true;
  filesystem.setAttribute('aria-label', 'Filesystem');
  for (const value of ['btrfs', 'ext4', 'ntfs3']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    filesystem.append(option);
  }
  addField('Filesystem', filesystem);
  const managedInputs = [mountId, secretKey, filesystemUuid, filesystem];
  const refresh = () => {
    const enabling = action.value === 'enable_boot_unlock';
    for (const input of managedInputs) {
      const isMount = input === mountId;
      input.closest('label').hidden = !isMount && !enabling;
      input.required = isMount || enabling;
    }
    const volumeId = mountId.value.trim();
    const selectedDevice = device.value;
    const phrase =
      volumeId && selectedDevice
        ? `${enabling ? 'ENABLE' : 'DISABLE'} LUKS BOOT UNLOCK ${volumeId} ON /dev/${selectedDevice} MOUNT ${volumeId}`
        : '';
    confirmationHint.replaceChildren();
    if (phrase) {
      confirmationHint.append(document.createTextNode('Type exactly: '));
      const code = document.createElement('code');
      code.textContent = phrase;
      confirmationHint.append(code);
    }
    confirmationInput.placeholder =
      phrase || 'Select a device and mount id to see the required text';
    confirmationInput.value = '';
    submit.disabled = !device.value;
  };
  action.onchange = refresh;
  device.onchange = refresh;
  mountId.oninput = refresh;
  refresh();

  const loading = ui.alert('Loading live storage devices…', { variant: 'info' });
  section.append(loading);
  try {
    const devices = await pluginOperation('storage.core', 'list', {});
    device.replaceChildren();
    const prompt = document.createElement('option');
    prompt.value = '';
    prompt.textContent = 'Choose an attached device';
    prompt.disabled = true;
    prompt.selected = true;
    device.append(prompt);
    for (const item of devices) {
      if (!item || typeof item.id !== 'string' || typeof item.identity !== 'string') continue;
      const option = document.createElement('option');
      option.value = item.id;
      option.dataset.identity = item.identity;
      option.textContent = `${item.id} · ${displayBytes(item.size_bytes || 0)}`;
      device.append(option);
    }
    loading.remove();
    device.disabled = device.options.length <= 1;
    if (device.disabled) {
      section.append(
        ui.emptyState(
          'No eligible devices',
          'Storage did not report any attached block device with a live identity.',
          { icon: 'folder' },
        ),
      );
    }
  } catch (error) {
    device.disabled = true;
    submit.disabled = true;
    loading.replaceWith(
      ui.alert(errorMessage(error, 'Live storage inventory is unavailable.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }

  form.onsubmit = async (event) => {
    event.preventDefault();
    feedback.replaceChildren();
    const selected = device.selectedOptions[0];
    const isEnable = action.value === 'enable_boot_unlock';
    const id = mountId.value.trim();
    const phrase = `${isEnable ? 'ENABLE' : 'DISABLE'} LUKS BOOT UNLOCK ${id} ON /dev/${device.value} MOUNT ${id}`;
    if (!selected?.value || !selected?.dataset.identity || !id) {
      feedback.replaceChildren(
        ui.alert('Choose a valid device and storage mount id.', { variant: 'danger' }),
      );
      return;
    }
    if (isEnable && !validLuksSecretReference(secretKey.value.trim())) {
      feedback.replaceChildren(
        ui.alert('Enter a valid SecretStore reference ID.', { variant: 'danger' }),
      );
      secretKey.focus();
      return;
    }
    if (isEnable && !filesystemUuid.value.trim()) {
      feedback.replaceChildren(ui.alert('Enter the filesystem UUID.', { variant: 'danger' }));
      filesystemUuid.focus();
      return;
    }
    if (confirmationInput.value !== phrase) {
      feedback.replaceChildren(
        ui.alert('The confirmation text does not match this device and mount.', {
          variant: 'danger',
        }),
      );
      confirmationInput.focus();
      return;
    }
    if (!window.confirm(`${isEnable ? 'Enable' : 'Disable'} TPM-backed boot unlock for ${id}?`))
      return;
    submit.disabled = true;
    try {
      const input = {
        device: `/dev/${device.value}`,
        device_identity: selected.dataset.identity,
        mount_id: id,
        confirmation: phrase,
      };
      if (isEnable) {
        Object.assign(input, {
          secret_key: secretKey.value.trim(),
          filesystem_uuid: filesystemUuid.value.trim(),
          filesystem: filesystem.value,
        });
      }
      await pluginOperation('storage.luks', action.value, input);
      feedback.replaceChildren(
        ui.alert(`Boot unlock ${isEnable ? 'enabled' : 'disabled'} for ${id}.`, {
          variant: 'success',
          icon: 'check',
        }),
      );
      confirmationInput.value = '';
      toast(`Boot unlock ${isEnable ? 'enabled' : 'disabled'}`);
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The boot-unlock action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
}
