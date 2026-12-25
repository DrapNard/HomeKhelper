// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { managerTextField } from '../apps/stack-membership.js';
import { json } from '../core/api.js';
import { icon, ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { errorMessage, toast } from '../shell/router.js';

export async function renderRaidWorkspace(root) {
  root.replaceChildren();
  const shell = document.createElement('section');
  shell.className = 'raid-workspace ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'RAID storage';
  heading.append(title);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Review the live disks in this server, select array members and monitor existing RAID arrays.';
  const diskSection = document.createElement('section');
  diskSection.className = 'raid-disk-bay';
  const diskHeading = document.createElement('div');
  diskHeading.className = 'section-title';
  const diskTitle = document.createElement('h3');
  diskTitle.textContent = 'Drive bays';
  const selectedSummary = document.createElement('span');
  selectedSummary.className = 'hint';
  diskHeading.append(diskTitle, selectedSummary);
  const bays = document.createElement('div');
  bays.className = 'raid-drive-grid';
  const selected = new Set();
  const feedback = document.createElement('div');
  const operations = await json('/api/v1/plugins/storage.raid/operations');
  const canCreate = operations.some((operation) => operation.id === 'create_array');
  let devices = [];
  let arrays = [];
  const errors = [];
  try {
    [devices, arrays] = await Promise.all([
      pluginOperation('storage.core', 'list', {}),
      pluginOperation('storage.raid', 'list_arrays', {}),
    ]);
  } catch (error) {
    errors.push(error);
  }
  const minimum = (level) => ({ raid0: 2, raid1: 2, raid5: 3, raid6: 4, raid10: 4 })[level] || 2;
  const levels = ['raid0', 'raid1', 'raid5', 'raid6', 'raid10'];
  let level = 'raid1';
  const maxArrayNumber = arrays.reduce(
    (max, array) => Math.max(max, Number(String(array.id).match(/md(\d+)/)?.[1] || 0)),
    -1,
  );
  let targetPath = `/dev/md${maxArrayNumber + 1}`;
  const updateSelected = () => {
    selectedSummary.textContent = `${selected.size} drive${selected.size === 1 ? '' : 's'} selected`;
    create.disabled = !canCreate || selected.size < minimum(level);
    confirmation.value = '';
    confirmHint.textContent = selected.size
      ? `Type exactly: ${createPhrase()}`
      : 'Select drives to see the required confirmation.';
  };
  const createPhrase = () =>
    `CREATE MD RAID${level.replace('raid', '')} ${targetPath} FROM ${[...selected]
      .sort()
      .map((id) => `/dev/${id}`)
      .join(',')}`;
  for (const device of devices) {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'raid-drive-card ui-animate-in';
    card.setAttribute('aria-pressed', 'false');
    card.setAttribute(
      'aria-label',
      `Select drive ${device.id}, ${displayBytes(device.size_bytes)}`,
    );
    const disk = document.createElement('span');
    disk.className = 'raid-drive-illustration';
    disk.append(icon('storage'));
    const name = document.createElement('strong');
    name.textContent = device.id;
    const size = document.createElement('span');
    size.className = 'directory-secondary';
    size.textContent = displayBytes(device.size_bytes);
    const identity = document.createElement('small');
    identity.textContent = device.identity
      ? `Live identity · ${device.identity}`
      : 'No stable identity available';
    const marker = document.createElement('span');
    marker.className = 'raid-drive-marker';
    marker.textContent = 'Select';
    card.append(disk, name, size, identity, marker);
    card.disabled = !device.identity;
    card.onclick = () => {
      if (selected.has(device.id)) selected.delete(device.id);
      else if (selected.size >= 8) {
        toast('An array can contain at most eight drives.');
        return;
      } else selected.add(device.id);
      const active = selected.has(device.id);
      card.classList.toggle('selected', active);
      card.setAttribute('aria-pressed', String(active));
      marker.textContent = active ? 'Selected' : 'Select';
      updateSelected();
    };
    bays.append(card);
  }
  const warning = ui.alert(
    'Creating an array changes metadata on the selected disks and can destroy existing data. The privileged helper rechecks disk identities and refuses busy or unsafe devices. Never select a system disk.',
    { variant: 'warning', icon: 'warning' },
  );
  diskSection.append(diskHeading, bays, warning);

  const createPanel = document.createElement('section');
  createPanel.className = 'ui-card raid-create-panel';
  const createHeading = document.createElement('h3');
  createHeading.textContent = 'Create an array';
  const form = document.createElement('form');
  form.className = 'manager-form raid-create-form';
  const levelLabel = document.createElement('label');
  levelLabel.className = 'ui-field';
  levelLabel.append(document.createTextNode('RAID level'));
  const levelSelect = document.createElement('select');
  levelSelect.className = 'ui-field-control';
  for (const value of levels) levelSelect.add(new Option(value.toUpperCase(), value));
  levelSelect.value = level;
  levelLabel.append(levelSelect);
  const targetField = managerTextField('Array device', 'array_device', targetPath, {
    required: true,
    pattern: '/dev/md[0-9]{1,3}',
    maxLength: 12,
  });
  const confirmLabel = document.createElement('label');
  confirmLabel.className = 'ui-field';
  confirmLabel.append(document.createTextNode('Confirmation phrase'));
  const confirmation = document.createElement('input');
  confirmation.className = 'ui-field-control';
  confirmation.autocomplete = 'off';
  confirmLabel.append(confirmation);
  const confirmHint = document.createElement('p');
  confirmHint.className = 'hint raid-confirmation-hint';
  const create = ui.button('Create RAID array', {
    variant: 'primary',
    type: 'submit',
    icon: 'storage',
  });
  create.disabled = true;
  levelSelect.onchange = () => {
    level = levelSelect.value;
    updateSelected();
  };
  targetField.querySelector('input').oninput = (event) => {
    targetPath = event.currentTarget.value.trim();
    updateSelected();
  };
  confirmation.oninput = () => {
    create.disabled =
      !canCreate || selected.size < minimum(level) || confirmation.value !== createPhrase();
  };
  const createError = document.createElement('p');
  createError.className = 'login-error';
  createError.setAttribute('role', 'alert');
  createError.hidden = true;
  form.append(levelLabel, targetField, confirmHint, confirmLabel, createError, create);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const members = [...selected].sort().map((id) => `/dev/${id}`);
    const phrase = createPhrase();
    if (confirmation.value !== phrase || members.length < minimum(level)) return;
    if (
      !window.confirm(
        `This will initialize ${members.join(', ')} as ${level.toUpperCase()} at ${targetPath}. Existing data on those disks may be lost.`,
      )
    )
      return;
    create.disabled = true;
    createError.hidden = true;
    try {
      await pluginOperation('storage.raid', 'create_array', {
        array_device: targetPath,
        level,
        members,
        confirmation: phrase,
      });
      toast('RAID array created');
      await renderRaidWorkspace(root);
    } catch (error) {
      createError.textContent = errorMessage(
        error,
        'The privileged helper refused to create the array.',
      );
      createError.hidden = false;
      create.disabled = false;
    }
  };
  createPanel.append(createHeading, form);
  const arraysSection = document.createElement('section');
  arraysSection.className = 'plugin-inventory-section';
  const arraysTitle = document.createElement('h3');
  arraysTitle.textContent = 'Existing arrays';
  const arraysWrap = document.createElement('div');
  arraysWrap.className = 'admin-table-wrap';
  const arraysTable = document.createElement('table');
  arraysTable.className = 'admin-table';
  arraysTable.setAttribute('aria-label', 'RAID arrays');
  arraysTable.innerHTML =
    '<thead><tr><th scope="col">Array</th><th scope="col">State</th><th scope="col">Members</th><th scope="col">Health</th></tr></thead><tbody></tbody>';
  for (const array of arrays) {
    const row = arraysTable.tBodies[0].insertRow();
    row.insertCell().textContent = array.id;
    row.insertCell().textContent = array.state;
    row.insertCell().textContent = (array.members || []).join(', ');
    row.insertCell().textContent =
      array.healthy_members == null || array.expected_members == null
        ? 'Reported by system'
        : `${array.healthy_members} / ${array.expected_members} healthy`;
  }
  arraysWrap.append(arraysTable);
  arraysSection.append(arraysTitle, arraysWrap);
  if (!canCreate) {
    createPanel.append(
      ui.alert(
        'Array creation is unavailable on this platform or the privileged storage helper is not configured.',
        {
          variant: 'info',
          icon: 'info',
        },
      ),
    );
  }
  if (errors.length) {
    feedback.append(
      ui.alert(errorMessage(errors[0], 'Live disk or RAID inventory is unavailable.'), {
        variant: 'warning',
        icon: 'warning',
      }),
    );
  }
  shell.append(heading, intro, feedback, diskSection, createPanel, arraysSection);
  root.append(shell);
  updateSelected();
}
