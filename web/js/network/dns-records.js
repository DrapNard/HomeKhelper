// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { managerTextField } from '../apps/stack-membership.js';
import { ui } from '../core/ui-kit.js';
import { renderDnsWorkspace } from './dns.js';
import { pluginPages } from '../plugins/nav.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export function openDnsRecordEditor(root, existing = null) {
  root.querySelector('.dns-record-editor')?.remove();
  const editor = document.createElement('section');
  editor.className = 'ui-card dns-record-editor ui-animate-in';
  const heading = document.createElement('h3');
  heading.textContent = existing ? 'Edit DNS record' : 'New DNS record';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const nameField = managerTextField(
    'Domain name',
    'name',
    existing?.name || existing?.domain || '',
    {
      required: true,
      maxLength: 253,
      placeholder: 'home.example.test',
    },
  );
  const publicLabel = document.createElement('label');
  publicLabel.className = 'checkbox-label dns-public-toggle';
  const isPublic = document.createElement('input');
  isPublic.type = 'checkbox';
  isPublic.name = 'public';
  isPublic.checked = (existing?.scope || 'Public') === 'Public';
  publicLabel.append(isPublic, ' Publish publicly');
  const publicFields = document.createElement('div');
  publicFields.className = 'dns-record-public-fields';
  const typeLabel = document.createElement('label');
  typeLabel.className = 'ui-field';
  typeLabel.append(document.createTextNode('Record type'));
  const type = document.createElement('select');
  type.className = 'ui-field-control';
  for (const value of ['A', 'AAAA', 'CNAME', 'TXT']) type.add(new Option(value, value));
  type.value = existing?.record_type || 'A';
  typeLabel.append(type);
  publicFields.append(
    typeLabel,
    managerTextField('Address or value', 'value', existing?.value || '', {
      required: true,
      maxLength: 2048,
    }),
    managerTextField('TTL in seconds', 'ttl_seconds', existing?.ttl_seconds ?? 300, {
      required: true,
      type: 'number',
      min: '30',
      max: '86400',
    }),
  );
  const vpnFields = document.createElement('div');
  vpnFields.className = 'dns-record-vpn-fields';
  vpnFields.append(
    managerTextField(
      'VPN resolvers',
      'resolvers',
      Array.isArray(existing?.resolvers) ? existing.resolvers.join(', ') : '',
      {
        required: true,
        placeholder: '100.64.0.53, 100.64.0.54',
      },
    ),
  );
  const transportLabel = document.createElement('label');
  transportLabel.className = 'ui-field';
  transportLabel.append(document.createTextNode('VPN connection'));
  const transport = document.createElement('select');
  transport.className = 'ui-field-control';
  for (const value of ['tailnet', 'wireguard', 'openvpn']) transport.add(new Option(value, value));
  transport.value = existing?.transport || 'tailnet';
  transportLabel.append(transport);
  vpnFields.append(transportLabel);
  const toggleFields = () => {
    publicFields.hidden = !isPublic.checked;
    vpnFields.hidden = isPublic.checked;
    for (const input of publicFields.querySelectorAll('input,select'))
      input.required = isPublic.checked;
    for (const input of vpnFields.querySelectorAll('input,select'))
      input.required = !isPublic.checked;
  };
  isPublic.onchange = toggleFields;
  toggleFields();
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => editor.remove() });
  const save = ui.button(existing ? 'Save changes' : 'Create record', {
    variant: 'primary',
    type: 'submit',
  });
  actions.append(cancel, save);
  form.append(nameField, publicLabel, publicFields, vpnFields, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const name = String(fields.get('name') || '')
      .trim()
      .toLowerCase();
    const id = existing?.id || name.replace(/[^a-z0-9._-]/g, '-').slice(0, 96);
    save.disabled = true;
    feedback.hidden = true;
    try {
      const nextPlugin = isPublic.checked ? 'dns.core' : 'vpn.dns';
      if (isPublic.checked) {
        await pluginOperation('dns.core', 'upsert', {
          id,
          name,
          record_type: type.value,
          value: String(fields.get('value') || '').trim(),
          ttl_seconds: Number(fields.get('ttl_seconds')),
        });
      } else {
        const resolvers = String(fields.get('resolvers') || '')
          .split(/[\s,]+/)
          .map((value) => value.trim())
          .filter(Boolean);
        await pluginOperation('vpn.dns', 'upsert', {
          id,
          domain: name,
          resolvers,
          transport: transport.value,
        });
      }
      if (existing?.plugin && existing.plugin !== nextPlugin) {
        try {
          await pluginOperation(existing.plugin, 'remove', { id: existing.id });
        } catch (error) {
          toast(
            `Record saved, but the previous ${existing.scope} record could not be removed: ${errorMessage(error, 'Access denied.')}`,
          );
        }
      }
      editor.remove();
      await renderDnsWorkspace(root.parentElement, pluginPages());
      toast(existing ? 'DNS record updated' : 'DNS record created');
    } catch (error) {
      feedback.textContent = errorMessage(error, 'DNS record could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  editor.append(heading, form);
  root.prepend(editor);
  editor.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
