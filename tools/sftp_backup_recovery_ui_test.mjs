#!/usr/bin/env node
// Exercise the SFTP staging recovery UI with an in-memory fake provider.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const start = source.indexOf('async function renderSftpBackupsManager(');
assert.ok(start >= 0, 'SFTP backup manager exists');
const open = source.indexOf('{', start);
let depth = 0;
let end = -1;
for (let index = open; index < source.length; index += 1) {
  if (source[index] === '{') depth += 1;
  if (source[index] === '}') depth -= 1;
  if (depth === 0) {
    end = index + 1;
    break;
  }
}
assert.ok(end > start, 'SFTP backup manager source is complete');

class Element {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.attributes = new Map();
    this.hidden = false;
    this.disabled = false;
    this.textContent = '';
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = [...children];
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
}

function descendants(node) {
  if (!(node instanceof Element)) return [];
  return [node, ...node.children.flatMap((child) => descendants(child))];
}

const calls = [];
let stagingPending = true;
let failRecoveryOnce = true;
let promptPhrase = null;
const context = vm.createContext({
  document: {
    createElement: (tag) => new Element(tag),
    createTextNode: (value) => value,
  },
  window: { prompt: () => promptPhrase },
  ui: {
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.onclick = options.onClick;
      button.type = options.type || 'button';
      return button;
    },
    card(children = [], options = {}) {
      const card = new Element('article');
      card.className = options.className || '';
      card.append(...children);
      return card;
    },
    emptyState(title, description) {
      const state = new Element('div');
      state.textContent = `${title} ${description}`;
      return state;
    },
    alert(message) {
      const alert = new Element('p');
      alert.textContent = String(message);
      return alert;
    },
  },
  pluginOperation: async (plugin, operation, input) => {
    calls.push({ plugin, operation, input });
    if (operation === 'list') {
      return [
        {
          id: 'offsite',
          name: 'Offsite',
          host: 'backup.invalid',
          port: 22,
          username: 'backup',
          remote_path: '/home/backups',
          enabled: true,
        },
      ];
    }
    if (operation === 'staging_status') {
      return stagingPending
        ? [
            {
              plan_id: 'offsite',
              version_id: 'version-1730000000-abc123',
              entry_count: 2,
              status: 'recovery_pending',
            },
          ]
        : [];
    }
    if (operation === 'recover_staging') {
      if (failRecoveryOnce) {
        failRecoveryOnce = false;
        throw new Error('SFTP server is temporarily unavailable');
      }
      stagingPending = false;
      return { recovered: true, version_id: input.version_id };
    }
    throw new Error(`unexpected operation ${plugin}.${operation}`);
  },
  errorMessage: (error) => error.message,
  renderUnifiedBackupRestoreWorkspace: async () => {},
  toast: () => {},
});
vm.runInContext(`${source.slice(start, end)}\nthis.render = renderSftpBackupsManager;`, context);

const root = new Element('main');
await context.render(root);
const recoveryButton = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Interrupted transfers',
);
assert.ok(recoveryButton, 'each SFTP plan exposes interrupted-transfer recovery');
await recoveryButton.onclick();
assert.ok(
  calls.some((call) => call.operation === 'staging_status' && call.input.id === 'offsite'),
  'recovery loads path-free status for the selected SFTP plan',
);
assert.ok(
  descendants(root).some((element) => element.textContent.includes('2 staged item(s)')),
  'pending transfer details are presented to the user',
);

const recover = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Clean up partial transfer',
);
assert.ok(recover, 'pending staging exposes a cleanup action');
promptPhrase = 'recover-sftp-staging:version-1730000000-abc123';
await recover.onclick();
assert.equal(recover.disabled, false, 'failed cleanup remains retryable');
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('SFTP server is temporarily unavailable'),
  ),
  'a failed cleanup reports the provider error without hiding the attempt',
);
await recover.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.operation === 'recover_staging' &&
      call.input.confirmation === promptPhrase &&
      call.input.id === 'offsite' &&
      call.input.version_id === 'version-1730000000-abc123',
  ),
  'cleanup sends the exact typed confirmation and plan/version identity',
);
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('No interrupted transfer needs recovery'),
  ),
  'cleanup refreshes the status and reports that no staging remains',
);

console.log('SFTP backup staging recovery UI checks passed');
