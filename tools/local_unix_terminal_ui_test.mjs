import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = readWebSource();
const terminalBackend = await readFile(
  new URL('../crates/homekhelper-daemon/src/ssh_terminal.rs', import.meta.url),
  'utf8',
);
const start = source.indexOf('async function renderSshTerminalWorkspace(root) {');
const end = source.indexOf('\nasync function renderManagementSection(section, root) {', start);
assert.ok(start >= 0 && end > start, 'local Unix terminal workspace exists');
const workspace = source.slice(start, end);
assert.ok(source.includes("['terminal', 'terminal', 'Terminal']"));
assert.ok(source.includes("if (id === 'terminal')"));
assert.ok(source.includes("if (id === 'terminal') return state.sshTerminalPermission"));
assert.ok(workspace.includes("json('/api/v1/ssh/local/session')"));
assert.ok(workspace.includes("'/api/v1/ssh/local/terminal'"));
assert.ok(workspace.includes('matching Unix account'));
assert.ok(workspace.includes('await openSession()'));
assert.ok(!workspace.includes('Open session'));
assert.ok(!workspace.includes('password in the terminal'));
assert.ok(!workspace.includes('private_key'));
assert.ok(!workspace.includes('Add host'));
assert.ok(!source.includes("{ id: 'ssh-terminal', title: 'Unix terminal'"));
assert.ok(terminalBackend.includes('PasswordAuthentication=no'));
assert.ok(terminalBackend.includes('PreferredAuthentications=publickey'));
assert.ok(terminalBackend.includes('SetUnixSshPublicKey'));
console.log('Terminal is a permission-gated sidebar action that connects directly with the managed key.');
