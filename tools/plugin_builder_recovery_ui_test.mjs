#!/usr/bin/env node
// Verify failed plugin builder jobs can be retried from persisted server job metadata.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function retryPluginGenerationJob(');
const end = source.indexOf('\nfunction watchGenerationJobStatus(', start);
assert.ok(start >= 0 && end > start, 'plugin generation recovery helper exists');

const calls = [];
const remembered = [];
const toasts = [];
let generatedId = 0;
let refreshCount = 0;
const context = vm.createContext({
  crypto: { randomUUID: () => `fresh-job-${++generatedId}` },
  json: async (path, options) => {
    calls.push({ path, options });
    return { id: 'response-job', state: 'building' };
  },
  rememberPendingPluginInstall: (job) => remembered.push(job),
  refreshGenerationJobsAfterSubmission: async () => {
    refreshCount += 1;
    return true;
  },
  handlePluginSubmissionFailure: async () => assert.fail('unexpected retry failure'),
  toast: (message) => toasts.push(message),
});
vm.runInContext(`${source.slice(start, end)}\nthis.retryJob = retryPluginGenerationJob;`, context);

const button = { disabled: false };
const root = {};
await context.retryJob(
  root,
  {
    id: 'persisted-install-job',
    plugin_id: 'example.notify',
    plugin_operation: 'install',
    version_requirement: '^1.2.0',
    state: 'failed',
    message: 'Trusted builder request failed. Retry this job or inspect server logs.',
  },
  button,
);
assert.equal(calls[0].path, '/api/v1/generations/plugins/install');
assert.equal(JSON.parse(calls[0].options.body).job_id, 'persisted-install-job');
assert.equal(JSON.parse(calls[0].options.body).version_requirement, '^1.2.0');
assert.equal(remembered[0].id, 'persisted-install-job');
assert.equal(button.disabled, true, 'successful retry remains disabled until rerender');

button.disabled = false;
await context.retryJob(
  root,
  {
    id: 'stale-remove-job',
    plugin_id: 'example.old',
    plugin_operation: 'remove',
    state: 'failed',
    message: 'Plugin removal job is bound to a stale base generation; create a new job.',
  },
  button,
);
assert.equal(calls[1].path, '/api/v1/generations/plugins/remove');
assert.deepEqual(JSON.parse(calls[1].options.body), {
  job_id: 'fresh-job-1',
  plugin_id: 'example.old',
  confirmation: 'REMOVE PLUGIN example.old',
});
assert.equal(remembered[1].id, 'fresh-job-1');
assert.equal(remembered[1].operation, 'remove');
assert.equal(refreshCount, 2, 'the job list refreshes after each accepted retry');
assert.equal(toasts.length, 2);

const renderStart = source.indexOf('function renderGenerationJobs(');
const renderEnd = source.indexOf('\nfunction settingsLaunchButton(', renderStart);
assert.ok(renderStart >= 0 && renderEnd > renderStart, 'generation jobs renderer exists');
const serverOnlyRecovery = [];
class TestElement {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.className = '';
    this.textContent = '';
    this.attributes = new Map();
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes.set(name, value);
  }
}
const serverOnlyContext = vm.createContext({
  document: {
    createElement: (tagName) => new TestElement(tagName),
    createTextNode: (text) => ({ textContent: text }),
  },
  ui: { emptyState: () => new TestElement('empty-state') },
  renderPluginBuilderInstall: () => {},
  pendingPluginInstallJobs: () => [],
  isTerminalGenerationJob: (job) => ['completed', 'failed'].includes(job?.state),
  isActiveGenerationJob: (job) => ['building', 'installing'].includes(job?.state),
  watchPluginInstallStatus: (_root, notice, jobId) => serverOnlyRecovery.push({ notice, jobId }),
  watchGenerationJobStatus: () => assert.fail('plugin jobs must use plugin status polling'),
  settingsLaunchButton: (label) => {
    const button = new TestElement('button');
    button.textContent = label;
    return button;
  },
});
vm.runInContext(
  `${source.slice(renderStart, renderEnd)}\nthis.renderJobs = renderGenerationJobs;`,
  serverOnlyContext,
);
const serverOnlyRoot = new TestElement('root');
serverOnlyContext.renderJobs(serverOnlyRoot, [
  {
    id: 'server-only-job',
    plugin_id: 'example.notify',
    plugin_operation: 'install',
    state: 'building',
    activate: true,
  },
], { includeCoreRelease: false });
assert.equal(
  serverOnlyRecovery.length,
  1,
  'active server jobs resume polling without browser storage',
);
assert.equal(serverOnlyRecovery[0].jobId, 'server-only-job');
assert.match(serverOnlyRecovery[0].notice.textContent, /Plugin install is building/);

console.log('Plugin builder recovery UI checks passed.');
