#!/usr/bin/env node
// Verify failed plugin builder jobs can be retried from persisted server job metadata.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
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

console.log('Plugin builder recovery UI checks passed.');
