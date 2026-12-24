#!/usr/bin/env node
// Keep the administrator's update path explicit: prepare/stage first, then start installation.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('function renderCoreReleaseRefresh(');
const end = source.indexOf('\nfunction renderGenerationJobs(', start);
assert.ok(start >= 0 && end > start, 'core release UI renderer exists');
assert.match(source, /job\.state === 'staged' && job\.plugin_operation == null/);
assert.match(source, /Core update \$\{job\.core_release_tag\}/);

class TestElement {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.disabled = false;
    this.checked = false;
    this.hidden = false;
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes.set(name, value); }
  removeAttribute(name) { this.attributes.delete(name); }
  focus() { this.focused = true; }
}

function makeContext({ administrator, json }) {
  const context = vm.createContext({
    currentSubject: administrator ? { roles: ['administrator'] } : { roles: ['user'] },
    document: {
      createElement: (tagName) => new TestElement(tagName),
      createTextNode: (text) => ({ textContent: text }),
    },
    ui: {
      button: (label, options = {}) => {
        const button = new TestElement('button');
        button.textContent = label;
        button.onclick = options.onClick;
        return button;
      },
    },
    window: { confirm: () => true },
    json,
    errorMessage: (error, fallback) => error?.message || fallback,
  });
  vm.runInContext(`${source.slice(start, end)}\nthis.render = renderCoreReleaseRefresh;`, context);
  return context;
}

const calls = [];
const context = makeContext({
  administrator: true,
  json: async (path, options = {}) => {
    if (path === '/api/v1/generations/core-release/available') {
      return { releases: [], current_version: 'v1.0.0', target: 'linux-x86_64', checked_at_unix: 0 };
    }
    calls.push({ path, options });
    if (path === '/api/v1/generations/core-release/refresh') return { tag: 'v1.2.3', target: 'linux-x86_64' };
    if (path === '/api/v1/generations/jobs') return { id: 'job-123' };
    if (path === '/api/v1/generations/core-release/prepare') {
      return { tag: 'v1.2.3', job: { id: 'job-123', generation_id: 'generation-123', state: 'staged' } };
    }
    if (path === '/api/v1/generations/jobs/job-123/start') return { state: 'installing' };
    throw new Error(`unexpected API call ${path}`);
  },
});
const root = new TestElement('root');
context.render(root);
assert.equal(root.children.length, 1, 'administrator sees the update card');
const section = root.children[0];
assert.match(section.children[1].textContent, /root-pinned SHA-256 snapshot/);
assert.match(section.children[1].textContent, /separate action/);
const form = section.children[2];
const input = form.children[0].children[0];
const activate = form.children[3].children[0];
const button = form.children[4];
const status = section.children[3];
input.value = 'v1.2.3';
activate.checked = false;
await form.onsubmit({ preventDefault() {} });
assert.equal(calls.length, 3, 'flow verifies GitHub digest, creates a job, then stages the candidate');
assert.equal(calls[0].path, '/api/v1/generations/core-release/refresh');
assert.deepEqual(JSON.parse(calls[0].options.body), { tag: 'v1.2.3' });
assert.equal(calls[1].path, '/api/v1/generations/jobs');
assert.deepEqual(JSON.parse(calls[1].options.body), { activate: false });
assert.equal(calls[2].path, '/api/v1/generations/core-release/prepare');
assert.deepEqual(JSON.parse(calls[2].options.body), { job_id: 'job-123', tag: 'v1.2.3' });
assert.match(status.textContent, /not been installed or activated/);
assert.equal(section.children.length, 5, 'staging reveals a separate install control');
const install = section.children[4];
await install.onclick();
assert.equal(calls[3].path, '/api/v1/generations/jobs/job-123/start');
assert.match(status.textContent, /deployment is installing/);
assert.equal(activate.checked, false, 'activation intent is explicitly user-selectable');
assert.equal(button.disabled, false);

const invalidRoot = new TestElement('root');
makeContext({ administrator: true, json: async () => assert.fail('invalid tag must not call API') }).render(invalidRoot);
const invalidForm = invalidRoot.children[0].children[2];
invalidForm.children[0].children[0].value = 'https://attacker.invalid';
await invalidForm.onsubmit({ preventDefault() {} });
assert.match(invalidRoot.children[0].children[3].textContent, /semantic-version tag/);

const memberRoot = new TestElement('root');
makeContext({ administrator: false, json: async () => assert.fail('member must not fetch') }).render(memberRoot);
assert.equal(memberRoot.children.length, 0, 'non-admin users do not see release controls');

const errorRoot = new TestElement('root');
makeContext({
  administrator: true,
  json: async (path) => {
    if (path === '/api/v1/generations/core-release/available') {
      return { releases: [], current_version: 'v1.0.0', target: 'linux-x86_64', checked_at_unix: 0 };
    }
    if (path === '/api/v1/generations/jobs') return { id: 'job-failed' };
    throw new Error('pinned GitHub release unavailable.');
  },
}).render(errorRoot);
const errorSection = errorRoot.children[0];
const errorForm = errorSection.children[2];
errorForm.children[0].children[0].value = 'v1.2.3';
await errorForm.onsubmit({ preventDefault() {} });
assert.match(errorSection.children[3].className, /ui-alert--danger/);
assert.match(errorSection.children[3].textContent, /release unavailable/);

console.log('Core release update UI checks passed.');
