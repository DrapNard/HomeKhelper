#!/usr/bin/env node
// Exercise the allowlisted plugin component result path with a DOM-shaped local fixture.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const slice = (startNeedle, endNeedle) => {
  const start = source.indexOf(startNeedle);
  const end = source.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `source includes ${startNeedle}`);
  return source.slice(start, end);
};

class ElementFixture {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.classList = { add() {}, remove() {}, toggle() {} };
    this.disabled = false;
    this.value = '';
    this.checked = false;
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.children = nodes;
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  focus() {
    this.focused = true;
  }
}

const operationCalls = [];
let rejectOperation = false;
const context = vm.createContext({
  document: { createElement: (tagName) => new ElementFixture(tagName) },
  simpleOperationExample: (value) =>
    value && typeof value === 'object' && !Array.isArray(value) &&
    Object.values(value).every((item) => item === null || ['string', 'number', 'boolean'].includes(typeof item)),
  humanizeField: (value) => value.replaceAll('_', ' '),
  errorMessage: (error, fallback) => error?.message || fallback,
  pluginOperation: async (...call) => {
    operationCalls.push(call);
    if (rejectOperation) throw new Error('Provider denied the request.');
    return {
      component_tree: {
        type: 'table',
        columns: ['State'],
        rows: [['<script>kept as text</script>']],
      },
    };
  },
});

const helpers = slice('function simpleOperationExample(', 'function sanitizePluginComponentTree(');
const sanitizer = slice('function sanitizePluginComponentTree(', 'function renderPluginComponentTree(');
const renderer = slice('function renderPluginComponentTree(', 'function appendOperationResult(');
const resultAppender = slice('function appendOperationResult(', 'function renderCleanOperationEditor(');
vm.runInContext(`${helpers}\n${sanitizer}\n${renderer}\n${resultAppender}`, context);

const untrustedText = '<img src=x onerror=alert(1)>';
const tree = context.renderPluginComponentTree(
  {
    type: 'stack',
    children: [
      { type: 'text', text: untrustedText, html: true },
      {
        type: 'button',
        label: 'Refresh status',
        operation: 'refresh_status',
        input: { scope: 'summary' },
        onclick: 'alert(1)',
      },
    ],
  },
  'fixture.health',
);
assert.equal(tree.children[0].textContent, untrustedText);
assert.equal(tree.children[0].tagName, 'P');
assert.equal('innerHTML' in tree.children[0], false);
const actionHost = tree.children[1];
const button = actionHost.children[0];
const feedback = actionHost.children[1];
assert.equal(button.textContent, 'Refresh status');
assert.equal(feedback.attributes.role, 'status');
assert.equal(feedback.attributes['aria-live'], 'polite');
await button.onclick();
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls[0])), [
  'fixture.health',
  'refresh_status',
  { scope: 'summary' },
]);
assert.equal(feedback.children[0].tagName, 'TABLE');
assert.equal(feedback.children[0].children[0].children[0].children[0].textContent, 'State');
assert.equal(feedback.children[0].children[0].children[0].children[0].scope, 'col');
assert.equal(
  feedback.children[0].children[1].children[0].children[0].textContent,
  '<script>kept as text</script>',
);
assert.equal(button.disabled, false);

const failedTree = context.renderPluginComponentTree(
  { type: 'button', label: 'Run check', operation: 'fail_check', input: {} },
  'fixture.health',
);
rejectOperation = true;
await failedTree.children[0].onclick();
assert.equal(failedTree.children[1].attributes.role, 'status');
assert.equal(failedTree.children[1].textContent, 'Provider denied the request.');
assert.equal(failedTree.children[0].disabled, false);

const malformedTarget = new ElementFixture('div');
context.appendOperationResult(
  malformedTarget,
  { component_tree: { type: 'raw_html', html: '<script>bad()</script>' } },
  'fixture.health',
);
assert.equal(
  malformedTarget.textContent,
  'Plugin UI component type is not supported.',
);
assert.equal(malformedTarget.children.length, 0);

const progress = context.renderPluginComponentTree(
  { type: 'progress', label: 'Storage scan', value: 5, max: 10 },
  'fixture.health',
);
assert.equal(progress.children[1].attributes['aria-label'], 'Storage scan');

const form = context.renderPluginComponentTree(
  {
    type: 'form',
    title: 'Check storage',
    operation: 'check_storage',
    submit_label: 'Run check',
    fields: [{ name: 'volume', label: 'Volume', type: 'text', value: 'main' }],
  },
  'fixture.health',
);
assert.equal(form.children[1].tagName, 'LABEL');
assert.equal(form.children[1].children[0].tagName, 'INPUT');
const formFeedback = form.children.at(-1).children[1];
assert.equal(formFeedback.attributes.role, 'status');
assert.equal(formFeedback.attributes['aria-live'], 'polite');

console.log('Plugin component tree result, safety, and announcement checks passed');
