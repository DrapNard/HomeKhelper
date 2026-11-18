#!/usr/bin/env node
// Verify that the ACL quick-access controls have useful names for keyboard/screen-reader users.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const start = source.indexOf('function renderQuickAccess(');
const end = source.indexOf('\n}\n', start) + 2;
assert.ok(start >= 0 && end > start, 'ACL quick access renderer exists');

class ElementStub {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.className = '';
    this.textContent = '';
    this._value = '';
  }

  append(...nodes) {
    this.children.push(...nodes);
  }

  setAttribute(name, value) {
    this.attributes.set(name, value);
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  get options() {
    return this.children.filter((child) => child.tagName === 'option');
  }

  get value() {
    return this._value || this.options[0]?.value || '';
  }

  set value(value) {
    this._value = value;
  }
}

const context = vm.createContext({
  document: {
    createElement: (tagName) => new ElementStub(tagName),
    createTextNode: (text) => ({ textContent: text }),
  },
  accessSubjects: () => [{ kind: 'group', value: 'family', label: 'Group · Family' }],
  installedApps: [
    { id: 'jellyfin', name: 'Jellyfin' },
    { id: 'immich', name: 'Immich' },
  ],
  installedNetworkProviders: () => [],
  openRuleDialog() {},
});
vm.runInContext(`${source.slice(start, end)}\nthis.render = renderQuickAccess`, context);

const section = context.render();
const find = (node, predicate) => {
  if (predicate(node)) return node;
  for (const child of node.children || []) {
    const result = find(child, predicate);
    if (result) return result;
  }
  return null;
};
const appCard = find(section, (node) => node.className === 'access-card');
assert.ok(appCard, 'an Apps quick-access card is available');
const resource = appCard.children.find((child) => child.tagName === 'select');
const controls = appCard.children.find((child) => child.className === 'access-card-controls');
const [allow, deny] = controls.children;

assert.equal(resource.getAttribute('aria-label'), 'Choose a Apps resource');
assert.equal(allow.getAttribute('aria-label'), 'Allow Jellyfin for the selected subject');
assert.equal(deny.getAttribute('aria-label'), 'Deny Jellyfin for the selected subject');

resource.value = resource.options[1].value;
resource.onchange();
assert.equal(allow.getAttribute('aria-label'), 'Allow Immich for the selected subject');
assert.equal(deny.getAttribute('aria-label'), 'Deny Immich for the selected subject');

console.log('ACL quick-access accessible names passed.');
