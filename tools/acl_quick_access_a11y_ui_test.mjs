#!/usr/bin/env node
// Verify that the ACL quick-access controls have useful names for keyboard/screen-reader users.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const subjectsStart = source.indexOf('function accessSubjects()');
const subjectsEnd = source.indexOf('\n}\n', subjectsStart) + 2;
const idStart = source.indexOf('function quickAccessRuleId(');
const idEnd = source.indexOf('\n}\n', idStart) + 2;
const start = source.indexOf('function renderQuickAccess(');
const end = source.indexOf('\n}\n', start) + 2;
assert.ok(subjectsStart >= 0 && subjectsEnd > subjectsStart, 'ACL subjects are discoverable');
assert.ok(idStart >= 0 && idEnd > idStart, 'quick-access ACL ID helper exists');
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

const openedRules = [];
const longGroup = 'g'.repeat(96);
const longAppId = 'a'.repeat(96);
const context = vm.createContext({
  document: {
    createElement: (tagName) => new ElementStub(tagName),
    createTextNode: (text) => ({ textContent: text }),
  },
  serverGroups: [
    { name: 'family', display_name: 'Family' },
    { name: longGroup, display_name: 'Long group' },
  ],
  serverUsers: [
    { username: 'casey', display_name: 'Casey', groups: ['oidc:authentik:family'] },
    { username: 'sam', display_name: 'Sam', groups: ['oidc:authentik:family'] },
  ],
  installedApps: [
    { id: 'jellyfin', name: 'Jellyfin' },
    { id: 'immich', name: 'Immich' },
    { id: longAppId, name: 'Long app identifier' },
  ],
  installedNetworkProviders: () => [],
  openRuleDialog: (rule) => openedRules.push(rule),
});
vm.runInContext(
  `${source.slice(subjectsStart, subjectsEnd)}\n${source.slice(idStart, idEnd)}\n${source.slice(start, end)}\nthis.subjects = accessSubjects;\nthis.render = renderQuickAccess`,
  context,
);

const subjects = context.subjects();
assert.equal(
  subjects.filter((subject) => subject.value === 'oidc:authentik:family').length,
  1,
  'verified external groups are deduplicated across users',
);
assert.equal(
  subjects.find((subject) => subject.value === 'oidc:authentik:family').label,
  'External group · oidc:authentik:family',
);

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
const subject = section.children.find((node) => node.className === 'access-subject-row')
  .children[1];

assert.equal(resource.getAttribute('aria-label'), 'Choose a Apps resource');
assert.equal(allow.getAttribute('aria-label'), 'Allow Jellyfin for the selected subject');
assert.equal(deny.getAttribute('aria-label'), 'Deny Jellyfin for the selected subject');

resource.value = resource.options[1].value;
resource.onchange();
assert.equal(allow.getAttribute('aria-label'), 'Allow Immich for the selected subject');
assert.equal(deny.getAttribute('aria-label'), 'Deny Immich for the selected subject');

subject.value = 'group:oidc:authentik:family';
allow.onclick();
assert.equal(openedRules.length, 1);
assert.equal(openedRules[0].subjectKind, 'group');
assert.equal(openedRules[0].subjectValue, 'oidc:authentik:family');
assert.equal(openedRules[0].resource, 'app:immich');

resource.value = resource.options[2].value;
resource.onchange();
subject.value = `group:${longGroup}`;
allow.onclick();
deny.onclick();
assert.equal(openedRules.length, 3);
assert.equal(openedRules[1].effect, 'allow');
assert.equal(openedRules[2].effect, 'deny');
assert.notEqual(openedRules[1].id, openedRules[2].id, 'long allow and deny IDs remain distinct');
assert.ok(openedRules[1].id.length <= 128, 'long allow ID remains within the API limit');
assert.ok(openedRules[2].id.length <= 128, 'long deny ID remains within the API limit');
allow.onclick();
assert.equal(openedRules[3].id, openedRules[1].id, 'long IDs remain stable between clicks');

console.log('ACL quick-access accessible names, OIDC group selection, and long rule IDs passed.');
