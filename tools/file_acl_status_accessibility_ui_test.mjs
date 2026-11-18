#!/usr/bin/env node
// Exercise file Properties ACL loading/error announcements without a server or filesystem.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const start = source.indexOf('async function openFileProperties(');
const end = source.indexOf('\n}\n', start) + 2;
assert.ok(start >= 0 && end > start, 'file Properties ACL renderer exists');

class ElementStub {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = {};
    this.textContent = '';
    this.className = '';
    this.disabled = false;
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = [...children];
  }
  setAttribute(name, value) {
    this.attributes[name] = value;
  }
  focus() {
    this.focused = true;
  }
}

async function openProperties(rulesOrError) {
  const dialog = { showModal() {}, close() {} };
  const title = new ElementStub('h2');
  const path = new ElementStub('p');
  const root = new ElementStub('section');
  const openedRuleDialogs = [];
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        return {
          '#file-properties-dialog': dialog,
          '#file-properties-title': title,
          '#file-properties-path': path,
          '#file-properties-rules': root,
        }[selector];
      },
      createElement: (tagName) => new ElementStub(tagName),
    },
    crypto: { randomUUID: () => '00000000-0000-4000-8000-000000000000' },
    json: async () => {
      if (rulesOrError instanceof Error) throw rulesOrError;
      return rulesOrError;
    },
    filePolicyRuleApplies: () => true,
    displayBytes: () => '4 KiB',
    errorMessage: (error, fallback) => error.message || fallback,
    openRuleDialog: (rule) => openedRuleDialogs.push(rule),
  });
  vm.runInContext(`${source.slice(start, end)}\nthis.open = openFileProperties`, context);
  await context.open('photos/family.jpg', {
    name: 'family.jpg',
    directory: false,
    bytes: 4096,
    modified_unix: 1,
  });
  return { root, openedRuleDialogs };
}

const empty = await openProperties([]);
const emptyStatus = empty.root.children[0];
assert.equal(emptyStatus.attributes.role, 'status');
assert.equal(emptyStatus.attributes['aria-live'], 'polite');
assert.match(emptyStatus.textContent, /No exact or inherited/);
const addRule = empty.root.children.find((child) => child.textContent === 'Add permission rule');
assert.ok(addRule, 'the accessible empty state still offers the Add permission rule action');
addRule.onclick();
assert.equal(empty.openedRuleDialogs[0].resource, 'file:/photos/family.jpg');

const denied = await openProperties(
  Object.assign(new Error('Permission rules are available to administrators only.'), {
    status: 403,
  }),
);
const denial = denied.root.children[0];
assert.equal(denial.attributes.role, 'alert');
assert.equal(denial.attributes['aria-live'], 'assertive');
assert.equal(denial.tabIndex, -1);
assert.equal(denial.focused, true);
assert.match(denial.textContent, /only administrators/);

console.log('File ACL Properties status accessibility passed.');
