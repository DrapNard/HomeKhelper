#!/usr/bin/env node
// Check the editable managed-files path bar with a small DOM stub.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const start = app.indexOf('function fileBreadcrumb(');
assert.ok(start >= 0, 'managed file breadcrumb renderer exists');
const bodyStart = app.indexOf('{', start);
let depth = 0;
let end = -1;
for (let index = bodyStart; index < app.length; index += 1) {
  if (app[index] === '{') depth += 1;
  if (app[index] === '}') depth -= 1;
  if (depth === 0) {
    end = index + 1;
    break;
  }
}
assert.ok(end > start, 'managed file breadcrumb renderer is complete');

class ElementStub {
  constructor(tagName = 'div') {
    this.tagName = tagName;
    this.children = [];
    this.attributes = {};
    this.classList = { add: (...names) => names.forEach((name) => this.classes.add(name)) };
    this.classes = new Set();
  }
  append(...children) {
    this.children.push(...children);
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  focus() {
    this.focused = true;
  }
  select() {}
}

const renderedPaths = [];
const errors = [];
const notices = [];
const context = vm.createContext({
  document: { createElement: (tag) => new ElementStub(tag) },
  ui: {
    button(label, options = {}) {
      const button = new ElementStub('button');
      button.textContent = label;
      button.onclick = options.onClick;
      return button;
    },
  },
  filePath: (parent, name) => (parent ? `${parent}/${name}` : name),
  fileBrowserPath: 'documents/old',
  renderFileBrowser: async () => renderedPaths.push(context.fileBrowserPath),
  renderPluginError: (_root, error) => errors.push(error),
  toast: (message) => notices.push(message),
});
vm.runInContext(`${app.slice(start, end)}\nthis.fileBreadcrumb = fileBreadcrumb;`, context);

const nav = context.fileBreadcrumb({}, 'documents/old');
const input = nav.children.find((child) => child.tagName === 'input');
const go = nav.children.find((child) => child.textContent === 'Go');
assert.ok(input, 'the current path remains editable');
assert.ok(go, 'touch users get an explicit path navigation button');
assert.equal(go.attributes['aria-label'], 'Open managed folder path');
assert.ok(go.classes.has('file-path-go'), 'the Go control receives its touch-target styling');

input.value = '/media/new/';
go.onclick();
assert.equal(context.fileBrowserPath, 'media/new', 'Go trims leading and trailing slashes');
await Promise.resolve();
assert.deepEqual(renderedPaths, ['media/new'], 'Go refreshes the explorer at the entered path');

input.value = '../outside';
let prevented = false;
input.onkeydown({ key: 'Enter', preventDefault() { prevented = true; } });
assert.equal(prevented, true, 'Enter applies the same path action without form side effects');
assert.equal(context.fileBrowserPath, 'media/new', 'parent traversal does not change the path');
assert.equal(input.attributes['aria-invalid'], 'true', 'invalid paths are identified on the input');
assert.equal(input.focused, true, 'the invalid path remains focused for correction');
assert.match(notices[0], /Parent-directory paths are not allowed/);
assert.deepEqual(errors, [], 'valid navigation does not report a rendering error');

const css = readFileSync(new URL('../web/style.css', import.meta.url), 'utf8');
const goStyle = css.slice(css.indexOf('.file-pathbar .file-path-go {'));
assert.match(goStyle, /min-height:\s*44px/);

console.log('Managed file path bar touch and keyboard behavior passed.');
