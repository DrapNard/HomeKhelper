#!/usr/bin/env node
// Exercise accessible media controls, playback failure fallback, and preview URL cleanup.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function renderManagedMediaPreview(');
const end = source.indexOf('\nasync function renderFileBrowser(', start);
assert.ok(start >= 0 && end > start, 'managed media preview renderer exists');

class ElementFixture {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = {};
    this.listeners = new Map();
    this.open = false;
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  addEventListener(name, callback, options = {}) {
    const listeners = this.listeners.get(name) || [];
    listeners.push({ callback, once: options.once === true });
    this.listeners.set(name, listeners);
  }

  dispatch(name) {
    const listeners = this.listeners.get(name) || [];
    for (const listener of [...listeners]) listener.callback();
    this.listeners.set(
      name,
      listeners.filter((listener) => !listener.once),
    );
  }

  showModal() {
    this.open = true;
  }

  close() {
    this.open = false;
    this.dispatch('close');
  }
}

const revoked = [];
const context = vm.createContext({
  document: { createElement: (tagName) => new ElementFixture(tagName) },
  URL: {
    createObjectURL: () => 'blob:preview-fixture',
    revokeObjectURL: (url) => revoked.push(url),
  },
  readManagedMediaBlob: async () => ({ size: 12 }),
  displayBytes: (size) => `${size} B`,
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  `${source.slice(start, end)}\nthis.renderPreview = renderManagedMediaPreview`,
  context,
);

for (const kind of ['audio', 'video', 'image']) {
  const editor = new ElementFixture('dialog');
  await context.renderPreview(editor, 'family/clip', 'family clip.mp4', {
    kind,
    mime: `${kind}/fixture`,
  });

  const status = editor.children[1];
  const surface = editor.children[2];
  const media = surface.children[0];
  assert.equal(status.attributes.role, 'status');
  assert.equal(status.attributes['aria-live'], 'polite');
  assert.equal(
    media.attributes['aria-label'],
    `${kind[0].toUpperCase()}${kind.slice(1)} preview for family clip.mp4`,
  );
  assert.equal(media.attributes['aria-describedby'], status.id);
  if (kind === 'image') assert.equal(media.alt, 'family clip.mp4');

  media.dispatch('error');
  assert.match(status.textContent, /Download the original file/);
  assert.equal(surface.children.length, 2);
  assert.equal(surface.children[1].textContent, 'Download original file');
  assert.equal(surface.children[1].download, 'family clip.mp4');

  editor.close();
  assert.equal(revoked.at(-1), 'blob:preview-fixture');
}

console.log('Accessible media playback, failure fallback, and cleanup passed');
