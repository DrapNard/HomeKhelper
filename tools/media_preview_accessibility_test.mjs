#!/usr/bin/env node
// Exercise media descriptor detection, chunked blob/CSV reads, accessible media/PDF/CSV previews,
// playback failure fallback, and preview URL cleanup.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import vm from 'node:vm';

const source = readWebSource();
const previewStart = source.indexOf('function parseCsvPreview(');
const previewEnd = source.indexOf('\nasync function renderFileBrowser(', previewStart);
assert.ok(previewStart >= 0 && previewEnd > previewStart, 'managed preview helpers exist');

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

const fixtures = {
  'media/photo.png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  'media/song.mp3': Buffer.from('ID3-audio-fixture'),
  'media/clip.mp4': Buffer.from('ftyp-video-fixture'),
  'media/doc.pdf': Buffer.from('%PDF-1.7\nfixture-document'),
  'media/bad.pdf': Buffer.from('NOTPDF-fixture'),
  'sheets/budget.csv': Buffer.from('Category,Amount\nGroceries,42.50\nRent,1200.00\n'),
};

const chunkLog = [];
const revoked = [];
const context = vm.createContext({
  atob,
  Uint8Array,
  Blob,
  TextDecoder,
  document: { createElement: (tagName) => new ElementFixture(tagName) },
  ui: {
    button(label, options = {}) {
      const button = new ElementFixture('button');
      button.textContent = label;
      button.onclick = options.onClick;
      return button;
    },
  },
  URL: {
    createObjectURL: () => 'blob:preview-fixture',
    revokeObjectURL: (url) => revoked.push(url),
  },
  fileOperation: async (operation, input) => {
    assert.equal(operation, 'read_chunk');
    chunkLog.push({ path: input.path, offset: input.offset, limit: input.limit });
    const bytes = fixtures[input.path];
    assert.ok(bytes, `unexpected fixture path: ${input.path}`);
    const slice = bytes.subarray(input.offset, input.offset + Math.min(input.limit, 8));
    return {
      base64: Buffer.from(slice).toString('base64'),
      size: bytes.length,
      next_offset: input.offset + slice.length,
    };
  },
  displayBytes: (size) => `${size} B`,
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  `${source.slice(previewStart, previewEnd)}
this.managedMediaDescriptor = managedMediaDescriptor;
this.readManagedMediaBlob = readManagedMediaBlob;
this.renderPreview = renderManagedMediaPreview;
this.renderCsvPreview = renderManagedCsvPreview;`,
  context,
);

assert.deepEqual(
  JSON.parse(JSON.stringify(context.managedMediaDescriptor('photo.PNG'))),
  { kind: 'image', mime: 'image/png' },
);
assert.deepEqual(
  JSON.parse(JSON.stringify(context.managedMediaDescriptor('song.mp3'))),
  { kind: 'audio', mime: 'audio/mpeg' },
);
assert.deepEqual(
  JSON.parse(JSON.stringify(context.managedMediaDescriptor('clip.webm'))),
  { kind: 'video', mime: 'video/webm' },
);
assert.deepEqual(
  JSON.parse(JSON.stringify(context.managedMediaDescriptor('doc.pdf'))),
  { kind: 'pdf', mime: 'application/pdf' },
);
assert.equal(context.managedMediaDescriptor('notes.txt'), null);

for (const [path, name, expectedTag] of [
  ['media/photo.png', 'photo.png', 'img'],
  ['media/song.mp3', 'song.mp3', 'audio'],
  ['media/clip.mp4', 'clip.mp4', 'video'],
  ['media/doc.pdf', 'doc.pdf', 'object'],
]) {
  const descriptor = context.managedMediaDescriptor(name);
  const editor = new ElementFixture('dialog');
  await context.renderPreview(editor, path, name, descriptor);

  const status = editor.children[1];
  const surface = editor.children[2];
  const media = surface.children[0];
  assert.equal(media.tagName, expectedTag);
  assert.equal(status.attributes.role, 'status');
  assert.equal(status.attributes['aria-live'], 'polite');
  assert.equal(
    media.attributes['aria-label'],
    `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview for ${name}`,
  );
  assert.equal(media.attributes['aria-describedby'], status.id);
  if (descriptor.kind === 'image') assert.equal(media.alt, name);
  if (descriptor.kind === 'pdf') {
    assert.equal(media.type, 'application/pdf');
    assert.equal(media.data, 'blob:preview-fixture');
    assert.equal(media.children[0].textContent, 'Download PDF');
    assert.equal(media.children[0].download, name);
  }

  media.dispatch('error');
  assert.match(status.textContent, /Download the original file/);
  assert.equal(surface.children.length, 2);
  assert.equal(surface.children[1].textContent, 'Download original file');
  assert.equal(surface.children[1].download, name);

  editor.close();
  assert.equal(revoked.at(-1), 'blob:preview-fixture');
}

const badPdfEditor = new ElementFixture('dialog');
await context.renderPreview(badPdfEditor, 'media/bad.pdf', 'bad.pdf', {
  kind: 'pdf',
  mime: 'application/pdf',
});
assert.match(badPdfEditor.children[1].textContent, /valid PDF header/);

const csvEditor = new ElementFixture('dialog');
await context.renderCsvPreview(csvEditor, 'sheets/budget.csv', 'budget.csv');
const csvStatus = csvEditor.children[1];
const csvSurface = csvEditor.children[2];
const table = csvSurface.children[0];
assert.equal(csvStatus.attributes.role, 'status');
assert.equal(csvStatus.attributes['aria-live'], 'polite');
assert.match(csvStatus.textContent, /3 row\(s\) shown/);
assert.equal(table.tagName, 'table');
assert.equal(table.children[0].tagName, 'caption');
assert.equal(table.children[1].tagName, 'thead');
assert.equal(table.children[1].children[0].children[0].scope, 'col');
assert.equal(table.children[2].tagName, 'tbody');
assert.equal(table.children[2].children.length, 2);
assert.ok(chunkLog.filter((entry) => entry.path === 'sheets/budget.csv').length > 1);

console.log('Accessible media, PDF, and CSV preview, chunked reads, fallback, and cleanup passed');