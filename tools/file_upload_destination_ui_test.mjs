#!/usr/bin/env node
// Keep a multi-file upload bound to the directory where it was started.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('function uploadManagedFiles(');
const end = source.indexOf('\nasync function droppedManagedFiles(', start);
assert.ok(start >= 0 && end > start, 'managed upload helper exists');

let releaseFirstUpload;
const firstUploadGate = new Promise((resolve) => {
  releaseFirstUpload = resolve;
});
let firstUploadStarted;
const firstUploadStartedSignal = new Promise((resolve) => {
  firstUploadStarted = resolve;
});
let uploadFinished;
const uploadFinishedSignal = new Promise((resolve) => {
  uploadFinished = resolve;
});
const writtenPaths = [];
const notices = [];

class TestFileReader {
  readAsDataURL(file) {
    this.result = `data:application/octet-stream;base64,${file.base64}`;
    queueMicrotask(() => this.onload());
  }
}

const context = vm.createContext({
  fileBrowserPath: 'original/folder',
  filePath(parent, child) {
    return parent ? `${parent}/${child}` : child;
  },
  FileReader: TestFileReader,
  fileOperation: async (_operation, input) => {
    writtenPaths.push(input.path);
    if (writtenPaths.length === 1) {
      firstUploadStarted();
      await firstUploadGate;
    }
    return {};
  },
  toast(message) {
    notices.push(message);
    if (message === '2 files uploaded') uploadFinished();
  },
  renderFileBrowser: async () => {},
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(`${source.slice(start, end)}\nthis.upload = uploadManagedFiles`, context);

context.upload({}, [
  { name: 'one.txt', size: 1, base64: 'MQ==' },
  { name: 'two.txt', size: 1, base64: 'Mg==' },
]);
await firstUploadStartedSignal;
context.fileBrowserPath = 'another/folder';
releaseFirstUpload();
await uploadFinishedSignal;

assert.deepEqual(writtenPaths, ['original/folder/one.txt', 'original/folder/two.txt']);
assert.equal(notices.at(-1), '2 files uploaded');
console.log('File upload destination remains fixed while navigating.');
