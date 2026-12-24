#!/usr/bin/env node
// Verify that a restored editor session gets a fresh one-use launch URL on user action.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('function renderOpenVsCodeSession(root, path, launchUrl = null) {');
const end = source.indexOf('\nasync function startOpenVsCodeSession(', start);
assert.ok(start >= 0 && end > start, 'OpenVSCode session renderer exists');

const editor = {
  children: [],
  replaceChildren(...children) {
    this.children = children;
  },
  append(...children) {
    this.children.push(...children);
  },
};
const buttons = [];
const requests = [];
const popupEvents = [];
const popup = {
  opener: {},
  location: {
    replace(url) {
      popupEvents.push(['navigate', url]);
    },
  },
  close() {
    popupEvents.push(['close']);
  },
};
const context = vm.createContext({
  document: {
    createElement() {
      return {
        className: '',
        textContent: '',
        append() {},
      };
    },
  },
  window: {
    open(url, target) {
      popupEvents.push(['open', url, target]);
      return popup;
    },
  },
  ui: {
    button(label, options) {
      const button = { label, disabled: false, onClick: options.onClick };
      buttons.push(button);
      return button;
    },
  },
  json: async (url, options) => {
    requests.push([url, options]);
    return {
      launch_url: 'https://session.editor.homekhelper.test/?__hk_ticket=single-use',
    };
  },
  toast() {},
  errorMessage(error) {
    return error.message;
  },
  openVsCodeSessionState: { id: 'session-id', path: 'notes/hello.txt' },
});
vm.runInContext(source.slice(start, end), context);
context.renderOpenVsCodeSession({ querySelector: () => editor }, 'notes/hello.txt');

const reopen = buttons.find((button) => button.label === 'Reopen editor');
assert.ok(reopen, 'restored session offers a reopen action');
await reopen.onClick();
assert.deepEqual(JSON.parse(JSON.stringify(requests)), [
  ['/api/v1/openvscode/sessions/session-id/launch', { method: 'POST' }],
]);
assert.deepEqual(popupEvents[0], ['open', 'about:blank', '_blank']);
assert.equal(popup.opener, null, 'new tab cannot navigate the dashboard via window.opener');
assert.deepEqual(popupEvents[1], [
  'navigate',
  'https://session.editor.homekhelper.test/?__hk_ticket=single-use',
]);
assert.equal(reopen.disabled, false, 'button is restored after the ticket request');
console.log('OpenVSCode session relaunch UI test passed.');
