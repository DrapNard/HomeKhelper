#!/usr/bin/env node
// Check that large file action menus remain inside narrow and short viewports.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const css = readFileSync(new URL('../web/style.css', import.meta.url), 'utf8');
const start = app.indexOf('function positionFileContextMenu(');
const end = app.indexOf('\n}\n', start) + 2;
assert.ok(start >= 0 && end > start, 'file context menu positioning helper exists');

const context = vm.createContext({ window: { innerWidth: 320, innerHeight: 600 } });
vm.runInContext(`${app.slice(start, end)}\nthis.position = positionFileContextMenu`, context);

const menu = {
  hidden: true,
  style: {},
  getBoundingClientRect: () => ({ width: 300, height: 520 }),
};
context.position(menu, 312, 590);
assert.equal(menu.hidden, false, 'positioning reveals the menu before measuring it');
assert.equal(menu.style.left, '12px', 'menu width is included when clamping the right edge');
assert.equal(menu.style.top, '72px', 'full menu height is included when clamping the bottom edge');

context.window.innerWidth = 270;
context.window.innerHeight = 420;
const nearlyViewportMenu = {
  hidden: true,
  style: {},
  getBoundingClientRect: () => ({ width: 254, height: 404 }),
};
context.position(nearlyViewportMenu, 260, 410);
assert.equal(nearlyViewportMenu.style.left, '8px');
assert.equal(nearlyViewportMenu.style.top, '8px');

const menuCss = css.slice(
  css.indexOf('.file-context-menu {'),
  css.indexOf('\n}', css.indexOf('.file-context-menu {')),
);
assert.match(menuCss, /max-width:\s*calc\(100vw\s*-\s*16px\)/);
assert.match(menuCss, /max-height:\s*calc\(100dvh\s*-\s*16px\)/);
assert.match(menuCss, /overflow-y:\s*auto/);

console.log('Mobile file context menu bounds passed.');
