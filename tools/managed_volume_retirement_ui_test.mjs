#!/usr/bin/env node
// Focused checks for safe, receipt-bound managed-volume source retirement.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();

function functionSource(name, nextName) {
  const start = app.indexOf(`function ${name}(`);
  const end = app.indexOf(`function ${nextName}(`, start + 1);
  assert.ok(start >= 0 && end > start, `${name} source exists`);
  return app.slice(start, app.lastIndexOf('\n', end));
}

const matchSource = functionSource(
  'managedVolumeRetirementReceiptMatches',
  'renderManagedVolumeRetirementWorkspace',
);
const receiptMatches = vm.runInNewContext(`${matchSource}; managedVolumeRetirementReceiptMatches`);
const appVolume = { name: 'config', storage_root: 'fast' };
const verifiedReceipt = {
  container: 'media',
  volume: 'config',
  source_root: 'default',
  target_root: 'fast',
  target_subvolume_uuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  destination_verified: true,
  source_present: true,
};
assert.equal(receiptMatches(verifiedReceipt, 'media', appVolume), true);
assert.equal(
  receiptMatches({ ...verifiedReceipt, target_root: 'other' }, 'media', appVolume),
  false,
  'a receipt for a different current destination cannot authorize retirement',
);
assert.equal(
  receiptMatches({ ...verifiedReceipt, destination_verified: false }, 'media', appVolume),
  false,
  'an unverified destination cannot authorize retirement',
);
assert.equal(
  receiptMatches({ ...verifiedReceipt, source_present: false }, 'media', appVolume),
  false,
  'a missing source cannot be presented for retirement',
);
assert.equal(
  receiptMatches({ ...verifiedReceipt, container: 'other' }, 'media', appVolume),
  false,
  'a receipt belonging to another app cannot authorize retirement',
);

const workspace = functionSource(
  'renderManagedVolumeRetirementWorkspace',
  'renderStackWorkloadRemovalEditor',
);
assert.ok(workspace.includes("pluginOperation('storage.core', 'list_managed_volume_copies'"));
assert.ok(workspace.includes("pluginOperation('storage.core', 'list_managed_volume_copies'"));
assert.ok(workspace.includes("pluginOperation('storage.core', 'retire_managed_volume'"));
assert.ok(
  !workspace.includes("'preflight_managed_volume_copy'"),
  'the empty-target preflight is not reused after copy',
);
assert.ok(workspace.includes('window.prompt('), 'retirement requires typed confirmation');
assert.ok(workspace.includes('window.confirm('), 'retirement requires a second confirmation');
assert.ok(
  workspace.includes('target_subvolume_uuid: receipt.target_subvolume_uuid'),
  'the exact destination UUID from the receipt is submitted',
);
assert.ok(
  app.includes("'retire_managed_volume',\n        'recover_managed_volume_copies'"),
  'the existing administrator elevation guard protects retirement',
);

console.log('Managed-volume retirement UI checks passed.');
