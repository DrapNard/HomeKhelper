import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = readWebSource();
const start = source.indexOf('function renderPluginBuilderInstall(root) {');
const end = source.indexOf('\nasync function renderServerApps(root) {', start);
assert.notEqual(start, -1, 'plugin install view exists');
assert.notEqual(end, -1, 'plugin install view has a clear boundary');
const installView = source.slice(start, end);

assert.match(
  installView,
  /json\('\/api\/v1\/generations\/plugins\/catalog'\)/,
  'plugin selector loads the server-validated, root-pinned catalog',
);
assert.match(
  installView,
  /typeof catalog\.sha256 !== 'string'/,
  'plugin selector validates the returned catalog digest shape',
);
assert.match(
  installView,
  /pluginId\.readOnly = true/,
  'plugin ID is chosen from catalog data instead of arbitrary user input',
);
assert.match(
  installView,
  /version\.readOnly = true/,
  'plugin version is chosen from catalog data instead of arbitrary user input',
);
assert.match(
  installView,
  /version_requirement: `=\$\{selected\.version\}`/,
  'install requests the exact selected catalog version',
);
assert.match(
  installView,
  /source_repository\}@\$\{selected\.source_commit\}.*source_release_tag.*payload_sha256/s,
  'administrator sees the verified source, release and payload digest before installation',
);

console.log('verified plugin catalog admin UI contract passed');
