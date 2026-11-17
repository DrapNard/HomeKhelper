#!/usr/bin/env node

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const wit = read('../crates/homekhelper-wasm-sdk/wit/alias-input.wit');
const rust = read('../crates/homekhelper-wasm-sdk/src/generated_alias_input.rs');
const schema = JSON.parse(read('../crates/homekhelper-wasm-sdk/src/alias-input.schema.json'));

for (const declaration of [
  'type operation-name = string;',
  'type retry-count = s64;',
  'type tag-list = list<string>;',
  'type execution-mode = mode;',
]) {
  assert.ok(wit.replaceAll(/\s+/g, ' ').includes(declaration), `missing WIT alias ${declaration}`);
}

assert.equal(schema.type, 'object');
assert.equal(schema.additionalProperties, false);
assert.deepEqual(schema.required, ['name', 'tags', 'mode']);
assert.deepEqual(Object.keys(schema.properties).sort(), ['mode', 'name', 'retries', 'tags']);

const allowedTypes = new Set(['string', 'boolean', 'integer', 'number']);
for (const [name, field] of Object.entries(schema.properties)) {
  assert.match(name, /^[A-Za-z0-9._-]{1,128}$/);
  if (field.type === 'array') {
    assert.ok(allowedTypes.has(field.items?.type), `${name}: unsupported array item type`);
    assert.ok(!Object.hasOwn(field, 'enum'), `${name}: array-level enum is not renderable`);
    if (Object.hasOwn(field.items, 'enum')) {
      assert.equal(field.items.type, 'string');
      validateEnum(field.items.enum, name);
    }
  } else {
    assert.ok(allowedTypes.has(field.type), `${name}: unsupported field type`);
    if (Object.hasOwn(field, 'enum')) {
      assert.equal(field.type, 'string');
      validateEnum(field.enum, name);
    }
  }
}

for (const rustField of [
  'pub mode: Mode,',
  'pub name: String,',
  'pub retries: Option<i64>,',
  'pub tags: Vec<String>,',
]) {
  assert.ok(rust.includes(rustField), `generated Rust binding is missing ${rustField}`);
}
assert.deepEqual(schema.properties.mode.enum, ['safe', 'fast']);
assert.deepEqual(schema.properties.tags.items, { type: 'string' });
assert.equal(schema.properties.retries.type, 'integer');

function validateEnum(options, fieldName) {
  assert.ok(Array.isArray(options), `${fieldName}: enum must be an array`);
  assert.ok(options.length > 0 && options.length <= 32, `${fieldName}: enum option count is invalid`);
  assert.ok(options.every((value) => typeof value === 'string' && value.length > 0 && value.length <= 128));
  assert.equal(new Set(options).size, options.length, `${fieldName}: enum values must be unique`);
}

process.stdout.write('WIT alias and declarative UI schema fixture passed.\n');
