// Returns the whole web front-end source (entry point plus every ES module under web/js)
// as one string, so source-contract tests do not depend on how the code is split into files.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const webRoot = new URL('../../web', import.meta.url).pathname;

function collect(dir) {
  const files = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) files.push(...collect(full));
    else if (name.endsWith('.js')) files.push(full);
  }
  return files;
}

export function readWebSource() {
  // Follow the import order of the entry point: it mirrors the historical single-file order.
  const entry = readFileSync(join(webRoot, 'app.js'), 'utf8');
  const ordered = [...entry.matchAll(/from\s+'\.\/js\/([^']+)'|import\s+'\.\/js\/([^']+)'/g)].map(
    (m) => join(webRoot, 'js', m[1] ?? m[2]),
  );
  const rest = collect(join(webRoot, 'js')).filter((file) => !ordered.includes(file));
  const files = [join(webRoot, 'app.js'), ...ordered, ...rest];
  // Flatten ES modules into one classic script: drop imports and export keywords. Tests that
  // evaluate slices of this source therefore see a single shared scope, as before the split.
  return files
    .map((file) =>
      readFileSync(file, 'utf8')
        .replace(/^import\s+(?:[^;]*?\s+from\s+)?['"][^'"]+['"];?[ \t]*$/gm, '')
        .replace(/^export\s+(?=(?:async\s+)?function\b|const\b|let\b|class\b)/gm, '')
        .replace(/^function wire\w+\(\) \{\n([\s\S]*)\n\}\n?$/m, (_, body) =>
          body.replace(/^ {2}/gm, ''),
        ),
    )
    .join('\n');
}

// Front-end modules keep their shared mutable variables on one `state` object. Source-contract
// tests build vm contexts whose properties play the role of those variables, so expose the
// context itself as `state` to keep both views of the data identical.
import vm from 'node:vm';

const originalCreateContext = vm.createContext;
vm.createContext = function createContext(contextObject = {}, ...rest) {
  const context = originalCreateContext.call(this, contextObject, ...rest);
  if (!('state' in context)) context.state = new Proxy(context, {});
  return context;
};
