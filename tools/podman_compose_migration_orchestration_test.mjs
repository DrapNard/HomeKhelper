#!/usr/bin/env node
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const caddy = read('./container_caddy_route_vm_e2e.sh');
const runner = read('./podman_compose_migration_ui_vm_e2e.sh');
const browserTest = read('./podman_compose_migration_ui_browser_e2e.py');
const storageFixture = read('./storage_migration_ui_browser_e2e.py');
const makefile = read('../Makefile');

const composeGate = caddy.indexOf('tools/podman_compose_migration_ui_vm_e2e.sh');
assert.ok(composeGate > 0, 'signed Caddy VM gate runs the Compose/Btrfs scenario');
assert.ok(
  caddy.lastIndexOf("verify_qemu_network_argv 'Podman Compose Btrfs migration'", composeGate) >= 0,
  'QEMU network is checked before migration starts',
);
assert.ok(
  caddy.indexOf(
    "verify_qemu_network_argv 'Podman Compose Btrfs migration completion'",
    composeGate,
  ) > composeGate,
  'QEMU network is checked after migration completes',
);
assert.ok(caddy.includes('HOMEKHELPER_SIGNED_CANDIDATE_DIR="$candidate_directory_absolute"'));
assert.ok(caddy.includes('HOMEKHELPER_VM_ADMIN_PASSWORD="$admin_password"'));
assert.ok(
  caddy.includes('HOMEKHELPER_PODMAN_MIGRATION_IMAGE=docker.io/library/nginx:1.27.3-alpine'),
);

assert.ok(runner.includes('HOMEKHELPER_VM_SSH_HOST:-127.0.0.1'));
assert.ok(runner.includes('[[ ${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1} == 127.0.0.1'));
assert.ok(runner.includes('&& $ssh_target == root@127.0.0.1'));
assert.ok(runner.includes('systemd-detect-virt --vm'));
assert.ok(runner.includes('candidate_artifact.sh" verify "$candidate_directory"'));
assert.ok(runner.includes('candidate_commit == "$(git -C "$project_root" rev-parse HEAD)"'));
assert.ok(
  runner.indexOf('tools/install_vm_e2e.sh') <
    runner.indexOf('podman_compose_migration_ui_browser_e2e.py'),
  'the signed candidate is installed before the browser harness is uploaded and launched',
);
assert.ok(runner.includes('HOMEKHELPER_VM_OFFLINE=1'));
assert.ok(runner.includes('target/debug/homekhelperd'));
assert.ok(runner.includes('/proc/\\$pid/exe'));
assert.ok(runner.includes('http://127.0.0.1:9080/app.js'));
assert.ok(runner.includes('expected_app_sha256'));
assert.ok(makefile.includes('podman-compose-migration-ui-vm-e2e:'));

const lostResponse = browserTest.indexOf('if(isCopy&&copyCount===2&&response.ok)');
assert.ok(lostResponse >= 0, 'failure is injected only after the real provider succeeds');
assert.ok(
  browserTest.lastIndexOf('const response=await priorFetch(input,options);', lostResponse) >= 0,
);
assert.ok(browserTest.includes('lostCommittedCopy=true'));
assert.ok(browserTest.includes('receiptLookupCount'));
assert.ok(browserTest.includes('failed.get("receiptLookupCount", 0) < 1'));
assert.ok(browserTest.includes('original_runtime_ids'));
assert.ok(browserTest.includes('source/destination marker mismatch'));
assert.ok(browserTest.includes('Btrfs compression was not applied'));
assert.ok(browserTest.includes('rollback left an active storage receipt'));
assert.ok(browserTest.includes('c.textContent.includes({json.dumps(STACK_NAME)})'));
assert.ok(browserTest.includes("some(b=>b.textContent.trim()==='Edit Compose')"));
assert.ok(browserTest.includes('for(let i=0;i<80;i++)'));
assert.ok(
  browserTest.includes('installed Compose document editor did not render after waiting 8 seconds'),
);

assert.ok(storageFixture.includes('def safe_loop(image: Path)'));
assert.ok(storageFixture.includes('losetup", "--list", "--noheadings", "--output", "BACK-FILE"'));
assert.ok(storageFixture.includes('mkfs.btrfs", "--force", "--quiet", device'));

console.log(
  'Podman Compose migration VM orchestration and guest-only Btrfs fixture checks passed.',
);
