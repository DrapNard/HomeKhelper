#!/usr/bin/env python3
"""Guard the disposable three-node gate's real HTTPS handover/recovery scenario."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
GATE = (ROOT / "tools/nodes_three_vm_e2e.sh").read_text()


class NodesHandoverGateContract(unittest.TestCase):
    def test_gate_remains_explicit_opt_in_and_loopback_isolated(self):
        self.assertIn(
            ': "${HOMEKHELPER_RUN_NODES_THREE_VM_E2E:?set to 1 to provision the isolated three-node test}"',
            GATE,
        )
        self.assertIn('[[ $HOMEKHELPER_RUN_NODES_THREE_VM_E2E == 1 ]] ||', GATE)
        self.assertIn('"listen=127.0.0.1:" in endpoint or "connect=127.0.0.1:" in endpoint', GATE)

    def test_commit_failure_is_deterministic_and_repairs_through_real_peer_transport(self):
        fail_route = 'location = /api/v1/plugins/nodes.core/operations/commit_graceful_handover'
        prepare_fail_route = 'location = /api/v1/plugins/nodes.core/operations/prepare_graceful_handover'
        self.assertIn(fail_route, GATE)
        self.assertIn(prepare_fail_route, GATE)
        self.assertIn('systemctl reload nginx', GATE)
        self.assertIn(
            'post "$vm_a" "$port_a" start_graceful_handover',
            GATE,
        )
        self.assertIn('assert result["old_primary_still_active"] is True, result', GATE)
        self.assertIn('assert result["phase"] == "preparing", result', GATE)
        self.assertIn('assert result["committed"] is True, result', GATE)
        self.assertIn('assert result["complete"] is False, result', GATE)
        self.assertIn('assert peers["node-b"]["committed"] is True, peers', GATE)
        self.assertIn('assert peers["node-c"]["committed"] is False, peers', GATE)
        failure_message = "a merely prepared secondary unexpectedly repaired or promoted the handover"
        self.assertIn(failure_message, GATE)
        self.assertIn('post "$vm_b" "$port_b" repair_graceful_handover', GATE)

        prepare_fail_at = GATE.index(prepare_fail_route)
        prepare_attempt_at = GATE.index('prepare_retry=$(post "$vm_a"')
        prepare_restore_at = GATE.index('cp -- "$backup" "$config"', prepare_attempt_at)
        commit_fail_at = GATE.index(fail_route, prepare_restore_at)
        commit_attempt_at = GATE.index('handover=$(post "$vm_a"', commit_fail_at)
        peer_refusal_at = GATE.index(failure_message)
        restore_at = GATE.index('cp -- "$backup" "$config"', peer_refusal_at)
        repair_at = GATE.index('repair=$(post "$vm_b"', restore_at)
        self.assertLess(prepare_fail_at, prepare_attempt_at)
        self.assertLess(prepare_attempt_at, prepare_restore_at)
        self.assertLess(prepare_restore_at, commit_fail_at)
        self.assertLess(commit_fail_at, commit_attempt_at)
        self.assertLess(commit_attempt_at, peer_refusal_at)
        self.assertLess(peer_refusal_at, restore_at)
        self.assertLess(restore_at, repair_at)

    def test_post_handover_authority_and_acl_are_verified_without_claiming_crash_failover(self):
        for node in ("$vm_a", "$vm_c"):
            self.assertIn(f'run_acl_fixture "{node}"', GATE)
        self.assertIn('run_acl_fixture "$vm_a" "$port_a" secondary-after-handover', GATE)
        self.assertIn('run_acl_fixture "$vm_c" "$port_c" secondary-after-handover', GATE)
        self.assertIn('assert status["leadership"]["crash_failover_supported"] is False, status', GATE)
        self.assertIn('assert status["leadership"]["automatic_transfer"] is False, status', GATE)
        self.assertIn('assert status["leadership"]["graceful_handover_supported"] is True, status', GATE)
        self.assertIn('the previous primary unexpectedly retained policy authority after handover', GATE)
        self.assertNotIn("crash failover passed", GATE)


if __name__ == "__main__":
    unittest.main()
