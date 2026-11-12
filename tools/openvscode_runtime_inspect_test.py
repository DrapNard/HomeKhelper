import unittest

from openvscode_runtime_inspect import (
    all_capabilities_are_dropped,
    effective_capabilities_are_zero,
    no_new_privileges_is_enabled,
)


class CapabilityDropParsingTests(unittest.TestCase):
    def test_accepts_docker_and_podman_all_spellings(self):
        self.assertTrue(all_capabilities_are_dropped(["ALL"]))
        self.assertTrue(all_capabilities_are_dropped(["all"]))

    def test_rejects_additional_or_unexpected_capabilities(self):
        self.assertFalse(all_capabilities_are_dropped(["ALL", "NET_RAW"]))
        self.assertFalse(all_capabilities_are_dropped(["NET_RAW"]))
        self.assertFalse(all_capabilities_are_dropped("ALL"))
        self.assertFalse(all_capabilities_are_dropped([]))

    def test_accepts_only_an_empty_effective_capability_mask(self):
        self.assertTrue(effective_capabilities_are_zero("0000000000000000\n"))
        self.assertFalse(effective_capabilities_are_zero("0000000000000001"))
        self.assertFalse(effective_capabilities_are_zero(""))
        self.assertFalse(effective_capabilities_are_zero("invalid"))

    def test_accepts_only_enabled_no_new_privileges_status(self):
        self.assertTrue(no_new_privileges_is_enabled("1\n"))
        self.assertFalse(no_new_privileges_is_enabled("0"))
        self.assertFalse(no_new_privileges_is_enabled("1 1"))


if __name__ == "__main__":
    unittest.main()
