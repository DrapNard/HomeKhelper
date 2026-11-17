#!/usr/bin/env python3
"""Compile the stable public C ABI helpers in C11 and C++17 without linking or building Rust."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
INCLUDE = ROOT / "crates/homekhelper-plugin-api/include"
TESTS = ROOT / "crates/homekhelper-plugin-api/tests"
EXAMPLE = ROOT / "crates/homekhelper-plugin-runtime/examples/native_echo.c"
V2_EXAMPLE = ROOT / "crates/homekhelper-plugin-runtime/examples/native_echo_v2.c"
V3_EXAMPLE = ROOT / "crates/homekhelper-plugin-runtime/examples/native_echo_v3.c"
V4_EXAMPLE = ROOT / "crates/homekhelper-plugin-runtime/examples/native_echo_v4.c"
MISMATCH_EXAMPLE = ROOT / "crates/homekhelper-plugin-runtime/examples/native_bad_operations_v2.c"


def compiler(variable: str, fallback: str) -> list[str]:
    configured = os.environ.get(variable)
    if configured:
        return shlex.split(configured)
    path = shutil.which(fallback)
    if path is None:
        raise RuntimeError(f"{fallback} is required for the native ABI header smoke test")
    return [path]


def check(command: list[str], label: str) -> None:
    subprocess.run(command, check=True)
    print(f"{label}: passed")


def check_host_table_v2_runtime() -> None:
    with tempfile.TemporaryDirectory(prefix="homekhelper-native-abi-") as directory:
        executable = Path(directory) / "host-table-v2-test"
        check(
            compiler("CC", "cc")
            + [
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-I",
                str(INCLUDE),
                str(TESTS / "native_abi_host_table_v2_test.c"),
                "-o",
                str(executable),
            ],
            "C11 V2 host-table validation compile",
        )
        check([str(executable)], "C11 V2 host-table validation behavior")


def check_host_table_v3_runtime() -> None:
    with tempfile.TemporaryDirectory(prefix="homekhelper-native-abi-v3-") as directory:
        executable = Path(directory) / "host-table-v3-test"
        check(
            compiler("CC", "cc")
            + [
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-I",
                str(INCLUDE),
                str(TESTS / "native_abi_host_table_v3_test.c"),
                "-o",
                str(executable),
            ],
            "C11 V3 callback-scoped authorization table compile",
        )
        check([str(executable)], "C11 V3 authorization allow/deny/missing behavior")


def check_operation_helpers_runtime() -> None:
    with tempfile.TemporaryDirectory(prefix="homekhelper-native-operation-") as directory:
        executable = Path(directory) / "operation-helpers-test"
        check(
            compiler("CC", "cc")
            + [
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-I",
                str(INCLUDE),
                str(TESTS / "native_abi_operation_helpers_test.c"),
                "-o",
                str(executable),
            ],
            "C11 bounded request/response helpers compile",
        )
        check([str(executable)], "C11 bounded request/response helper behavior")


def main() -> None:
    common = ["-Wall", "-Wextra", "-Werror", "-pedantic", "-fsyntax-only", "-I", str(INCLUDE)]
    check(
        compiler("CC", "cc")
        + ["-std=c11", *common, str(TESTS / "native_abi_header_smoke.c"), str(EXAMPLE)],
        "C11 ABI header and echo example",
    )
    check(
        compiler("CC", "cc")
        + ["-std=c11", *common, str(TESTS / "native_abi_host_table_v3_test.c")],
        "C11 V3 callback-scoped authorization table header",
    )
    check(
        compiler("CC", "cc") + ["-std=c11", *common, str(V2_EXAMPLE)],
        "C11 V2 host-function example",
    )
    check(
        compiler("CC", "cc") + ["-std=c11", *common, str(V3_EXAMPLE)],
        "C11 V3 negotiated host-function example",
    )
    check(
        compiler("CC", "cc") + ["-std=c11", *common, str(V4_EXAMPLE)],
        "C11 V4 authorization and bounded response example",
    )
    check(
        compiler("CC", "cc") + ["-std=c11", *common, str(MISMATCH_EXAMPLE)],
        "C11 ABI-mismatch fixture",
    )
    check(
        compiler("CXX", "c++")
        + ["-std=c++17", *common, str(TESTS / "native_abi_header_smoke.cpp")],
        "C++17 ABI header helpers",
    )
    check_host_table_v2_runtime()
    check_host_table_v3_runtime()
    check_operation_helpers_runtime()


if __name__ == "__main__":
    main()
