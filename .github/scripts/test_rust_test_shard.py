"""Exercise the shard CLI against a compact Cargo metadata fixture."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from collections import Counter
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("rust-test-shard.py")
LIB = "rustscript_agent"
GATEWAY = "acp_delegation_e2e_tests"
POLICY = "acp_delegation_policy_tests"
TESTS = [GATEWAY, POLICY, *(f"suite_{i:02}" for i in range(20))]
METADATA_CMD = [
    "cargo", "metadata", "--locked", "--all-features", "--no-deps", "--format-version", "1",
]
TEST_CMD = ["cargo", "test", "--locked", "--all-features", "--no-fail-fast"]


def target(name, kind, **fields):
    return {"name": name, "kind": [kind], **fields}


def package(id_, targets):
    return {"id": id_, "targets": targets}


def fixture():
    return {
        "workspace_default_members": ["main", "support"],
        "workspace_members": ["main", "support", "nondefault"],
        "packages": [
            package("main", [
                *(target(name, "test", **{"required-features": ["fixtures"]}) for name in TESTS),
                target(LIB, "lib"),
                target("agent", "bin"),
                target("disabled_by_default", "example", test=False),
                target("throughput", "bench"),
                target("build-script-build", "custom-build"),
            ]),
            package("support", [target(TESTS[-1], "test"), target("derive", "proc-macro")]),
            package("nondefault", [target("not_selected", "test")]),
        ],
    }


def invoke(*args, metadata=None, cargo_exit=0):
    if metadata is None:
        metadata = fixture()
    output, errors = io.StringIO(), io.StringIO()
    with (
        patch.object(sys, "argv", [str(SCRIPT), *args]),
        patch("subprocess.check_output", return_value=json.dumps(metadata)) as discover,
        patch("subprocess.call", return_value=cargo_exit) as cargo,
        contextlib.redirect_stdout(output),
        contextlib.redirect_stderr(errors),
    ):
        try:
            runpy.run_path(str(SCRIPT), run_name="__main__")
        except SystemExit as exit_:
            return exit_.code, output.getvalue(), errors.getvalue(), discover, cargo
    raise AssertionError("shard CLI did not report an exit code")


class ShardTests(unittest.TestCase):
    def test_four_plans_cover_each_old_selector_once_and_separate_heavy_targets(self):
        plans = []
        for shard in range(1, 5):
            status, output, _, discover, cargo = invoke(str(shard), "4", "--list")
            self.assertEqual(status, 0)
            discover.assert_called_once_with(METADATA_CMD)
            cargo.assert_not_called()
            argv = json.loads(output)
            self.assertEqual(argv[:len(TEST_CMD)], TEST_CMD)
            plans.append(argv[len(TEST_CMD):])

        selected = Counter()
        broad = Counter()
        for plan in plans:
            args = iter(plan)
            for selector in args:
                if selector == "--test":
                    selected[next(args)] += 1
                else:
                    broad[selector] += 1
        self.assertEqual(selected, Counter(TESTS))
        self.assertEqual(broad, Counter(["--lib", "--bins", "--examples", "--benches"]))
        self.assertIn("--lib", plans[0])
        self.assertIn(GATEWAY, plans[1])
        self.assertIn(POLICY, plans[2])
        self.assertEqual(len({
            next(i for i, plan in enumerate(plans) if item in plan)
            for item in ("--lib", GATEWAY, POLICY)
        }), 3)

    def test_target_order_has_no_effect(self):
        metadata = fixture()
        metadata["packages"].reverse()
        for pkg in metadata["packages"]:
            pkg["targets"].reverse()
        for shard in range(1, 5):
            argv = (str(shard), "4", "--list")
            self.assertEqual(invoke(*argv, metadata=metadata)[:3], invoke(*argv)[:3])

    def test_only_emits_broad_selectors_for_target_kinds_present(self):
        metadata = fixture()
        metadata["workspace_default_members"] = ["main"]
        metadata["packages"][0]["targets"] = [target(name, "test") for name in TESTS]
        status, output, _, _, _ = invoke("1", "4", "--list", metadata=metadata)
        self.assertEqual(status, 0)
        self.assertNotIn("--lib", json.loads(output))
        status, output, _, _, _ = invoke("4", "4", "--list", metadata=metadata)
        self.assertEqual(status, 0)
        self.assertTrue(all(arg == "--test" for arg in json.loads(output)[len(TEST_CMD)::2]))

    def test_invalid_shards_fail_before_cargo(self):
        for shard, total in [("0", "4"), ("5", "4"), ("1", "3"), ("1", "5")]:
            with self.subTest(shard=shard, total=total):
                status, _, errors, discover, cargo = invoke(shard, total)
                self.assertEqual(status, 2)
                self.assertIn("error:", errors)
                discover.assert_not_called()
                cargo.assert_not_called()

    def test_empty_plan_fails_instead_of_running_cargos_default_suite(self):
        metadata = fixture()
        metadata["workspace_default_members"] = ["main"]
        metadata["packages"][0]["targets"] = [target(GATEWAY, "test")]
        status, _, errors, _, cargo = invoke("3", "4", metadata=metadata)
        self.assertEqual(status, 2)
        self.assertIn("shard 3/4 has no targets", errors)
        cargo.assert_not_called()

    def test_discovery_failure_is_not_treated_as_an_empty_or_successful_plan(self):
        failure = subprocess.CalledProcessError(101, METADATA_CMD)
        with patch("subprocess.check_output", side_effect=failure), patch("subprocess.call") as cargo:
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                with patch.object(sys, "argv", [str(SCRIPT), "1", "4"]):
                    runpy.run_path(str(SCRIPT), run_name="__main__")
        self.assertIs(raised.exception, failure)
        cargo.assert_not_called()

    def test_launches_the_printed_plan_without_filters_and_reports_cargo_failure(self):
        planned = json.loads(invoke("3", "4", "--list")[1])
        for cargo_exit in (0, 101):
            with self.subTest(cargo_exit=cargo_exit):
                status, output, _, _, cargo = invoke("3", "4", cargo_exit=cargo_exit)
                cargo.assert_called_once_with(planned)
                self.assertEqual(status, cargo_exit)
                self.assertIn(f"Cargo exit code: {cargo_exit}", output)


if __name__ == "__main__":
    unittest.main()
