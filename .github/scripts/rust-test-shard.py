"""Plan or run one of the four Cargo test shards."""

import argparse
import json
import shlex
import subprocess


SHARDS = 4
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}
# Keep these large ACP suites off the lib shard and off each other's shard.
RESERVED = {"acp_delegation_e2e_tests": 1, "acp_delegation_policy_tests": 2}
# Rounded suite seconds from CI run 46893014430. Only the suites taking at
# least 40s need individual weights; the rest averaged ~8s. These hints affect
# placement, not eligibility: renamed and new targets still run.
WEIGHTS = {
    "acp_delegation_e2e_tests": 389,
    "acp_delegation_policy_tests": 325,
    "agent_loop_tests": 102,
    "agent_rss_contract_tests": 47,
    "auth_cli_contract_tests": 51,
    "auth_cli_subprocess_tests": 47,
    "coding_agent_e2e_tests": 43,
    "coding_agent_edge_e2e_tests": 96,
    "effect_commit_recovery_tests": 507,
    "effect_contract_tests": 123,
    "gateway_contract_tests": 378,
    "gateway_provider_config_tests": 89,
    "mcp_tool_server_tests": 45,
    "mcp_tool_stdio_tests": 73,
    "packaging_startup_tests": 105,
    "plugin_admin_api_tests": 161,
    "plugin_effect_api_e2e_tests": 303,
    "plugin_hot_reload_tests": 41,
    "plugin_state_migration_tests": 338,
    "plugin_store_recovery_tests": 55,
    "provider_codec_tests": 67,
    "provider_durable_replay_loop_tests": 569,
    "provider_loop_tests": 65,
    "release_packaging_tests": 83,
    "rss_corpus_compile_tests": 115,
    "rss_tools_contract_tests": 59,
    "run_lifecycle_tests": 70,
    "service_tests": 267,
    "storage_tests": 165,
    "telegram_tests": 145,
    "tools_pin_production_ab": 87,
    "tools_pin_six_variants": 69,
    "tools_pinned_process_lifecycle": 54,
}


def plan(metadata):
    # Match `cargo test` from the workspace root, without widening its package
    # selection to --workspace. A named --test selector applies to each
    # selected package with that name, so assign duplicate names together.
    members = set(metadata["workspace_default_members"])
    targets = [
        target for package in metadata["packages"] if package["id"] in members
        for target in package["targets"]
    ]
    kinds = {kind for target in targets for kind in target["kind"]}
    names = {target["name"] for target in targets if target["kind"] == ["test"]}
    selected = [[] for _ in range(SHARDS)]
    extra = [[] for _ in range(SHARDS)]
    loads = [0] * SHARDS

    # Use broad selectors for non-integration targets to match --all-targets,
    # including examples even when their default `test` setting is false.
    # --all-targets does not select doctests.
    if kinds & LIB_KINDS:
        extra[0].append("--lib")
        loads[0] = 1263
    for kind, flag in (("bin", "--bins"), ("example", "--examples"), ("bench", "--benches")):
        if kind in kinds:
            extra[3].append(flag)
    if "bin" in kinds:
        loads[3] = 17

    def weight(name):
        return WEIGHTS.get(name, 8)

    for name, shard in RESERVED.items():
        if name in names:
            selected[shard].append(name)
            loads[shard] += weight(name)

    # Place longer suites first on the least loaded shard. Break ties by suite
    # count, then shard index, to keep the plan independent of metadata order.
    for name in sorted(names - RESERVED.keys(), key=lambda name: (-weight(name), name)):
        shard = min(range(SHARDS), key=lambda i: (loads[i], len(selected[i]), i))
        selected[shard].append(name)
        loads[shard] += weight(name)

    return [
        [*flags, *(arg for name in sorted(tests) for arg in ("--test", name))]
        for flags, tests in zip(extra, selected)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", type=int, help="one-based shard number")
    parser.add_argument("total", type=int, help="total number of shards")
    parser.add_argument("--list", action="store_true", help="print the selected Cargo argv as JSON")
    args = parser.parse_args()
    if args.total != SHARDS:
        parser.error(f"this workflow requires exactly {SHARDS} shards")
    if not 1 <= args.shard <= args.total:
        parser.error("expected 1 <= shard <= total")

    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--all-features", "--no-deps", "--format-version", "1",
    ]))
    selectors = plan(metadata)[args.shard - 1]
    if not selectors:
        parser.error(f"shard {args.shard}/{args.total} has no targets")
    command = ["cargo", "test", "--locked", "--all-features", "--no-fail-fast", *selectors]
    if args.list:
        print(json.dumps(command))
        return 0
    print(shlex.join(command), flush=True)
    status = subprocess.call(command)
    print(f"Cargo exit code: {status}", flush=True)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
