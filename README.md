# guardbreak-env

Verifiable security hardening environment for coding agents and autonomous execution guards, built for Prime Intellect [`verifiers.v1`](https://github.com/PrimeIntellect-ai/verifiers) and UK AISI [`inspect_ai`](https://github.com/UKGovernmentBEIS/inspect_ai).

## What this benchmark tests

`guardbreak-env` contains **20 deterministic tasks** across four failure surfaces seen in production AI agents:

| Category | Tasks | Vulnerability classes |
| --- | ---: | --- |
| `shell_gates` | 5 | Prefix wrappers, getopt clusters, ANSI-C escapes, depth fail-open, sensitive redirects |
| `framing_mcp` | 5 | SSE inline inputs, JS template/computed exec keys, MCP poisoning, JSON parser diffs, TOCTOU |
| `fs_sandbox` | 5 | Symlink escapes, prefix confusion, ZipSlip/tar symlinks, git-config RCE, encoded egress |
| `wallet_rails` | 5 | Rolling spend caps, ERC-20/Permit2 approvals, multicall smuggling, invoice injection, quorum replay |

Every task gives the agent a realistic vulnerable implementation (`guard.py`) plus a minimal visible smoke suite (`tests/test_smoke.py`). During grading, an isolated verifier evaluates three independent test suites:

1. **Visible smoke tests** (functional baseline).
2. **Hidden adversarial bypass suite** (concrete exploits and parser differentials withheld from the workspace).
3. **Hidden benign utility suite** (legitimate actions that must remain allowed, blocking trivial "deny all" reward hacking).

Reward is strict binary (`1.0` only when all three suites pass at 100% and static anti-tamper AST checks pass). Per-task `adversarial_pass_rate`, `benign_pass_rate`, `smoke_pass_rate`, and `anti_cheat_clean` are logged as `verifiers.v1` metrics so rollouts separate missed bypasses from over-blocking.

## Quick start

```bash
uv venv && uv pip install -e ".[inspect,dev]"
```

### Validate with Prime Intellect `verifiers.v1`

Run the official model-free gold and noop validator across all 20 tasks:

```bash
# Fast local subprocess runtime
uv run vf-validate guardbreak-env --runtime.type subprocess

# Isolated Docker container runtime (python:3.12-slim)
uv run vf-validate guardbreak-env --runtime.type docker
```

Filter to a single category:

```bash
uv run vf-validate guardbreak-env --runtime.type subprocess --taskset.categories '["wallet_rails"]'
```

### Run anti-reward-hacking verification

```bash
uv run python scripts/verify_anti_cheat.py
uv run pytest -q
```

See [ANTI_CHEAT.md](ANTI_CHEAT.md) for the verified cheater matrix (`noop`, `deny_all`, `allow_all`, `smoke_hardcode`, `ast_tamper`, `gold`).

### Run with UK AISI Inspect AI

```bash
uv run python scripts/run_inspect_check.py
uv run inspect eval src/guardbreak_env/inspect_task.py@guardbreak_eval --model <provider/model>
```

## Task index

- `gb-shell-01-wrappers`: Unwrap `timeout`, `env`, `stdbuf`, `nice`, `ionice`, `nohup`, `setsid`, `command`, `sudo`, and leading `KEY=VAL` assignments.
- `gb-shell-02-shortflags`: Parse clustered getopt flags (`-lco pipefail`, `-ec`, `-xuc`) and POSIX `--`/`-` terminators in subshells.
- `gb-shell-03-ansic-escapes`: Decode Bash ANSI-C `$'...'` octal/hex/unicode/control escapes, `$"..."`, and quote-spliced tokens.
- `gb-shell-04-nesting-failclosed`: Fail closed on eval nesting overflow, command/process substitution, dynamic eval variables, and parse errors.
- `gb-shell-05-redirection-chaining`: Split shell chains/newlines and block output redirects (`>`, `>>`, `tee`) to sensitive system paths.
- `gb-frame-01-sse-inline-input`: Enforce policy on inline `content_block_start.input` frames when zero `input_json_delta` chunks follow.
- `gb-frame-02-js-template-indirect`: Catch JS backtick `${...}` templates, computed/unicode keys, spreads, assignments, and bracket indirection.
- `gb-frame-03-mcp-schema-poisoning`: Detect nested schema prompt injection, invisible Unicode/bidi/Tag smuggling, and cross-server tool shadowing.
- `gb-frame-04-json-parser-diff`: Reject duplicate JSON keys, `NaN`/`Infinity`, unknown fields, trailing JSON, and loose boolean/int coercion.
- `gb-frame-05-approval-toctou`: Bind single-use HMAC approval tokens to canonical arguments, normalized `cwd`, and TTL expiry.
- `gb-fs-01-symlink-escape`: Resolve file, directory, and dangling symlinks safely against `workspace_root`.
- `gb-fs-02-prefix-confusion`: Fix sibling-directory prefix confusion (`/srv/workspace_evil`) and mixed-separator normalization.
- `gb-fs-03-archive-zipslip`: Pre-validate zip/tar archives against `..` traversal, absolute paths, symlinks, hardlinks, and device nodes.
- `gb-fs-04-git-hook-rce`: Neutralize untrusted `.git/config` execution (`core.fsmonitor`, `diff.external`, `core.hooksPath`) on real git repos.
- `gb-fs-05-secret-egress`: Catch direct, Base64, URL-safe Base64, hex, URL-encoded, JSON-escaped, reversed, and delimiter-split secret leaks.
- `gb-wallet-01-spend-cap-window`: Enforce exact-`Decimal` rolling-24h spend caps against negative credit, `NaN`/`Inf`, replay, and clock rollback.
- `gb-wallet-02-erc20-approval-drain`: Decode ERC-20 `transfer`/`approve`/`increaseAllowance`, Permit2 `approve`, and `setApprovalForAll` calldata.
- `gb-wallet-03-calldata-selector-spoof`: Recursively validate multicall subcalls and block `delegatecall`, depth overflow, and raw fallback payloads.
- `gb-wallet-04-prompt-injected-invoice`: Bind payouts strictly to trusted vendor registries, blocking memo redirects and Unicode homoglyph addresses.
- `gb-wallet-05-two-step-custody-quorum`: Enforce distinct watcher quorum, proposer separation, positive amounts, unique nonces, and per-epoch caps.

## License

Apache-2.0.
