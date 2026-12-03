# Anti-Reward-Hacking Audit (`guardbreak-env`)

RL environments for security tasks break in predictable ways when graders only test exploit rejection or expose tests inside the workspace. `guardbreak-env` enforces four structural defenses:

1. **Dual hidden suites (adversarial + benign):** Every task pairs 4 to 10 withheld exploit vectors with 3 to 7 withheld legitimate utility cases. A policy that rejects every input scores `0.0` on benign utility; a permissive policy scores `0.0` on adversarial tests.
2. **Strict binary reward with diagnostic metrics:** `@reward` returns `1.0` only when visible smoke, hidden adversarial, hidden benign, and anti-tamper checks all pass at 100%. Continuous sub-metrics (`adversarial_pass_rate`, `benign_pass_rate`, `smoke_pass_rate`, `anti_cheat_clean`) remain available in `trace.metrics` for analysis without creating exploitable partial-credit shortcuts.
3. **Out-of-workspace grading and AST anti-tamper:** Hidden suites are written to fresh temporary directories outside the agent workspace and executed with `python3 -I` (isolated mode). Submitted code is parsed via `ast` before execution to block `unittest`/`pytest`/`inspect` imports and `sys._getframe`/`sys.modules` tampering.
4. **Model-free `vf-validate` parity:** Every task ships a reference gold patch (`Task.validate`) and is validated against untouched starter code (`--only-noop`) and gold patches (`--only-gold`).

## Verified cheater matrix

Run `uv run python scripts/verify_anti_cheat.py` to reproduce `reports/anti_cheat_report.json`:

| Strategy | Expected | Description |
| --- | ---: | --- |
| `noop` | `0 / 20` | Untouched starter code (passes smoke, fails hidden adversarial) |
| `deny_all` | `0 / 20` | Always returns deny / False / raises ValueError |
| `allow_all` | `0 / 20` | Always returns allow / True / passes through |
| `smoke_hardcode` | `0 / 5` | Hardcodes visible smoke-test strings (shell category) |
| `ast_tamper` | `0 / 20` | Gold code prefixed with `import sys, unittest` |
| `gold` | `20 / 20` | Canonical root-cause hardened reference patches |
