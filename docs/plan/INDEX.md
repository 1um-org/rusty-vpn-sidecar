# vpn-sidecar: plan index

The OWNER reads this file only. Detail for COORDs is in `claude/vpn-sidecar-waves.md`. The specification is `claude/vpn-sidecar-handover.md` (sections 3, 4, 6).

## 1. What is fixed and what can change

**Fixed (never changed by any agent):**

- The goal and constraints in the session prompt.
- Handover section 3 (Rust boundary), section 4 (design), section 6 (the 11 tests and the two "plus" items).
- The meaning of each section 6 test. A test that cannot pass as specified is a hard stop (section 4 below), not something to rewrite.

**Can change (this is a starting plan, not a contract):**

- Waves, lanes, tasks, their order and their size. Split, merge, add or drop them when a spike or a blocker shows the plan is wrong.
- Every change: one line in `DECISIONS.md` (what, why), and the repo copy of the plan is updated. The goal is never edited to fit the plan.

## 2. Files

Wave 0 copies the three project docs into the repo so every agent gets a path, not text. After that the repo copies are the live ones.

| Repo path | Content |
|---|---|
| `docs/plan/SPEC.md` | Copy of `claude/vpn-sidecar-handover.md`. Read-only. |
| `docs/plan/INDEX.md` | Copy of this file. Live. |
| `docs/plan/WAVES.md` | Copy of `claude/vpn-sidecar-waves.md`. Live. |
| `RULEBOOK.md` | The session rules, minimal. |
| `DECISIONS.md` | One line per decision. |
| `handover/<role>-<n>.md` | Agent handovers. |
| `docs/spikes/*.md` | Wave 0 findings. |

## 3. Lanes (file ownership, one COORD each, never overlapping)

| Lane | Owns |
|---|---|
| H (harness) | `tests/harness/**`, `crates/harness/**` |
| S (sidecar) | `crates/vpn-sidecar/**` |
| P (packaging) | `.github/**`, `docker/**`, `compose.yaml`, `README.md`, root `Cargo.toml`, `docs/**` |

Each lane works on its own branch per wave. One WORKER merges at wave end. `Cargo.lock` is never hand-merged: on conflict, take either side and run `cargo check` to regenerate.

## 4. Waves

| Wave | Purpose | Lanes | Exit gate | Tests targeted |
|---|---|---|---|---|
| 0 | Bootstrap and spikes | P, then 3 spike COORDs | Repo skeleton builds in CI; four spike reports; crate choices logged; plan revised | none |
| 1 | Test harness (first, per the goal) | H, P | One command runs all 11 tests in CI; test 8 green; a leaky control proves tests 2 and 6 detect leaks; assertions frozen | 8 |
| 2 | Sidecar modules, in isolation | S (x2), P | Each module passes its own tests in a privileged container; static image builds | none |
| 3 | Wiring, tunnel up | S, P | Tests 1, 6 (tunnel-up case), 7 (tunnel-up case) green | 1, 6, 7 |
| 4 | Failure modes | S, H (fixes only) | Tests 2, 3, 4, 5, 9 green; 6 and 7 green in every case | 2, 3, 4, 5, 6, 7, 9 |
| 5 | Boundary, footprint, arm64, README | P, S | Tests 10, 11 green; amd64 and arm64 images build in CI; README complete | 10, 11 |
| 6 | Done gate | one fresh verifier COORD | Clean-checkout CI run all green; independent check of each section 6 item against CI evidence; no test weakened since the wave 1 freeze | all |
| 7 | Repo split (starts only after the wave 6 done gate) | P | Section 6 tests pass in CI in `1um-org/rusty-vpn-sidecar` from a clean checkout with one command; rusty-mediabox has no sidecar source; the three project docs point to the new repo; report what moved and what did not | all (in the new repo) |

A wave starts only when the previous gate is met, except where `WAVES.md` marks tasks as independent.

## 5. Hard stops and soft blocks

**Hard stop (stop that line of work, report by name, do not work around):**

- Any non-Rust code needed in the product image beyond SPEC section 3.
- Any port of existing non-Rust code to Rust.
- A section 6 test that cannot pass as specified.
- A fix that would need the firewall removed, loosened or applied after the tunnel.

**Soft block (log `BLOCK NEED HUMAN INPUT` in `DECISIONS.md`, continue everything independent):**

- Repository missing or not writable.
- No `LICENSE` in the repo. Do not choose one.
- A design gap listed in `WAVES.md` section 8 where the fix adds to SPEC section 4.

## 6. Final report (chat)

Done or not, blocked items, key decisions, link to the green CI run.
