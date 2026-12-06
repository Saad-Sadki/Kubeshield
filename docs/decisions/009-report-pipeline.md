# 009: How the proof is collected and judged

**Context.** The report must show, for every attack, its result in both states and the API audit log entry of the attempt. Kyverno produces most of the audit traffic, so the 50 MB log rotates within hours and old events are gone (found in Phase 5). A report is also only worth something if it cannot be produced from stale, partial or wrong-reason results.

**Options for the audit evidence.**
- (a) `report.py` reads the log when it builds the report.
- (b) Trim Kyverno's noise in `cluster/audit-policy.yaml` so history lasts longer.
- (c) The attack runner reads the log right after each suite and stores the matching entry inside `results/<state>.json`.

**Options for `make test`.** Compare the committed `results/*.json` with the contract, or run the attacks again.

**Choice.**
- (c). It needs no API server change, the entry is read seconds after it was written, and `report.py` then needs no cluster at all. (b) only delays rotation and needs a cluster rebuild. (a) loses the baseline entries as soon as the log rotates between the two runs.
- An entry is matched by what makes the request the attacker's own (verb, resource, name, identity) inside the attack's start and finish time. If one attempt makes several requests, the last one is kept: `kubectl exec` tries a WebSocket `get` first and falls back to a `create`, so attack 08 logs a 403 and then the 101 that gave `dev-user` the shell.
- `tests/expected.json` states more than ALLOWED and BLOCKED: also the HTTP status the audit entry must show and the text the hardened evidence must contain. A block by the wrong control, or evidence matched to the wrong request, fails.
- `make test` does both: checks the committed results and runs the suite live (written to a temporary file). Stored results alone would keep passing after a control was removed.
- `make report` deletes every input first and scans each state while the cluster is in it (the build plan lists one scan, after the second attack run; a before score needs a scan before hardening).
- The `stray` test pod is deleted before each scan, so kubescape scores the app only.

**Consequence.**
- `results/baseline.json`, `results/hardened.json`, the scan scores and the reachability matrices are committed next to `docs/report.md`; they are its only inputs. Every `make report` changes timestamps, pod names and audit IDs in them.
- Attacks 04 and 05 are network traffic, invisible to the API server. Their audit entry is the `exec` that started it, and the report says so.
- The matching rules in `scripts/audit_evidence.py` are tied to how each attack works. Changing an attack's request means changing its rule; if forgotten, the run fails with "no audit log entry" rather than passing.
- `make test` now takes longer, since it runs all eight attacks.
