# Rules for Claude Code

**Working style**

1. **Work one phase at a time.** Read the current phase in the build plan, do only that phase, then stop at its acceptance test and show the output. Never start the next phase on your own.
2. **Explain before generating.** Before writing files for a task group, give a short explanation (3 to 6 lines) of the concept and what you are about to build. After generating, explain every non-obvious line of YAML or script.
3. **Red first.** For every control, write the attack that succeeds in the baseline first, then add the control, then confirm the same attack is blocked. Never add a control without its attack.
4. **End each phase with its check question.** Ask it, wait for the owner's answer, and correct it if it is wrong. The owner records the final answer in `docs/concepts.md` in their own words.
5. **Record decisions.** When choosing between real alternatives, write a short decision record in `docs/decisions/` (context, options, choice, consequence).

**Safety**

6. Operate only on the kind cluster named `kubeshield` (kubectl context `kind-kubeshield`). Every script must begin with a guard that aborts if the current context is anything else.
7. No cloud accounts, no real credentials, no secrets in the repo. All secrets in the app are obviously fake values.
8. Baseline manifests are insecure on purpose. Mark each insecure line with a comment `# INSECURE ON PURPOSE: <reason>` so it is never mistaken for a mistake or copied elsewhere.

**Quality**

9. Pin every version (kind, kubectl, Cilium, Kyverno, helm, images) in `versions.env`. Never use the `latest` tag in the hardened state.
10. Shell scripts use `set -euo pipefail`, are idempotent, and pass `shellcheck`. YAML passes `yamllint` and `kubeconform`.
11. Every control has a test, and `make test` must pass before any commit.
12. Small commits, one per task group, with the message format `phase-N: what changed`.
13. Prefer plain tools (bash, kubectl, kustomize, helm, python standard library) over extra frameworks. The owner must be able to read everything.
14. If a step fails or behaves unexpectedly, diagnose and explain the cause before changing anything. Do not retry blindly or loosen a control to make a test pass.

**Progress log (`STATUS.md`)**

15. `STATUS.md` in the repo root is the handoff between this repo and the owner's Claude Project, where the owner reviews the concepts and prepares the next phase. Keep it accurate and short.
16. **At the end of every session, and always when a phase's acceptance test passes, update `STATUS.md` before the final commit.** Commit it on its own with the message `status: phase N, <what changed>`.
17. Mark a phase done only if its acceptance test passed in this session, and record the command run and its result. Never mark a phase done from memory or assumption.
18. In "Concepts to review", list the concepts the phase used and its check question. Do not mark the question answered until the owner has answered it.
19. Describe the current state, not the whole history. Replace outdated lines instead of piling up new ones.

Use this template for `STATUS.md`:

```markdown
# KubeShield status

Last updated: YYYY-MM-DD (session N)

## Current phase
Phase N: <name>. State: not started | in progress | done

## Done
- Phase 0: acceptance test passed (YYYY-MM-DD)

## This session
- What was built or changed, in 3 to 5 lines
- Acceptance test: command run and result

## Decisions
- Choice made and why (link to docs/decisions/NNN if one exists)

## Problems and open questions
- Anything failing, surprising or unresolved, with the exact error

## Concepts to review in the Claude Project
- Concepts this phase used
- Check question for this phase
- Anything Claude Code explained that the owner should double check

## Next
- Next phase and its first task
```

**Starter prompt for each session**

```markdown
Read PROJECT.md, CLAUDE.md and STATUS.md. We are on Phase <N>. Summarize the goal and the
concepts in 5 lines, list the files you will create, then wait for my go-ahead.
```

**Closing prompt for each session**

```markdown
This phase is done (or we are stopping for now). Update STATUS.md using the
template in CLAUDE.md: what was built, the acceptance test result, decisions,
open problems, the concepts to review and the check question. Then commit it
as "status: phase N".
```