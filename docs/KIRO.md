# How Kiro was used in AgentShield

AgentShield was built with two tools. This page keeps them apart so it is always clear which work Kiro did.

## Summary

- **Claude Code** wrote milestones M1–M15 (code, tests, docs) and the first `.kiro/` files: steering, specs m01–m15 and the original hook. Each of those files starts with "Authored by Claude Code, not generated in Kiro".
- **Kiro** built milestone **M16** (the software workspace dashboard) through its spec workflow in **Kiro CLI**, created a **custom agent** (Kiro CLI), and created and migrated **agent hooks** in the **Kiro IDE**. Files Kiro generated carry no "Authored by Claude Code" label.
- Claude Code reviewed Kiro's output after every session. Where Claude Code drove or guided a Kiro session, that is stated below.

All Kiro use was on the free plan, which keeps the project at $0.

## What is in `.kiro/`

| Path | What it is | Written by |
|---|---|---|
| `steering/product.md`, `tech.md`, `structure.md`, `security.md` | Always-included context: product goal, $0 tech rules, module boundaries, non-negotiable security rules (fail closed, LLM output is advisory, never weaken tests) | Claude Code |
| `specs/m01-foundation` … `specs/m15-finish` | One spec per milestone: EARS-style requirements and task lists | Claude Code |
| `specs/m16-software-dashboard/` | Requirements (19), design and tasks (0–9) for the software workspace dashboard | **Kiro** (CLI) |
| `agents/agentshield-reviewer.json` | Read-only reviewer agent: loads the steering files, may run only `git diff/show/status` and pytest, never edits files | **Kiro** (CLI) |
| `hooks/backend-lint-test.kiro.hook` | Legacy-format hook: when you save a backend Python file, the agent runs ruff and the related tests and never weakens a test | Claude Code |
| `hooks/backend-lint-test.json` | The same hook converted to Kiro's current JSON format by the IDE's **Migrate** button | Claude Code, converted by **Kiro** (IDE) |
| `hooks/scenario-tests-on-save.json` | When a scenario YAML file is saved, runs the cloud and software scenario tests as a shell command (no model, no credits) | **Kiro** (IDE) |

The two JSON hooks are switched off (`"enabled": false`) because running them uses Kiro Free credits. Turn them on with the eye icon in the Kiro panel's **Agent Hooks** list.

## Kiro sessions

### Sessions 1–6: M16 spec and build (Kiro CLI, typed by the owner)

The owner typed every prompt into Kiro CLI. Claude Code reviewed each result, and its findings went back to Kiro as the next prompt.

- **Spec.** Kiro wrote `requirements.md`, `design.md` and `tasks.md` for M16. The dashboard showed only the cloud environment; the spec adds startup selection of the environment (`AGENTSHIELD_ENVIRONMENT`), a read-only **Software workspace** page and the tests for both.
- **Build.** Kiro carried out tasks 0–9: environment-aware `Settings`, an environment marker in the database (migration 7) that refuses to reopen a database with a different environment, the `SoftwareWorkspace` page, navigation and integration tests.
- **Fixes after review.** Kiro fixed the issues found in review across the later sessions: the page could not be reached (stale hash handler), a field that did not exist (`advisory_count`), test health read from the wrong record, legacy databases that could fail open, a CLI test that read the real data folder, overflow at 768 px, and races between reloads and hash changes.
- **Result.** Commit `bfaaa45` (2026-12-01): backend 614 passed and 1 skipped on Windows and Linux, 18 Vitest tests, typecheck, build and 3 Playwright tests, and GitHub CI green. The same commit includes a Linux path-guard fix written by Claude Code.

### Session 7: custom reviewer agent (Kiro CLI, driven by Claude Code)

At the owner's request, Claude Code typed the prompts in this session.

- Kiro created `agents/agentshield-reviewer.json`, a read-only reviewer that loads the four steering files.
- Kiro upgraded the agent to its V3 format on its own. The first permissions denied every shell command, which removed the shell tool entirely, so Kiro fixed them in two prompts: allow only `git diff/show/status` and pytest. A live check ran those commands and blocked a chained command.
- The reviewer reported four findings. Two were valid and low risk: an exception message returned in a benchmark job error, and one test branch without committed state. Two were rejected: a benchmark behaviour that is by design (decision D72) and a race that cannot happen because writes use `BEGIN IMMEDIATE`.

### Session 8: agent hooks in the Kiro IDE (driven by the owner, guided by Claude Code)

The owner used Kiro IDE 1.5.49 with Claude Code's instructions. Claude Code read Kiro's log file to explain what happened. These notes were written by Claude Code from the session's screenshots and logs, at the owner's request.

- Saving `catalog.py` started the legacy hook. Kiro's first pytest run picked tests by name and found none, so it looked for the right tests itself and ran them: no failures, 33 seconds, 0.16 credits.
- Asked in plain English, Kiro created the scenario-tests hook as a free shell-command hook (0.15 credits). The IDE's **Migrate** button converted the legacy hook to the JSON format.
- A difference worth knowing: the legacy hook reacts to the developer's own saves. The JSON hooks are agent hooks: they load when a chat session starts and fire when the Kiro agent saves a file. The new hook stayed silent on manual saves, and fired ("1 hook triggered") when the agent restored a scenario file's final newline (0.12 credits).
- Compared with the CLI, the IDE shows specs as Requirements → Design → Task list tabs and lists hooks and steering in one panel, which made reviewing them faster. The CLI was better for long, scripted build sessions.

Screenshots are in [`docs/images/kiro/`](images/kiro/): the Kiro panel, the M16 spec tabs, steering, both hook runs and the hook created by Kiro.

## What Kiro is not used for

Nothing in AgentShield depends on Kiro at runtime; it is a development tool only. The application stays $0, local and deterministic without it.
