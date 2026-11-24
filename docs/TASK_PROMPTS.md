# Quota-Efficient Antigravity Prompts

Use one prompt at a time.

## A — Inspect
Read `AGENTS.md`, `PROJECT_STATE.md`, and only the docs relevant to the current phase. Inspect the current repository structure. Do not edit. Report current phase, blockers, and a concise plan for the next one task.

## B — Implement one task
Implement only this task: [paste one task from current roadmap phase]. Inspect relevant files only, make minimal changes, add focused tests, run them, report exact commands/results, and update `PROJECT_STATE.md`. Do not start the next task.

## C — Debug
Fix only this error: [paste error]. Inspect relevant code/traceback, make minimal fix, run the smallest relevant test, update state. No unrelated refactoring.

## D — Review
Review only files changed in this task against `AGENTS.md`. Do not edit. List actionable issues ordered by severity.

## E — Checkpoint
Stop coding. Update `PROJECT_STATE.md` with current phase/task, completed items, changed files, commands/tests and exact results, blockers, decisions, and the exact next task. Be factual.

## F — Resume after quota reset/new chat
Read `AGENTS.md` and `PROJECT_STATE.md` first. Summarize checkpoint in at most 5 bullets. Inspect only files needed for the exact next task. Do not repeat completed work. Continue that one task only. Ask if state is ambiguous.

## G — Commit preparation
Review `git status` and diff. Exclude `.env`, tokens, local databases, scan workspaces, and generated outputs. Suggest a commit message; do not push unless explicitly asked.

## H — Scanner adapter
Implement only [scanner] adapter. Verify CLI version and documented JSON/exit behavior. Add parser tests, safe subprocess invocation, timeout, output bounds, and per-tool status. Never execute repository code or fabricate findings.

## I — Risk scoring
Implement deterministic explainable rule-based score only. Document weights/defaults/bounds and add boundary/missing-data tests. No ML.

## J — ML
First verify dataset provenance and labels. If no suitable dataset exists, explain and propose a defensible experiment. Never invent labels or claim unmeasured accuracy.
