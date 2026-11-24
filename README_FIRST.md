# SecurePulse Agent Pack

Use these files in your Antigravity workspace. Read `AGENTS.md` first, then `docs/PROJECT_SPEC.md`, `docs/ARCHITECTURE.md`, and `docs/IMPLEMENTATION_ROADMAP.md`.

## Save AI quota
- Never ask the agent to build the entire product in one prompt.
- Work on one roadmap task per session.
- Ask for a short plan before edits; limit inspection to relevant files.
- Require focused tests and exact command/test results.
- Avoid repeated repository-wide reviews and unnecessary refactors.
- At the end of every session, update `PROJECT_STATE.md`.
- If quota runs out, resume using Prompt F in `docs/TASK_PROMPTS.md`.
- Keep this pack in Git so the next session can read the same instructions.

This is a plan, not evidence that any feature, scanner, or ML model has already been implemented.
