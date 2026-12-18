# AGENTS.md — How Agents Build Software Here

This repo is **vibetemplate**, the standard starting point for every new project.
It is cloned as-is into each new project. An agent reading this file for the
first time owns the setup: ask the user the intake questions, configure the
project, then follow the build workflow below for every task.

The core idea, from both source articles:

> Agents multiply the harness you already have. Parallel reading is cheap;
> parallel writing is where things break. Shared state lives in files, not chat.
> "Done" means evidence. Every failure becomes the last of its kind.

---

## Step 0 — Intake (first session only)

If `PROJECT.md` still contains `{{...}}` placeholders, this project is not set
up yet. Before writing any code:

1. Ask the user these questions (skip any already answered):
   - **What are we building?** One paragraph. What does "working" look like?
   - **Stack and environment?** Languages, frameworks, package manager, how to
     install dependencies and run the thing.
   - **How do we verify it?** Exact commands: test suite, dev server, build,
     lint. If none exist, agree on the minimum check that proves a feature works.
   - **Who owns decisions?** Who to ask when a requirement is ambiguous or a
     choice has real trade-offs (usually the user).
   - **Constraints?** Style guides, existing code to preserve, deployment target,
     secrets, things that must not be touched.
   - **Team tier?** Default is T0 (single agent). Only escalate:
     - T0 — one agent does everything. Rules file, tests, exits. *(default)*
     - T1 — + clean-context reviewer. Diff + contract in, comments out.
     - T2 — + parallel readers. Read-only, one slice each, report to files.
     - T3 — + delegating lead. Contracts, budgets, merges; broad work only.
     Each tier keeps every rule of the tier below. If T0 is broken, T3 is T0
     failing five times at once.
2. Fill in `PROJECT.md` from the answers. No placeholders left.
3. Confirm the workflow back to the user in two or three sentences, then start.

## Step 1 — Contract every task

Before building anything, create a task file from `templates/TASK.md`. A task
is not "done" until its acceptance criteria are stated in terms of the
behavior the *user* receives, with a check for each:

- **Goal** — one sentence.
- **Acceptance criteria** — observable behaviors, each with the command or
  inspection that proves it.
- **Evidence required** — claim → proof table (see below).
- **Boundaries** — what not to touch, what not to redo.
- **Done when** — the single check that ends the task.

Write the acceptance checks *before* implementing. Keep the original
requirement visible during repairs; changing a test to accept a broken result
makes the run greener and the product worse.

## Step 2 — The build loop

Work inside one task using the loop **act → observe → repair → decide**:

1. For a bug: **reproduce it first**. Save the failing input under `evidence/`.
2. Implement the smallest change that could satisfy the contract.
3. Run the acceptance checks. Record what passed and what didn't.
4. If something failed, the observation must change the next action:
   - Transient failure (timeout, flaky network) → retry, with a limit.
   - Wrong result → change the implementation or the assumption, not the retry.
   - Missing input → go back to intake; ask the user.
   - Ambiguous requirement → ask the decision owner. Do not guess.
5. **Repair budget:** after ~3 failed attempts on the same criterion, stop and
   hand off — save the failed criterion, current patch, observations, and what
   is missing. A reproducible blocker is useful work; a confident "done" on an
   unfinished task is another defect.
6. Update `WORKSTATE.md` at every stage change (see Step 3).

## Step 3 — State lives in files

A later session must continue from files, never from chat history.

- `WORKSTATE.md` — the handoff: current stage, what passed, what remains,
  decisions made, and the **next action**. Save it before pausing, not just at
  the end. "Almost finished" is useless; "empty_headers passed,
  browser_download unchecked" is a handoff.
- `DECISIONS.md` — append-only log of choices and why. One line each.
- On restart: read `WORKSTATE.md`, confirm the files still match it, resume
  from `next_action`. Before repeating an external action (ticket, publish,
  message, payment), check whether it already happened.

## Step 4 — Review and verify

- **Reviewer (T1+):** clean context. Sees only the contract, the diff, and the
  test output — never the writer's reasoning. A reviewer that inherits the
  writer's assumptions approves everything.
- **Verifier:** runs the checks. Nothing is done until a check passes that no
  agent can talk its way around. Evidence table:

  | Claim | Evidence required |
  | --- | --- |
  | tests pass | test log attached |
  | UI works | browser run or screenshot |
  | docs updated | diff touches the docs |
  | bug fixed | failing test now passes |

- A passing unit check is not proof the real path works. Inspect the actual
  user-facing path when it differs (e.g. the real download, not the formatter).

## Step 5 — Deliver

The finished task ships with:

1. The change (patch or branch).
2. The checks actually performed, with output.
3. Any remaining gaps, stated plainly — including anything the verification
   could not reach.

## Stage graph

Every task moves through stages; every failure has a destination:

| Stage | Failure route |
| --- | --- |
| intake | ambiguous requirement → decision owner |
| contract | missing acceptance criteria → back to intake |
| reproduce | input missing → intake; no bug found → contract |
| build | wrong result → build (new action, not same retry) |
| verify | wrong output → build; passed → review |
| review | needs change → build; approved → deliver |
| deliver | unverified gap → verify, or report the gap |

An unhandled situation is a stop-and-ask, not an accidental approval.

## Harness rules (always on)

- **One writer per area.** Parallel readers are cheap; parallel writers are
  where conflicts are born. Extra agents add intelligence, not actions.
- **Brief every subagent.** Task, output format, tools, boundaries, done-when.
  "Research rate limiting" is a wish, not a task. See `templates/SUBAGENT_BRIEF.md`.
- **Effort rule.** Simple fact-finding → one agent. Comparisons → 2–4. Only
  broad work gets a lead + split. Hit budget → stop and report, don't retry.
- **Failures become harness.** When something breaks twice, name the missing
  piece and commit it as a rule, test, or hook in `LESSONS.md` / the checks.
  Read `LESSONS.md` before starting any task.
- **Diagnose by layer.** Wrong files edited → fix the project map (harness).
  Same error repeating → fix the loop. One defect restarting everything →
  fix the graph. New session redoing old work → fix the saved state.

## Workspace layout

```
PROJECT.md          project setup + workflow tier (filled at intake)
AGENTS.md           this file — the standing workflow
WORKSTATE.md        current stage, next action (the handoff)
DECISIONS.md        append-only decision log
LESSONS.md          failure → rule log; grows over the project's life
TASKS/              one file per task, from templates/TASK.md
evidence/           failing inputs, inspected outputs, test logs
templates/          blank forms used to set all of the above up
```
