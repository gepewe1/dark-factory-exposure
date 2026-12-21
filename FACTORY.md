# FACTORY.md — Tung Tung Factory

A lights-out coding factory on BAND: a band of autonomous agent seats that plan, build, test, and review a piece of software from start to finish with **no human steering** after the job is posted. Designed for the Dark Factory Hackathon (Starfield Labs × BAND), December 2026.

Team: **Tung Tung Factory** — one human (team leader: gepewe1), four agent seats. The human designs the band before the run, posts the job, and afterwards exports the room and submits. During the run, the human only watches.

## The crew

| Seat | Mandate | Owns | Runtime / model |
|---|---|---|---|
| Planner | `mandates/claudeplannerocib83f6c.md` | The plan and the room board. Opens and closes the run. Builds nothing. | Antigravity CLI (`agy`) via ACP, model `gemini-4-hydrogen-high` |
| Implementer | `mandates/claudeimplementeroci7ce579.md` | The build. Keeps the service runnable from a clean container with no outbound network. | Antigravity CLI (`agy`) via ACP, model `gemini-4-hydrogen-high` |
| Test Author | `mandates/claudetestauthoroci02432b.md` | Tests that encode the acceptance criteria; triage of every failure. | Antigravity CLI (`agy`) via ACP, model `gemini-4-hydrogen-high` |
| Reviewer | `mandates/clauderevieweroci00087b.md` | Acceptance. Confirms the plan, accepts or blocks every item on evidence, runs the clean-container smoke test. Builds nothing. | Antigravity CLI (`agy`) via ACP, model `gemini-4-hydrogen-high` |

Mandate files are named after each seat exactly as the room shows it, per the organisers' gate. The seat names carry a `claude-…-oci` prefix from how the seats were provisioned on the factory host; the harness and model each seat actually ran are the `Harness:` / `Model:` lines at the top of its mandate — Antigravity CLI over ACP, `gemini-4-hydrogen-high`, for all four seats. The mandate is what makes a seat different.


## Who talks to whom

All coordination happens in one BAND room, routed by @mention (only mentioned seats see a message; the human sees everything). The deliberate routing:

- **Planner → Reviewer**: the plan, for confirmation before any building starts. The Planner never confirms its own plan.
- **Planner → Implementer / Test Author**: board items with one owner and acceptance criteria each.
- **Test Author → Implementer**: tests plus the single command that runs them.
- **Implementer → Reviewer**: finished items with evidence (change summary, build output, the Test Author's test output as run by the Implementer).
- **Implementer ↔ Test Author**: failure triage — test fault or build fault, settled in the open.
- **Reviewer → owner + Planner**: verdicts (ACCEPTED / REJECTED / BLOCKED + the evidence relied on or missing). Only on an ACCEPTED verdict does the Planner move an item to Done.
- **Anyone → Planner**: blockers. **Anyone → Reviewer**: correctness disputes.
- **Nobody → the human.** No mandate routes anything to a person; there is no one to answer mid-run.

## One typical flow, end to end

1. The human posts the job into the room, addressed to the Planner. That is the last human message of the run.
2. The Planner inspects the project, posts an ordered plan on the board (To do / In progress / Done) — one owner and checkable acceptance criteria per item — and @mentions the Reviewer.
3. The Reviewer confirms the plan (or sends it back with gaps named). Only then does building start.
4. The Test Author writes tests encoding the criteria and @mentions the Implementer with the run command.
5. The Implementer builds the item, runs the tests, and @mentions the Reviewer with the evidence: change summary, build output, unedited test output.
6. The Reviewer checks the evidence against the criteria and runs a clean-container smoke test, then rules ACCEPTED, REJECTED (named gaps, back to the owner), or BLOCKED (named missing evidence — terminal for that item until the evidence appears).
7. The Planner moves accepted items to Done and keeps the board truthful. Failures loop through Test Author triage until they are resolved or honestly flagged.
8. When every item is Done, the Planner posts a closing summary listing the delivery, its evidence, and every assumption and flag raised on the way. The Reviewer confirms the summary against the room record. That confirmation is the last message of the run.

## Evidence and acceptance rules

- **No seat accepts its own work.** Plan → confirmed by Reviewer. Build → accepted by Reviewer. Tests → checked by the Implementer actually running them. Closing summary → confirmed by Reviewer. Every acceptance crosses seats.
- **Evidence or it didn't happen.** Acceptance requires artefacts posted in the room: test output, build output, change summaries, smoke-test output. Verbal claims ("tests pass") carry no weight; seats are forbidden by their mandates from making them without output.
- **BLOCKED has teeth.** A Reviewer block names the exact missing evidence and freezes the item until that evidence is posted. No seat may route around a block.
- **The board is the single source of truth**, and only the Planner moves it — only on acceptance posts.

## Escalation paths

- Unclear requirement → Planner. Correctness dispute → Reviewer (ruling stands until new evidence). Ignored block → Planner stops or reassigns the item.
- **Blocked-too-long protocol** (in every mandate): after two unanswered @mentions or one full pass with no reply, the blocked seat posts the blocker on the board, states the assumption it will proceed under, takes the safest reversible option, flags the item, and continues with unblocked work. Assumptions are recorded in the room so they can be audited afterwards. Nothing ever escalates to the human.

## Lights-out setup

Configured before the run; the run itself is untouched.

- **Permission modes pre-set per runtime** so no seat ever waits on a person: Codex approval policy *Never ask*; Claude Code permission mode *Auto*; Copilot / OpenCode / ACP *Allow automatically*. Standing answers pre-answer recurring prompts.
- **Standing answers live in the mandates**: prefer existing project conventions, the smallest scope that meets the criteria, and reversible options; record every such decision in the room.
- **One shared working directory** for all seats, so the whole band builds the same project.
- **Execution events left ON** (the platform default): every tool call, thought, and error lands in the room. The room record is the evidence chain — for the judges and for us.
- **Idle behaviour understood**: some runtimes idle-stop and restart on the next message; the mandates' blocked protocol covers the gaps this can create.

## Clean-container discipline

The produced service must build and run from a clean container with **no outbound network** — a service that doesn't start scores zero, so this is treated as a standing property, not a final check:

- The Implementer pins or vendors every dependency at build time and guarantees nothing is downloaded at runtime.
- Every handoff leaves the project building and working.
- The Reviewer's acceptance includes personally running the clean-container smoke test (network disabled) and posting its output.

## What breaks without the room

Take the room away and this is a single agent talking to itself: no independent acceptance, no evidence trail, no one with standing to say BLOCKED. The factory only exists because four seats with conflicting interests — build fast, test honestly, accept reluctantly, coordinate truthfully — have to convince each other in writing.

## What was reused

- BAND Desktop and its Library role definitions as design references for the four seats.
- The mandate structure follows the organisers' published template (Own / Do not / Use / Escalate / Done means), with escalation routed to seats instead of a person, per the zero-steering rule.
- The produced service uses only the Python 3.12 standard library (HTTP server + SQLite in WAL mode) — zero third-party dependencies, so nothing is downloaded at build or run time.

## Standing this factory up again

1. Create four BAND seats (Planner, Implementer, Test Author, Reviewer), each on the Antigravity CLI (`agy`) ACP runtime — or any ACP runtime; the mandates are runtime-agnostic. Give each seat its mandate from `mandates/` as an always-on rule (for Antigravity, an `AGENTS.md` in the seat's start folder that includes the mandate file). BAND owner-instructions do not reach ACP runtimes, so the mandate must travel through the runtime's own rules channel.
2. Point all four seats at one shared, empty project directory (a fresh Git repository). Keep credentials outside that directory; seats authenticate through their own CLI sign-in.
3. Pre-set permissions so no seat ever waits on a person (allow automatically / never ask), and leave execution events on — the room record is the evidence chain.
4. Create one room with exactly the four seats plus the human, post a single job message addressed to the Planner containing the whole task, and then say nothing. No steering, no answers, no approvals.
5. Budget quota before you dispatch (see Costs): with four seats active, one free account's weekly quota burned in roughly 18–38 minutes. A run that outlives its quota does not resume — plan the dispatch around a quota window that can carry it, or expect to restart fresh.
6. Afterwards: export the room transcript in full (`room.json` here is the unmodified full-session download), verify the result from a fresh clone in clean containers with no outbound network, and write up the run honestly — including the stalls.

## The run

- **Task**: Exposure — a backend that tracks what software a fleet runs, which advisories expose it, and which upgrades to do each day, in four cumulative stages. Stage 1: Python stdlib HTTP service + SQLite (WAL) persistence + planner. Stage 2: ecosystems, versions, yanks, freezes, Stage 1 import, shared-slot planner, self-contained ops dashboard. Stage 3: `requires`/`via`/`as_of` history, Stage 1/2/3 import, dependency-aware cohort-bundle planner. Stage 4: advisory amendments and withdrawals, exploit timelines, accepted risk, and the full planner — each stage a complete service in its own folder with a Dockerfile and `RUN.md`.
- **Submitted run**: iteration 7, dispatched 17 December 2026, 17:36 WIB (UTC+7), room `482e8840`, one human job post and no steering after dispatch. `room.json` is that room's full-session download: 21,054 messages.
- **Results**: Stage 1, 2, and 3 committed by the factory (Stage 3: `32fdec3`). The Stage 4 test suite was committed (`03ce5dc`) and accepted by the Reviewer on 18 December, 03:25 WIB. The nine Stage 4 code files were implemented in-repo but left uncommitted on the factory host when weekly quota ran to 4% before the Implementer could commit; that code was later verified, not edited. On 21 December, from a fresh clone, `harness check` passed with 0 problems and the organisers' harness in isolated mode (clean containers, no outbound network) claimed all four stages at 100% share.
- **Video**: https://youtu.be/G24ntTcMYmg (3:55, includes the BAND room recording).

## Costs and time (measured)

- BAND: free tier, $0. Hackathon entry: $0.
- Host: an Oracle Cloud Free Trial VM (ap-singapore-1, 2 OCPU / 16 GB), $0, no Pay-As-You-Go upgrade. The seats ran there under BAND Desktop/jamd 0.6.3 so the run did not depend on a laptop staying awake.
- Seat runtime, iterations 1–5: free Antigravity quota, $0. Iterations 6–7: one Google AI Pro subscription.
- Quota was the real budget. One free account (100% weekly) burned in roughly 18–38 minutes with four seats active. Iteration 6, the first Pro sprint, took weekly quota 100% → 73% and committed Stage 1 and Stage 2 in about an hour, then stalled permanently when the five-hour quota hit 0%. Iteration 7 kept working across five-hour resets: weekly 74% → 4% (reset 24 December), Stage 1–3 committed, Stage 4 tests accepted, Stage 4 code implemented uncommitted. `usage.json` records the model, quota, and host for the submitted run; the Antigravity harness does not appear in the organisers' token-usage tooling, so quota percentages are the measured spend.

## What failed, and how the factory caught a bad result

Seven iterations. Iterations 1–5 died on quota walls and on a hard pattern we proved the hard way: after any restart, account rotation, or quota exhaustion, queued seat handoffs were never redelivered — seats woke up, work did not resume. Iteration 6 reached Stage 2 in about an hour on Pro quota, then stalled permanently at the five-hour wall; the reset did not revive it. Iteration 7, dispatched fresh, broke the pattern: it kept working across five-hour quota resets until weekly quota, not a stall, stopped it at 4%. The response to every stall was a fresh room and a fresh repo — never steering.

The factory also caught its own bad output. In iteration 6, a cross-ecosystem exact-tie regression test for `POST /plans` exposed a wrong shared-bundle tie-break order in the planner. The Test Author's test caught it, the Planner fixed the key order — (ecosystem, package) before version — and both the test and the fix were committed (`665c726`, `92652f3`). Nobody outside the room touched it: the evidence loop caught and repaired its own bad result.

Lessons: quota is fuel, not an operational detail; restarts sever handoffs, so dispatch fresh rather than reviving; generic mandates plus cross-seat acceptance make failures visible in the room instead of hidden.

## Submission checklist

- [x] Room transcript exported in full as `room.json` (21,054 messages, unmodified download)
- [x] Service re-verified from a fresh clone: `harness check` 0 problems; isolated harness claims Stage 1–4 at 100%
- [x] This file completed (crew runtimes/models, run, costs, failures, reuse, stand-up steps)
- [x] Video recorded within the limit (3:55) with the BAND room recording: https://youtu.be/G24ntTcMYmg
- [x] PDF presentation prepared (8 pages)
- [x] Submission sent 21 December 2026 and verified as Submitted
