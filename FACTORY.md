# FACTORY.md — Tung Tung Factory

A lights-out coding factory on BAND: a band of autonomous agent seats that plan, build, test, and review a piece of software from start to finish with **no human steering** after the job is posted. Designed for the Dark Factory Hackathon (Starfield Labs × BAND), December 2026.

Team: **Tung Tung Factory** — one human (team leader: gepewe1), four agent seats. The human designs the band before the run, posts the job, and afterwards exports the room and submits. During the run, the human only watches.

## The crew

| Seat | Mandate | Owns | Runtime / model |
|---|---|---|---|
| Planner | `mandates/planner.md` | The plan and the room board. Opens and closes the run. Builds nothing. | Antigravity CLI 1.5.25 via ACP (`agy acp`), Google account subscription; per-seat model choice settled at rehearsal debrief |
| Implementer | `mandates/implementer.md` | The build. Keeps the service runnable from a clean container with no outbound network. | Antigravity CLI 1.5.25 via ACP; same subscription |
| Test Author | `mandates/test-author.md` | Tests that encode the acceptance criteria; triage of every failure. | Antigravity CLI 1.5.25 via ACP; same subscription |
| Reviewer | `mandates/reviewer.md` | Acceptance. Confirms the plan, accepts or blocks every item on evidence, runs the clean-container smoke test. Builds nothing. | Antigravity CLI 1.5.25 via ACP; same subscription |

Seats may share a runtime and a model; what separates them is the mandate.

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
- TODO: list any open-source libraries, models, or earlier tools the run itself used.

## The run

- **Task summary**: TODO — the task is revealed about two days before kick-off; summarise it here after the run.
- **Stages and scoring**: TODO — as announced at kick-off.
- **Run log**: TODO — link the exported room transcript in `room-export/`; note start/end times and any stalls or blocks.
- **Results**: TODO — stages passed, final state of the service, link to the produced code.
- **Video**: TODO — link the ≤5-minute walkthrough (must contain the BAND room recording).

## Submission checklist

- [ ] Room transcript exported into `room-export/` immediately after the run (free-tier retention is 2 weeks)
- [ ] Service re-verified from a clean container with no outbound network
- [ ] This file completed (crew runtimes/models, run sections, reuse list)
- [ ] Video recorded and within the time limit
- [ ] PDF presentation prepared
- [ ] Submission form sent before the deadline (Tue 22 Dec 2026, 00:00 WIB)
