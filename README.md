# Tung Tung Factory — a lights-out coding factory on BAND

This repository is the submission repo of **Tung Tung Factory** for the **Dark Factory Hackathon** (Starfield Labs × BAND, December 2026): a band of autonomous coding-agent seats that takes a software task from a single posted job to a finished, tested service with **no human steering** along the way.

The human designed the band beforehand, posted the job, and exported the room afterwards. Everything in between — planning, building, testing, accepting — was done by the seats, in the room, in writing.

## Layout

```
mandates/        The four seat mandates (generic by design — see below)
FACTORY.md       The factory described: crew, routing, handoff protocol,
                 evidence and acceptance rules, escalation, lights-out setup
room-export/     The exported BAND room transcript of the submitted run
REHEARSAL.md     The practice task we rehearsed with, and how we judged it
MANDATE-TEST.md  The organisers' mandate test, applied to each mandate
```

The produced service and its code: TODO — link/location after the run.

## How the factory was designed

Four seats, chosen so that their interests conflict productively:

- **Planner** — owns the plan and the room board; builds nothing; its plan must be confirmed by another seat before work starts.
- **Implementer** — builds; must keep the service runnable from a clean container with no outbound network at every handoff.
- **Test Author** — turns acceptance criteria into runnable tests; its tests are checked by the Implementer actually running them.
- **Reviewer** — accepts or blocks every item, only on evidence posted in the room; personally runs the clean-container smoke test; produces no project work, so its acceptance is always independent.

Three rules do most of the work:

1. **No seat accepts its own work.** Every acceptance crosses seats and is recorded in the room.
2. **Evidence or it didn't happen.** Test output, build output, smoke-test output — posted, not claimed.
3. **Blockers escalate to another seat, never to a human.** A blocked seat states its assumption, takes the safest reversible option, flags it, and keeps working. Nothing waits for a person, because during the run there is no person to wait for.

The mandates are **generic on purpose** — they contain no detail about any specific task, and are written to pass the organisers' test: another team building something completely different could use them as they are. All task detail lives in the job posted into the room, never in a mandate.

The design of the run, the rehearsal, and the mandate-test results are documented in `FACTORY.md`, `REHEARSAL.md`, and `MANDATE-TEST.md`.

## The run

- **Task**: TODO — revealed about two days before kick-off; summarised in `FACTORY.md` after the run.
- **Video**: TODO — link to the ≤5-minute walkthrough, which includes the recording of the BAND room that produced the solution.
- **Results**: TODO — stages passed and final state, after the run.

## Rules this repo respects

- No API keys or credentials are committed anywhere; seats authenticate via environment variables and local config outside this repo.
- The room transcript in `room-export/` is the complete record of the submitted run — including the stalls and blocks, not just the highlights.
