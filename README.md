# Tung Tung Factory — a lights-out coding factory on BAND

This repository is the submission repo of **Tung Tung Factory** for the **Dark Factory Hackathon** (Starfield Labs × BAND, December 2026): a band of autonomous coding-agent seats that takes a software task from a single posted job to a finished, tested service with **no human steering** along the way.

The human designed the band beforehand, posted the job, and exported the room afterwards. Everything in between — planning, building, testing, accepting — was done by the seats, in the room, in writing.

## Layout

```
mandates/        The four seat mandates (generic by design — see below),
                 one file per seat, named after the seat as the room shows it
FACTORY.md       The factory described: crew, routing, handoff protocol,
                 evidence and acceptance rules, escalation, lights-out setup,
                 measured costs, failures, and how to stand it up again
room.json        The exported BAND room transcript of the submitted run
                 (full-session download, 21,054 messages, unmodified)
usage.json       Model, quota, and host record for the submitted run
stage-1/ … stage-4/
                 The produced Exposure service, one complete, buildable
                 folder per stage, each with its Dockerfile and RUN.md
```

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

The design of the run, its measured costs, and its failures are documented in `FACTORY.md`.

## The run

- **Task**: Exposure — a backend that tracks what software a fleet runs, which advisories expose it, and which upgrades to do each day, built in four cumulative stages.
- **Submitted run**: iteration 7, dispatched 17 December 2026, 17:36 WIB (UTC+7) with a single human job post. No steering after dispatch. Earlier iterations (1–6) died on quota walls and on handoffs that were never redelivered after a restart; the response to every stall was a fresh room and a fresh repo — never steering. The full, honest history is in `FACTORY.md`.
- **Results**: Stage 1, 2, and 3 committed by the factory (Stage 3: `32fdec3`); the Stage 4 test suite was committed (`03ce5dc`) and accepted by the Reviewer on 18 December, 03:25 WIB; the Stage 4 code was implemented in-repo before weekly quota ran to 4%. Verified 21 December from a fresh clone: `harness check` passes with 0 problems, and the organisers' harness in isolated mode (clean containers, no outbound network) claims all four stages at 100% share.
- **Video**: https://youtu.be/G24ntTcMYmg — a 3:55 walkthrough, including the recording of the BAND room that produced the solution.

## Verify it yourself

Clone this repository, then run the organisers' harness against the clone: `harness check` (0 problems on our 21 December run) and `harness run --mode isolated`. Each stage folder also stands alone: follow its `RUN.md` to build and start that stage's service from a clean container with no outbound network.

## Rules this repo respects

- No API keys or credentials are committed anywhere; seats authenticate via environment variables and local config outside this repo.
- `room.json` is the complete record of the submitted run — including the stalls and blocks, not just the highlights.
- The code under `stage-1/` … `stage-4/` is the band's work, left as the seats produced it; the human wrote only this README, `FACTORY.md`, the mandates, and the job post.
