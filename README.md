# Dark Factory — Exposure track

Submission for the Starfield × BAND "Dark Factory" hackathon (Exposure track,
4-stage backend).

Three Band seats — **Planner**, **Implementation**, **Reviewer** — ran a fully
autonomous build-and-review loop on an open-weight model
(`nvidia/nemotron-3.5-super-vl-120b-a12b`, served through the NVIDIA NIM hosted
API behind a local resilient proxy). One dispatch prompt started the loop; the
band worked the room with no steering from outside it.

**Result: all four stages pass.** Final Reviewer verdict, on the room log:

    commit 24e3e5075f3ccb58c7c4867ba0096b159ebd6b08 | PASS | stage 4

(stage 1: 8/8, stage 2: 26/26, stage 3: 6/6, stage 4: 6/6 on the Reviewer's own
acceptance run; `share: 1.0`, `highest_contiguous: 4`, `claimed_stage: 4`).

## How to read this repository

- `stage-1/` … `stage-4/` — one standalone HTTP service per stage: source,
  `Dockerfile`, `RUN.md`. Each folder is the previous stage carried forward and
  widened to the next spec. All code here was written by the Implementation
  seat; the team committed nothing under `stage-N/`.
- `mandates/` — the seat mandates, named after the seats as the room shows them.
  They are generic: a team building something else could run the same factory
  from them. Each names the harness, model and effort the seat actually ran.
- `FACTORY.md` — seat ownership and setup, design choices and what they cost,
  what failed and how the factory recovered, measured time and token spend, and
  how to stand the factory up again.
- `room.json` — the full room log ("Full Submission Run"), downloaded unchanged
  from the Band console. Every handoff, REJECT and PASS is in there; the git
  history and the room log are the teamwork evidence.
- `usage.json` — token counts per model for the run. The seats run on OpenCode,
  which `harness usage` does not read, so this file is computed from the local
  OpenCode session store and scoped to the three seat runtimes.

## Verify

From the challenge repo root (WSL bash):

    python -m harness check <this repo> --track exposure
    python -m harness run --track exposure --repo <this repo> --stage 4 --mode isolated --out <fresh dir>

The Reviewer's acceptance run that produced the PASS verdict is kept locally
under `runs/` (gitignored); its report is cited by message id in the room log.

## Team

- **ayaan-there** (operator): stood up the Band seats, the NIM proxy and the
  mandates, wrote `README.md` / `FACTORY.md` at submission time. Did not post
  in the room and committed no code under `stage-N/`.
- **Planner / Implementation / Reviewer**: the Band seats. OpenCode harness,
  open-weight model as above. They planned, built and reviewed the four stages
  in the room over ~10.5 hours, unassisted.
