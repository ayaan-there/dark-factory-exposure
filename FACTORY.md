# FACTORY.md — the dark factory behind this submission

One dispatch prompt, three Band seats, open-weight models, and a Reviewer that
refuses to take anyone's word for anything. This document says how the factory
is built, what it cost, what broke, and how it recovered — enough for another
team to stand the same factory up against a different problem.

## The seats

| Seat | Harness | Model | Effort | Owns |
|---|---|---|---|---|
| Planner | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` | high | Sequencing. Turns the job into ordered stages and small work items; writes handoffs; never builds. |
| Implementation | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` | high | Code. One work item per handoff, in the result repo, committed per fix. |
| Reviewer | OpenCode | `nvidia/nemotron-3.5-super-vl-120b-a12b` | high | Verification. Rebuilds from the committed revision, runs the acceptance command itself, posts one verdict per commit. |

All three run on the operator's Windows machine under Band Desktop; the model is
the NVIDIA NIM **hosted** API (`integrate.api.nvidia.com`) reached through a
local resilient proxy (Node.js, retry/backoff, 429 cooldowns, stream recovery)
on the same machine. No local GPU inference. Full token counts: `usage.json`.

## Setup (what another team would do)

1. Band Desktop; three seats, each an OpenCode-harness runtime with its own
   seat identity; direct `@handle` messages verified in both directions.
2. One model endpoint. We used a local proxy in front of the NIM hosted API
   because open-weight endpoints drop streams and 429 under load; the proxy
   retries, cools down on 429, and recovers interrupted streams. Point the
   seats' harness at it.
3. `mandates/` — three generic mandates, named after the seats, each starting
   with `Harness:` / `Model:` / `Provider:` / `Effort:`. Nothing in a mandate
   names a challenge, an endpoint or a field.
4. One room. One dispatch prompt carrying the whole track spec, the acceptance
   command, and the repo path. After that: hands off.

## Design choices, and what they cost

- **Generic mandates + a single dispatch.** The mandates describe the factory,
  not the problem; the spec goes in the room. Cost: the dispatch prompt is long
  and must be exact. Benefit: the same mandates run a different track unchanged,
  and no seat can be steered mid-run by re-editing its instructions.
- **The Reviewer verifies from evidence only.** It checks out the committed
  revision, builds the service image from that tree, and runs the acceptance
  command in a fresh output directory. It never trusts the builder's summary or
  the planner's say-so. One verdict per commit hash; it will not re-post a
  verdict for a commit it already judged. This is the control that made the
  factory honest — see "What failed" below: five bad revisions were caught
  because the Reviewer ran its own checks, every time.
- **Small work items, one builder run each.** Open-weight streams fail
  periodically (see the model choice below). A long builder run loses more when
  a stream drops; a work item that fits in one commit loses almost nothing. The
  Planner therefore never dispatches a "build the whole stage" item.
- **Handoffs carry the whole task in the room**: commit hash, base, acceptance
  command, requirement references, `@`-mentions. The room log is the teamwork
  evidence, so a handoff that requires reading the planner's head is a broken
  handoff.
- **No steering from outside the band.** The operator never posts into the
  room and never edits a seat's mandate or code mid-run. The room log is a
  clean record of what the band actually did.
- **Commit-per-fix, never amended.** Every REJECT is answered by a new commit.
  The history (9 commits, no rewrites) plus the room log is what the judges read
  as teamwork evidence.

## What failed, and how the factory recovered

This is the part the mandates are for. Nothing below was fixed by a human
editing code or steering the room.

1. **The band went silent — it was the infrastructure, not the agents.**
   A Band backend outage (5xx/403 from `app.band.ai`), a fresh provider session
   per reconnect, and growing context made every seat look dead. Diagnosed
   from the daemon log, not from the room. Recovery: Band re-delivered the
   un-acked turns and rehydrated the seats; the loop resumed. Lesson recorded
   in the factory: *silence is a symptom to diagnose, never a verdict of
   laziness.*
2. **Technical turn failures.** `ACP agent rejected a prompt; the turn failed`
   errors are Band↔harness failures, not agent refusals. Band re-delivers the
   un-acked turn; the seat picks up where it left off.
3. **Model choice, made during bring-up.** The first seats ran a smaller
   open-weight model (Inkling-2-small) in an earlier room: ~30% of streams
   completed, 51 recovered streams, constant stream drops. Before the submission run
   all seats were moved to Nemotron (~67% stream completion, ~3 s time to first
   token) behind the resilient proxy. Cost: one abandoned room and repo.
4. **Stage 3: the Reviewer caught a missing route.** Commit `43b35b9` was
   REJECTed — the requirement checklist named a route the service did not
   implement. Fix `6c5e1c8`, re-verified, PASS. The REJECT named the failed
   requirement; the fix came back through the room.
5. **Stage 4: three consecutive REJECTs before the PASS.**
   - `27a95c0` REJECT — late-scan and accepted-risk semantics wrong.
   - `26bbfbd` REJECT — reads were not moment-correct for late scans/exploits.
   - `fa36c0f` REJECT — `POST /plans` recomputed version ordering per request
     and blew the 1 s per-request budget.
   - `24e3e50` — cache the ordering within a plan call — **PASS**, on the
     Reviewer's own run: stage 4 6/6, stage 2 26/26 (the latency regression test
     included), stages 1 and 3 unregressed at 8/8 and 6/6.
   Each REJECT carried the failing requirement and the evidence; each fix was
   one commit; the loop closed itself.
6. **Environment mismatch, handled honestly.** Isolated-mode runs cannot take
   Windows host paths into the Linux runner, so the Reviewer ran the documented
   suites in host mode against the service image built from the commit — same
   service under test — and said so in the verdict rather than hiding it.
7. **One timing flake on final verification — left alone on purpose.** A full
   `--all` isolated run from the pushed clone hit `POST /plans: no response
   within 1 s` once: the same budget that earned the third stage-4 REJECT. The
   identical tree re-passed stage 4 immediately afterwards, and had already
   passed two earlier isolated runs and the Reviewer's host-mode run — four
   clean passes against one failure. The failure was a single request over the
   strict 1 s budget while the harness built four images and ran four
   cumulative suites on the same machine. The code was not touched: the fix is
   the band's, it is verified, and a 1 s per-request budget on a shared machine
   is inherently fragile.

## Measured time and spend

- **Wall time:** first seat message 2026-12-21T21:41:38Z → last turn complete
  2026-12-22T08:13:51Z ≈ **10 h 33 m**, including the backend-outage window and
  idle-runtime pauses. The room holds exactly the submitted run.
- **Output:** 9 seat commits; 4 stages; 7 formal Reviewer verdicts — 5 REJECT,
  2 PASS (stage 1 was accepted on a clean 8/8 harness run before the formal
  verdict loop started).
- **Tokens** (`usage.json`, 30 model sessions — Band mints a fresh session on
  every wake): input 8,912,850 · output 1,454,546 (383,385 text + 1,071,161
  reasoning) · cache reads 278,180,416.
- **Spend:** NVIDIA NIM hosted API, billed per token under the operator's NIM
  plan; `usage.json` carries the counts. Inference is hosted — the operator's
  machine runs Band Desktop, the three OpenCode seats, the proxy, and Docker for
  harness builds; no local model hardware.

## How the factory catches bad work

Three independent controls, all visible in the room log:

1. The Reviewer re-runs the acceptance command from the committed tree in a
   fresh directory — a green claim from the builder proves nothing.
2. One verdict per commit hash, with the failing requirement named per REJECT —
   no silent fixes, no verdict shopping.
3. The Planner will not dispatch the next stage until the current one has a PASS
   verdict on the room.

## Standing it up again

Copy `mandates/` (adjust the four header lines), create three seats and one
room, paste one dispatch prompt with the target spec and acceptance command,
and let the loop run. Download the full session from the Band console as
`room.json` when the work is done, run `harness check`, and push.
