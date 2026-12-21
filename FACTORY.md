# Exposure service — factory notes

Stage 1 is a complete, standalone service in `stage-1/`: source, `Dockerfile`, run
instructions, no nested `.git`, no secrets, and no runtime outbound network dependence.

## How it works

- Every request is handled by `stage-1/app.py` (stdlib `ThreadingHTTPServer`) bound to
  `0.0.0.0:$PORT`.
- State is held in memory and persisted atomically to `stage-1/state.json` (write tmp,
  fsync, rename) on every change, so it survives a container restart including SIGKILL
  (spec §2).
- Auth: `Authorization: Bearer <token>` on every endpoint except `/health` and `/_test/*`.
  Tokens `feed`, `scanner`, `ops` and `team-token-<team_id>` come from the reset fixture.
  Ops rotates tokens with `POST /tokens`; the caller's idempotency scope follows the
  stable caller id across token rotation (spec §12).
- Errors are `{"error": {"code", "message"}}`. The first failing check wins: token,
  authorization, path ids, body, idempotency key, stale_time, then needed state (§4).
- Day/version/range rules follow spec §3; exposures follow §9 (fix_by bands, exploited,
  overdue); plans follow §1 rules 3–4 via the starting policy in §14; risk/summary follow
  §11; idempotency keys follow §12; export/import follow §13.

## Build and run

    docker build -t exposure-stage-1 stage-1
    docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1

See `stage-1/RUN.md` and `README.md`.
