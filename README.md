# Exposure — stage 1 service (submission)

This repository holds one standalone stage folder per stage, each a complete HTTP
service implementing the Exposure challenge's `challenges/exposure/spec/stage-N.md`.

## Stage 1

- `stage-1/app.py` — Python stdlib HTTP service (`ThreadingHTTPServer`), standard
  library only, no runtime dependencies, no outbound network at run time.
- `stage-1/Dockerfile` — `python:3.12-alpine`, copies `app.py`, `ENV PORT=8080`,
  `CMD ["python", "-u", "app.py"]`. Binds `0.0.0.0:$PORT`.
- `stage-1/RUN.md` — build then start command.
- `stage-1/state.json` — durable state, created on first change (gitignored).

Acceptance (from the repo root, WSL bash):

    python -m harness run --track exposure --repo . --stage 1 --mode isolated --out <fresh dir>

## Auth tokens

`feed`, `scanner` and `ops` tokens come from the reset fixture. Teams authenticate as
`team-token-<team_id>`. No credentials are committed to this repo.

## Security

No secrets or credentials are stored in the repository. The service never makes
outbound network requests at run time.
