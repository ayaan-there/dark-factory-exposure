# Exposure service — stage 1

Build the image:

    docker build -t exposure-stage-1 .

Start the service:

    docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1

The service reads `PORT` and serves the HTTP API on `0.0.0.0:8080`.

State (teams, deployments, releases, advisories, scans, exposures, plans,
idempotency responses and the highest accepted day) is persisted to `state.json`
next to `app.py` on every change and fsynced, so it survives a container restart,
including one that kills the process with no warning (spec §2).

Endpoints: `GET /health`; `POST /_test/reset`, `POST /_test/export`,
`POST /_test/import`; and the authenticated API from
`challenges/exposure/spec/stage-1.md` (§5–§11).
