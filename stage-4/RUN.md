# Exposure service - stage 4

Build the image:

    docker build -t exposure-stage-4 .

Start the service:

    docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4

The service reads `PORT` and serves the HTTP API on `0.0.0.0:8080`.

State (teams, deployments, releases, advisories, scans, exposures, plans,
idempotency responses, acceptances and the highest accepted day) is persisted
to `state.json` next to `app.py` on every change and fsynced, so it survives a
container restart, including one that kills the process with no warning (spec
§2).

Endpoints: `GET /health`; `POST /_test/reset`, `POST /_test/export`,
`POST /_test/import`; and the authenticated API from
`challenges/exposure/spec/stage-4.md` (§5–§14), with stage-1 to stage-3
requirements continuing to apply.

Stage 4 adds advisory amendments and withdrawals, late exploit flags with
`since`, late scans (up to 14 days behind), reading what was known with the
`known` query parameter, accepted risk via `POST /acceptances`, and a starting
policy that leaves exposures accepted on the plan's day off the list.
