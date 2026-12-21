"""Exposure service, stage 1.

Tracks which software deployments run, which published advisories they are exposed
to, and which upgrades to make each day with the maintenance slots available.

Implements challenges/exposure/spec/stage-1.md. Python standard library only. State is
held in memory and durably persisted to state.json next to this file on every change, so
it survives a container restart, including one that kills the process with no warning
(spec §2). No runtime outbound network access is required.
"""
from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")
DEFAULT_PORT = 8080

VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

# severity floor -> days to fix (spec §9)
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

ROLE_FEED = "feed"
ROLE_SCANNER = "scanner"
ROLE_OPS = "ops"
ROLE_TEAM = "team"

# (method, route-key) -> roles allowed to call (spec §5)
ENDPOINT_ROLES = {
    ("POST", "releases"): frozenset({ROLE_FEED}),
    ("POST", "advisories"): frozenset({ROLE_FEED}),
    ("POST", "exploited"): frozenset({ROLE_FEED}),
    ("POST", "scans"): frozenset({ROLE_SCANNER}),
    ("GET", "deployment"): frozenset({ROLE_TEAM, ROLE_OPS}),
    ("POST", "changes"): frozenset({ROLE_OPS}),
    ("GET", "advisory"): frozenset({ROLE_OPS}),
    ("POST", "tokens"): frozenset({ROLE_OPS}),
    ("GET", "exposures"): frozenset({ROLE_TEAM, ROLE_OPS}),
    ("POST", "plans"): frozenset({ROLE_OPS}),
    ("GET", "summary"): frozenset({ROLE_OPS}),
}

# endpoints that require an Idempotency-Key header (spec §12)
IDEMPOTENT = frozenset({
    ("POST", "releases"), ("POST", "advisories"), ("POST", "exploited"),
    ("POST", "scans"), ("POST", "changes"), ("POST", "tokens"), ("POST", "plans"),
})


class ValidationError(Exception):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def parse_version(text):
    if not isinstance(text, str) or not VERSION_RE.fullmatch(text):
        raise ValidationError("validation_failed", "not a version")
    return tuple(int(part) for part in text.split("."))


def inside(version_text, rng):
    """Whether `version_text` lies inside range `rng` (spec §3)."""
    at = parse_version(version_text)
    introduced = rng.get("introduced")
    fixed = rng.get("fixed")
    if introduced is not None and at < parse_version(introduced):
        return False
    if fixed is not None and at >= parse_version(fixed):
        return False
    return True


def fix_by_day(opened_day, severity):
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day


def weight_on(criticality, severity, exploited_day, day, due):
    """An open exposure's weight on `day` (spec §11)."""
    exploited = exploited_day is not None and exploited_day <= day
    late = day > due
    return criticality * severity * (10 if exploited else 1) * (5 if late else 1)


# ------------------------------------------------------------------ state

def new_state():
    return {
        "format": 1,
        "highest_accepted_day": 0,
        "teams": {},          # team_id -> token
        "token_to_caller": {},  # token -> stable caller_id (survives rotation, §12)
        "callers": {},          # caller_id -> {"role", "team_id", "current_token"}
        "ever_held": [],        # every token ever held or issued (token_taken)
        "current_token": {},    # "role\0team_id" -> current token
        "deployments": {},      # deployment_id -> {"team_id","criticality","windows","history"}
        "releases": {},         # package -> sorted list of released versions
        "advisories": {},       # advisory_id -> {...}
        "scans": {},            # deployment_id -> [(day, seq, {package: version}), ...]
        "latest_scan": {},      # deployment_id -> (day, {package: version})
        "exposures": {},        # "deployment_id/advisory_id" -> {...}
        "plans": {},            # day -> {"slots", "upgrades"}
        "idem": {},             # caller_id -> {key: {"path","body","status","payload"}}
    }


STATE = new_state()
LOCK = threading.RLock()


def load_state():
    global STATE
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                STATE = loaded
        except (OSError, ValueError):
            STATE = new_state()


def save_state_locked():
    """Persist state atomically and durably. Caller holds LOCK."""
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(STATE, handle, separators=(",", ":"))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, STATE_PATH)
    try:
        dir_fd = os.open(os.path.dirname(STATE_PATH) or ".", os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def caller_key(role, team_id):
    return f"{role}\0{team_id or ''}"


def ensure_caller(state, token, role, team_id):
    """Register `token` as a caller, returning its stable caller_id."""
    caller_id = state["token_to_caller"].get(token)
    if caller_id is None:
        caller_id = token
        state["token_to_caller"][token] = caller_id
        state["callers"][caller_id] = {
            "role": role, "team_id": team_id, "current_token": token,
        }
        state["ever_held"].append(token)
        state["current_token"][caller_key(role, team_id)] = token
    return caller_id


def running_version(deployment_id, package):
    scan = STATE["latest_scan"].get(deployment_id)
    if scan is None:
        return None
    return scan[1].get(package)


def latest_packages(deployment_id):
    scan = STATE["latest_scan"].get(deployment_id)
    if scan is None:
        return {}
    return scan[1]


def criticality_on(deployment_id, day):
    """A deployment's criticality at the end of `day` (spec §8, Changes)."""
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        return None
    best = None
    for change_day, criticality, _windows in dep["history"]:
        if change_day <= day and (best is None or change_day > best[0]):
            best = (change_day, criticality)
    return best[1] if best is not None else dep["criticality"]


def windows_on(deployment_id, day):
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        return None
    best = None
    for change_day, _criticality, windows in dep["history"]:
        if change_day <= day and (best is None or change_day > best[0]):
            best = (change_day, windows)
    return best[1] if best is not None else dep["windows"]


def oldest_closer(package, running_version_text, ranges):
    """Oldest released version newer than running that lies outside every range."""
    running = parse_version(running_version_text)
    best = None
    best_tuple = None
    for version_text in STATE["releases"].get(package, ()):
        version_tuple = parse_version(version_text)
        if version_tuple <= running:
            continue
        if any(inside(version_text, r) for r in ranges):
            continue
        if best_tuple is None or version_tuple < best_tuple:
            best = version_text
            best_tuple = version_tuple
    return best


def open_exposure(deployment_id, advisory_id, package, version, day, severity):
    key = f"{deployment_id}/{advisory_id}"
    existing = STATE["exposures"].get(key)
    if existing is not None:
        existing["version"] = version
        return
    STATE["exposures"][key] = {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "package": package,
        "version": version,
        "opened_day": day,
        "fix_by": fix_by_day(day, severity),
    }


def refresh_exposures_for(deployment_id, day):
    """Recompute the exposures a deployment is exposed to after a scan on `day`."""
    running = latest_packages(deployment_id)
    held = set()
    for package, version in running.items():
        for advisory_id, advisory in STATE["advisories"].items():
            if advisory["package"] != package:
                continue
            if any(inside(version, r) for r in advisory["ranges"]):
                held.add(advisory_id)
                open_exposure(deployment_id, advisory_id, package, version, day,
                              advisory["severity"])
    for advisory_id in [e["advisory_id"] for e in STATE["exposures"].values()
                        if e["deployment_id"] == deployment_id]:
        if advisory_id not in held:
            del STATE["exposures"][f"{deployment_id}/{advisory_id}"]


def expose_publish(advisory_id, day):
    """Open exposures for deployments already running a vulnerable package."""
    advisory = STATE["advisories"][advisory_id]
    package = advisory["package"]
    severity = advisory["severity"]
    for deployment_id in STATE["deployments"]:
        running = latest_packages(deployment_id)
        if package in running and any(inside(running[package], r)
                                      for r in advisory["ranges"]):
            open_exposure(deployment_id, advisory_id, package, running[package],
                          day, severity)


# ------------------------------------------------------------------ HTTP

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def fail(self, status, code, message=""):
        self.send_json(status, {"error": {"code": code, "message": message or code}})

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def authenticate(self):
        """Lock held by caller. Returns (caller_id, caller, error_status)."""
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None, None, 401
        token = header[len("Bearer "):]
        caller_id = STATE["token_to_caller"].get(token)
        if caller_id is None:
            return None, None, 401
        return caller_id, STATE["callers"][caller_id], None

    # ---- routing -----------------------------------------------------

    def route(self, method):
        path = urlparse(self.path).path
        segments = [s for s in path.rstrip("/").split("/") if s]

        with LOCK:
            # --- no-auth endpoints ---
            if method == "GET" and segments == ["health"]:
                return self.send_json(200, {"status": "ok"})
            if method == "POST" and len(segments) == 2 and segments[0] == "_test":
                name = segments[1]
                if name == "reset":
                    return self.do_reset()
                if name == "export":
                    return self.do_export()
                if name == "import":
                    return self.do_import()
                return self.fail(404, "not_found")

            # --- authenticated endpoints ---
            caller_id, caller, error = self.authenticate()
            if error:
                return self.fail(error, "unauthenticated")

            if method == "POST" and segments == ["tokens"]:
                return self.do_tokens(caller_id, caller)
            if method == "POST" and segments == ["releases"]:
                return self.do_releases(caller_id, caller)
            if method == "POST" and segments == ["advisories"]:
                return self.do_advisories(caller_id, caller)
            if (method == "POST" and len(segments) == 3
                    and segments[0] == "advisories" and segments[2] == "exploited"):
                return self.do_exploited(caller_id, caller, segments[1])
            if method == "GET" and len(segments) == 2 and segments[0] == "advisories":
                return self.do_get_advisory(caller_id, caller, segments[1])
            if (method == "POST" and len(segments) == 3
                    and segments[0] == "deployments" and segments[2] == "scans"):
                return self.do_scans(caller_id, caller, segments[1])
            if method == "GET" and len(segments) == 2 and segments[0] == "deployments":
                return self.do_get_deployment(caller_id, caller, segments[1])
            if (method == "POST" and len(segments) == 3
                    and segments[0] == "deployments" and segments[2] == "changes"):
                return self.do_changes(caller_id, caller, segments[1])
            if method == "GET" and segments == ["exposures"]:
                return self.do_get_exposures(caller_id, caller)
            if method == "POST" and segments == ["plans"]:
                return self.do_plans(caller_id, caller)
            if method == "GET" and segments == ["summary"]:
                return self.do_summary(caller_id, caller)
            return self.fail(404, "not_found")

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    # ---- no-auth handlers --------------------------------------------

    def do_reset(self):
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        try:
            teams = body["teams"]
            deployments = body["deployments"]
            feed_token = body["feed_token"]
            scanner_token = body["scanner_token"]
            ops_token = body["ops_token"]
        except (KeyError, TypeError):
            return self.fail(422, "validation_failed")
        if not isinstance(teams, list) or not isinstance(deployments, list):
            return self.fail(422, "validation_failed")
        for role_token in (feed_token, scanner_token, ops_token):
            if not isinstance(role_token, str) or not role_token:
                return self.fail(422, "validation_failed")

        state = new_state()
        state["highest_accepted_day"] = 0
        seen_team_ids = set()
        seen_deployment_ids = set()
        seen_tokens = set()
        for entry in teams:
            if not isinstance(entry, dict):
                return self.fail(422, "validation_failed")
            team_id = entry.get("team_id")
            token = entry.get("token")
            if not isinstance(team_id, str) or not ID_RE.fullmatch(team_id):
                return self.fail(422, "validation_failed")
            if not isinstance(token, str) or not token:
                return self.fail(422, "validation_failed")
            if team_id in seen_team_ids or token in seen_tokens:
                return self.fail(422, "validation_failed")
            seen_team_ids.add(team_id)
            seen_tokens.add(token)
            state["teams"][team_id] = token
            ensure_caller(state, token, ROLE_TEAM, team_id)
        for role, token in ((ROLE_FEED, feed_token), (ROLE_SCANNER, scanner_token),
                            (ROLE_OPS, ops_token)):
            if token in seen_tokens:
                return self.fail(422, "validation_failed")
            seen_tokens.add(token)
            ensure_caller(state, token, role, None)
        for entry in deployments:
            if not isinstance(entry, dict):
                return self.fail(422, "validation_failed")
            deployment_id = entry.get("deployment_id")
            team_id = entry.get("team_id")
            criticality = entry.get("criticality")
            windows = entry.get("windows")
            if not isinstance(deployment_id, str) or not ID_RE.fullmatch(deployment_id):
                return self.fail(422, "validation_failed")
            if team_id not in state["teams"]:
                return self.fail(422, "validation_failed")
            if not is_int(criticality) or not (1 <= criticality <= 5):
                return self.fail(422, "validation_failed")
            if (not isinstance(windows, list) or len(windows) == 0
                    or any(not is_int(w) or not (0 <= w <= 6) for w in windows)
                    or len(set(windows)) != len(windows)):
                return self.fail(422, "validation_failed")
            if deployment_id in seen_deployment_ids:
                return self.fail(422, "validation_failed")
            seen_deployment_ids.add(deployment_id)
            state["deployments"][deployment_id] = {
                "team_id": team_id,
                "criticality": criticality,
                "windows": list(windows),
                "history": [(0, criticality, list(windows))],
            }
        global STATE
        STATE = state
        save_state_locked()
        return self.send_json(204, None)

    def do_export(self):
        snapshot = json.loads(json.dumps(STATE))
        return self.send_json(200, snapshot)

    def do_import(self):
        body = self.read_body()
        if body is None or not isinstance(body, dict):
            return self.fail(422, "validation_failed")
        required = ("highest_accepted_day", "teams", "token_to_caller", "callers",
                    "ever_held", "current_token", "deployments", "releases",
                    "advisories", "scans", "latest_scan", "exposures", "plans", "idem")
        if any(key not in body for key in required):
            return self.fail(422, "validation_failed")
        global STATE
        STATE = body
        save_state_locked()
        return self.send_json(204, None)

    # ---- authenticated helpers ---------------------------------------

    def _key_and_path(self):
        key = self.headers.get("Idempotency-Key")
        path = urlparse(self.path).path
        return key, path

    def _idem_check(self, caller_id, key, path, body):
        """Idempotency (spec §12).

        Returns (status, payload) to replay, or None to proceed. A missing or invalid
        key is 422 validation_failed. Keys are scoped to the stable caller id, not the
        current token (§12). Lock held by caller.
        """
        if key is None or not isinstance(key, str) or not (1 <= len(key) <= 200):
            return (422, {"error": {"code": "validation_failed",
                                    "message": "validation_failed"}})
        records = STATE["idem"].setdefault(caller_id, {})
        record = records.get(key)
        if record is not None:
            if record["path"] == path and record["body"] == body:
                return record["status"], record["payload"]
            return (409, {"error": {"code": "idempotency_key_reuse",
                                    "message": "idempotency_key_reuse"}})
        return None

    def _idem_record(self, caller_id, key, path, body, status, payload):
        """Record the outcome under the caller's idempotency scope. Lock held by caller."""
        records = STATE["idem"].setdefault(caller_id, {})
        records[key] = {
            "path": path,
            "body": body,
            "status": status,
            "payload": payload,
        }

    def _accept_day(self, day):
        if day > STATE["highest_accepted_day"]:
            STATE["highest_accepted_day"] = day

    def _respond(self, caller_id, key, path, body, status, payload):
        """Record an idempotent outcome, persist, and send. Lock held by caller."""
        self._idem_record(caller_id, key, path, body, status, payload)
        save_state_locked()
        self.send_json(status, payload)

    # ---- POST /tokens (ops) ------------------------------------------

    def do_tokens(self, caller_id, caller):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        has_role = "role" in body
        has_team = "team_id" in body
        if has_role == has_team:
            return self.fail(422, "validation_failed")
        if has_role:
            role = body["role"]
            if role not in (ROLE_FEED, ROLE_SCANNER):
                return self.fail(422, "validation_failed")
            target_team = None
            target_key = caller_key(role, None)
        else:
            team_id = body["team_id"]
            if not isinstance(team_id, str) or not ID_RE.fullmatch(team_id):
                return self.fail(422, "validation_failed")
            if team_id not in STATE["teams"]:
                return self.fail(404, "not_found")
            role = ROLE_TEAM
            target_team = team_id
            target_key = caller_key(ROLE_TEAM, team_id)
        token = body.get("token")
        day = body.get("day")
        if not isinstance(token, str) or not token:
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("role", "team_id", "token", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if token in STATE["ever_held"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "token_taken", "message": "token_taken"}})

        old_token = STATE["current_token"].get(target_key)
        target_caller_id = None
        if old_token is not None:
            target_caller_id = STATE["token_to_caller"].get(old_token)
        if target_caller_id is None:
            target_caller_id = token
        STATE["token_to_caller"][token] = target_caller_id
        STATE["callers"][target_caller_id] = {
            "role": role, "team_id": target_team, "current_token": token,
        }
        STATE["ever_held"].append(token)
        STATE["current_token"][target_key] = token
        if old_token is not None and old_token in STATE["token_to_caller"]:
            del STATE["token_to_caller"][old_token]
        self._accept_day(day)
        payload = {"token": {"team_id": target_team, "day": day}}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- POST /releases (feed) ---------------------------------------

    def do_releases(self, caller_id, caller):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        package = body.get("package")
        version = body.get("version")
        day = body.get("day")
        if not isinstance(package, str) or not NAME_RE.fullmatch(package):
            return self.fail(422, "validation_failed")
        try:
            parse_version(version)
        except ValidationError:
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("package", "version", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        versions = STATE["releases"].setdefault(package, [])
        if version in versions:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_released",
                                            "message": "already_released"}})
        versions.append(version)
        versions.sort(key=parse_version)
        self._accept_day(day)
        payload = {"release": {"package": package, "version": version, "day": day}}
        return self._respond(caller_id, key, path, body, 201, payload)

    # ---- POST /advisories (feed) -------------------------------------

    def do_advisories(self, caller_id, caller):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        advisory_id = body.get("advisory_id")
        package = body.get("package")
        ranges = body.get("ranges")
        severity = body.get("severity")
        likelihood = body.get("likelihood")
        day = body.get("day")
        if not isinstance(advisory_id, str) or not ID_RE.fullmatch(advisory_id):
            return self.fail(422, "validation_failed")
        if not isinstance(package, str) or not NAME_RE.fullmatch(package):
            return self.fail(422, "validation_failed")
        if (not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10
                or any(not isinstance(r, dict) for r in ranges)):
            return self.fail(422, "validation_failed")
        for r in ranges:
            extra = {k for k in r if k not in ("introduced", "fixed")}
            if extra:
                return self.fail(422, "validation_failed")
            introduced = r.get("introduced")
            fixed = r.get("fixed")
            if introduced is not None:
                try:
                    parse_version(introduced)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if fixed is not None:
                try:
                    parse_version(fixed)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if (introduced is not None and fixed is not None
                    and parse_version(introduced) >= parse_version(fixed)):
                return self.fail(422, "validation_failed")
        if not is_int(severity) or not (0 <= severity <= 100):
            return self.fail(422, "validation_failed")
        if not is_int(likelihood) or not (0 <= likelihood <= 1000):
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("advisory_id", "package", "ranges",
                                              "severity", "likelihood", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if advisory_id in STATE["advisories"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_exists",
                                            "message": "already_exists"}})
        record = {
            "advisory_id": advisory_id, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood,
            "published_day": day, "exploited_day": None,
        }
        STATE["advisories"][advisory_id] = record
        expose_publish(advisory_id, day)
        self._accept_day(day)
        payload = {"advisory": dict(record)}
        return self._respond(caller_id, key, path, body, 201, payload)

    # ---- POST /advisories/{id}/exploited (feed) ----------------------

    def do_exploited(self, caller_id, caller, advisory_id):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        advisory = STATE["advisories"].get(advisory_id)
        if advisory is None:
            return self.fail(404, "not_found")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        day = body.get("day")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("day",)}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if advisory["exploited_day"] is not None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_exploited",
                                            "message": "already_exploited"}})
        advisory["exploited_day"] = day
        self._accept_day(day)
        payload = {"advisory": dict(advisory)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- GET /advisories/{id} (ops) ----------------------------------

    def do_get_advisory(self, caller_id, caller, advisory_id):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        advisory = STATE["advisories"].get(advisory_id)
        if advisory is None:
            return self.fail(404, "not_found")
        return self.send_json(200, {"advisory": dict(advisory)})

    # ---- POST /deployments/{id}/scans (scanner) ----------------------

    def do_scans(self, caller_id, caller, deployment_id):
        if caller["role"] != ROLE_SCANNER:
            return self.fail(403, "forbidden")
        dep = STATE["deployments"].get(deployment_id)
        if dep is None:
            return self.fail(404, "not_found")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        day = body.get("day")
        packages = body.get("packages")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        if not isinstance(packages, list):
            return self.fail(422, "validation_failed")
        seen_packages = set()
        parsed = []
        for entry in packages:
            if not isinstance(entry, dict):
                return self.fail(422, "validation_failed")
            package = entry.get("package")
            version = entry.get("version")
            if not isinstance(package, str) or not NAME_RE.fullmatch(package):
                return self.fail(422, "validation_failed")
            try:
                parse_version(version)
            except ValidationError:
                return self.fail(422, "validation_failed")
            if package in seen_packages:
                return self.fail(422, "validation_failed")
            seen_packages.add(package)
            released = STATE["releases"].get(package, [])
            if version not in released:
                return self.fail(409, "unknown_release")
            parsed.append((package, version))
        extra = {k for k in body if k not in ("day", "packages")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})

        packages_dict = {package: version for package, version in parsed}
        seq = len(STATE["scans"].setdefault(deployment_id, []))
        STATE["scans"][deployment_id].append((day, seq, dict(packages_dict)))
        STATE["latest_scan"][deployment_id] = (day, packages_dict)
        refresh_exposures_for(deployment_id, day)
        self._accept_day(day)
        payload = {"deployment": self._deployment_record(deployment_id)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- GET /deployments/{id} (team own, ops) -----------------------

    def do_get_deployment(self, caller_id, caller, deployment_id):
        dep = STATE["deployments"].get(deployment_id)
        if dep is None:
            return self.fail(404, "not_found")
        if caller["role"] == ROLE_TEAM and dep["team_id"] != caller["team_id"]:
            return self.fail(404, "not_found")
        return self.send_json(200, {"deployment": self._deployment_record(deployment_id)})

    def _deployment_record(self, deployment_id):
        dep = STATE["deployments"][deployment_id]
        day, packages = STATE["latest_scan"].get(deployment_id, (None, {}))
        return {
            "deployment_id": deployment_id,
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": [{"package": p, "version": v}
                         for p, v in sorted(packages.items())],
            "last_scan_day": day,
        }

    # ---- POST /deployments/{id}/changes (ops) ------------------------

    def do_changes(self, caller_id, caller, deployment_id):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        dep = STATE["deployments"].get(deployment_id)
        if dep is None:
            return self.fail(404, "not_found")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        day = body.get("day")
        criticality = body.get("criticality")
        windows = body.get("windows")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        provided = False
        new_criticality = dep["criticality"]
        new_windows = list(dep["windows"])
        if "criticality" in body:
            provided = True
            if not is_int(criticality) or not (1 <= criticality <= 5):
                return self.fail(422, "validation_failed")
            new_criticality = criticality
        if "windows" in body:
            provided = True
            if (not isinstance(windows, list) or len(windows) == 0
                    or any(not is_int(w) or not (0 <= w <= 6) for w in windows)
                    or len(set(windows)) != len(windows)):
                return self.fail(422, "validation_failed")
            new_windows = list(windows)
        if not provided:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("day", "criticality", "windows")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        dep["criticality"] = new_criticality
        dep["windows"] = new_windows
        dep["history"].append((day, new_criticality, list(new_windows)))
        self._accept_day(day)
        payload = {"deployment": self._deployment_record(deployment_id)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- GET /exposures (team/ops) -----------------------------------

    def do_get_exposures(self, caller_id, caller):
        deployment_id = None
        limit = 100
        after = None
        try:
            query = parse_qs(urlparse(self.path).query)
        except ValueError:
            return self.fail(422, "validation_failed")
        if "deployment_id" in query:
            deployment_id = query["deployment_id"][0]
        if "limit" in query:
            raw_limit = query["limit"][0]
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            if not (1 <= limit <= 500):
                return self.fail(422, "validation_failed")
        if "after" in query:
            after = query["after"][0]
        if deployment_id is not None:
            dep = STATE["deployments"].get(deployment_id)
            if dep is None:
                return self.fail(404, "not_found")
            if caller["role"] == ROLE_TEAM and dep["team_id"] != caller["team_id"]:
                return self.fail(404, "not_found")
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(parts):
                return self.fail(422, "validation_failed")

        accepted = STATE["highest_accepted_day"]
        rows = []
        for exposure in STATE["exposures"].values():
            if deployment_id is not None and exposure["deployment_id"] != deployment_id:
                continue
            advisory = STATE["advisories"][exposure["advisory_id"]]
            rows.append({
                "deployment_id": exposure["deployment_id"],
                "advisory_id": exposure["advisory_id"],
                "package": exposure["package"],
                "version": exposure["version"],
                "opened_day": exposure["opened_day"],
                "fix_by": exposure["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": accepted > exposure["fix_by"],
            })
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        if after is not None:
            after_dep, after_adv = after.split("/")
            rows = [r for r in rows
                    if (r["deployment_id"], r["advisory_id"]) > (after_dep, after_adv)]
        page = rows[:limit]
        has_more = len(rows) > limit
        return self.send_json(200, {"exposures": page, "has_more": has_more})

    # ---- POST /plans (ops) -------------------------------------------

    def do_plans(self, caller_id, caller):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        day = body.get("day")
        slots = body.get("slots")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        if not is_int(slots) or not (0 <= slots <= 1000):
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("day", "slots")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if day in STATE["plans"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_planned",
                                            "message": "already_planned"}})

        plan = self._compute_plan(day, slots)
        STATE["plans"][day] = {"slots": slots, "upgrades": list(plan["upgrades"])}
        self._accept_day(day)
        payload = {"plan": {"day": day, "slots": slots,
                            "upgrades": list(plan["upgrades"])}}
        return self._respond(caller_id, key, path, body, 201, payload)

    def _compute_plan(self, day, slots):
        """Starting policy from spec §14, following rules 3 and 4 of §1."""
        dow = day % 7
        candidates = []
        for key, exposure in STATE["exposures"].items():
            deployment_id = exposure["deployment_id"]
            advisory_id = exposure["advisory_id"]
            package = exposure["package"]
            dep = STATE["deployments"].get(deployment_id)
            if dep is None:
                continue
            if dow not in windows_on(deployment_id, day):
                continue
            running = running_version(deployment_id, package)
            if running is None:
                continue
            advisory = STATE["advisories"][advisory_id]
            closer = oldest_closer(package, running, advisory["ranges"])
            if closer is None:
                continue
            weight = weight_on(
                criticality_on(deployment_id, day), advisory["severity"],
                advisory["exploited_day"], day, exposure["fix_by"],
            )
            candidates.append((weight, deployment_id, advisory_id, exposure, closer))
        candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
        upgrades = []
        done = set()
        for _weight, deployment_id, _advisory_id, exposure, closer in candidates:
            if len(upgrades) >= slots:
                break
            pair = (deployment_id, exposure["package"])
            if pair in done:
                continue
            upgrades.append({"deployment_id": deployment_id,
                             "package": exposure["package"], "version": closer})
            done.add(pair)
        return {"day": day, "slots": slots, "upgrades": upgrades}

    # ---- GET /summary (ops) ------------------------------------------

    def do_summary(self, caller_id, caller):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        accepted = STATE["highest_accepted_day"]
        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for exposure in STATE["exposures"].values():
            advisory = STATE["advisories"][exposure["advisory_id"]]
            deployment_id = exposure["deployment_id"]
            dep = STATE["deployments"].get(deployment_id)
            if dep is None:
                continue
            open_exposures += 1
            if accepted > exposure["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited_open += 1
            risk += weight_on(
                criticality_on(deployment_id, accepted), advisory["severity"],
                advisory["exploited_day"], accepted, exposure["fix_by"],
            )
        return self.send_json(200, {
            "day": accepted,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        })


def main():
    load_state()
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.request_queue_size = 256
    server.daemon_threads = True
    print(f"exposure service listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
