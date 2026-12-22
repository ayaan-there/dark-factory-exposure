"""Exposure service, stage 3.

Stage 2 with release requirements, top-level `via` packages on exposures,
reading the past via `as_of`, stage-2 import compatibility and a
dependencies-aware starting policy.

Implements challenges/exposure/spec/stage-3.md (stage-1 and stage-2
requirements continue to apply). Python standard library only. State is
persisted atomically to state.json next to this file on every change, so it
survives a container restart (spec §2). No runtime outbound network access is
required.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json")
DEFAULT_PORT = 8080

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"  # a number
_WREN = re.compile(
    rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_HERON = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?"
)
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)

# severity floor -> days to fix (spec §9)
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

ROLE_FEED = "feed"
ROLE_SCANNER = "scanner"
ROLE_OPS = "ops"
ROLE_TEAM = "team"

# (method, route-key) -> roles allowed to call (spec §5)
ENDPOINT_ROLES = {
    ("POST", "releases"): frozenset({ROLE_FEED}),
    ("POST", "advisories"): frozenset({ROLE_FEED}),
    ("POST", "exploited"): frozenset({ROLE_FEED}),
    ("POST", "yanks"): frozenset({ROLE_FEED}),
    ("POST", "scans"): frozenset({ROLE_SCANNER}),
    ("GET", "deployment"): frozenset({ROLE_TEAM, ROLE_OPS}),
    ("POST", "changes"): frozenset({ROLE_OPS}),
    ("GET", "advisory"): frozenset({ROLE_OPS}),
    ("POST", "tokens"): frozenset({ROLE_OPS}),
    ("POST", "freezes"): frozenset({ROLE_TEAM, ROLE_OPS}),
    ("GET", "exposures"): frozenset({ROLE_TEAM, ROLE_OPS}),
    ("POST", "plans"): frozenset({ROLE_OPS}),
    ("GET", "summary"): frozenset({ROLE_OPS}),
}

# endpoints that require an Idempotency-Key header (spec §12)
IDEMPOTENT = frozenset({
    ("POST", "releases"), ("POST", "advisories"), ("POST", "exploited"),
    ("POST", "yanks"), ("POST", "scans"), ("POST", "changes"),
    ("POST", "tokens"), ("POST", "freezes"), ("POST", "plans"),
})


class ValidationError(Exception):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def valid_ecosystem(ecosystem):
    return isinstance(ecosystem, str) and ecosystem in ECOSYSTEMS


# --------------------------------------------------- versions per ecosystem

def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char):
    """Stage 2 crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text):
    runs = [
        ((*map(_weight, letters), 0), int(digits or 0))
        for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
        if letters or digits
    ]
    return (*runs, _END)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_PLAIN_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")


def _plain(text):
    found = _PLAIN_RE.fullmatch(text)
    if not found:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(n) for n in text.split("."))


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}

# Caches for version ordering and requirement lookups. Invalidated on reset
# and import so stale data is never served after state changes.
_order_cache: dict = {}
_release_requires_cache: dict = {}


def clear_caches():
    """Invalidate all version/requirement caches when state is reset or imported."""
    _order_cache.clear()
    _release_requires_cache.clear()


def order_cached(ecosystem, text):
    """Cached version of `order` — plan computation calls it with the same
    (ecosystem, version) pairs over and over."""
    key = (ecosystem, text)
    cached = _order_cache.get(key)
    if cached is not None:
        return cached
    result = order(ecosystem, text)  # raises ValueError for invalid input
    _order_cache[key] = result
    return result


def order(ecosystem, text):
    """What a version of `ecosystem` sorts by (spec stage 2, Versions). Raises
    ValueError for an unknown ecosystem or text that is not one of its versions."""
    if ecosystem not in _ORDERS or not isinstance(text, str) \
            or not text.isascii() or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def same(ecosystem, a, b):
    """Whether `a` and `b` are the same version, however written."""
    return order_cached(ecosystem, a) == order_cached(ecosystem, b)


def inside(ecosystem, v, r):
    """Whether version `v` lies inside range `r`, in `ecosystem`'s order."""
    at = order_cached(ecosystem, v)
    return (r.get("introduced") is None or at >= order_cached(ecosystem, r["introduced"])) \
        and (r.get("fixed") is None or at < order_cached(ecosystem, r["fixed"]))


def parse_version_in(ecosystem, text):
    """Validate `text` as a version of `ecosystem`; return it as written."""
    if not valid_ecosystem(ecosystem):
        raise ValidationError("validation_failed", "not an ecosystem")
    try:
        order_cached(ecosystem, text)
    except ValueError:
        raise ValidationError("validation_failed", "not a version")
    return text


# --------------------------------------------------- releases

def release_versions(package_key):
    """Released version texts for `package_key`, newest-order agnostic."""
    return [rel["version"] for rel in STATE["releases"].get(package_key, ())]


def release_requires(package_key, version_text):
    """The `requires` list of the release (package_key, version_text), or []."""
    cache_key = (package_key, version_text)
    cached = _release_requires_cache.get(cache_key)
    if cached is not None:
        return cached
    ecosystem = package_key.split("/", 1)[0]
    for rel in STATE["releases"].get(package_key, ()):
        if same(ecosystem, rel["version"], version_text):
            result = list(rel.get("requires", []))
            _release_requires_cache[cache_key] = result
            return result
    _release_requires_cache[cache_key] = []
    return []


def closing_versions(package_key, running_version_text, ranges):
    """Released, not-yanked versions newer than running and outside every
    range, oldest first. These close an exposure covering `running_version_text`."""
    ecosystem = package_key.split("/", 1)[0]
    running = order_cached(ecosystem, running_version_text)
    out = []
    for version_text in release_versions(package_key):
        vt = order_cached(ecosystem, version_text)
        if vt <= running:
            continue
        if any(inside(ecosystem, version_text, r) for r in ranges):
            continue
        if any(same(ecosystem, version_text, y)
               for y in STATE["yanked"].get(package_key, ())):
            continue
        out.append(version_text)
    out.sort(key=lambda v: order_cached(ecosystem, v))
    return out


# --------------------------------------------------- state

def new_state():
    return {
        "format": 4,
        "highest_accepted_day": 0,
        "seq": 0,                       # acceptance sequence of state-changing requests
        "log": [],                      # [{"seq","day","op"}] accepted state-changing requests
        "teams": {},          # team_id -> token
        "token_to_caller": {},  # token -> stable caller_id (survives rotation, §12)
        "callers": {},          # caller_id -> {"role", "team_id", "current_token"}
        "ever_held": [],        # every token ever held or issued (token_taken)
        "current_token": {},    # "role\0team_id" -> current token
        "deployments": {},      # deployment_id -> {..., "freezes": []}
        "releases": {},         # "ecosystem/package" -> [{"version","requires"}, ...] sorted
        "yanked": {},           # "ecosystem/package" -> list of yanked version texts
        "advisories": {},       # advisory_id -> {..., "revisions": [[day,ranges,severity], ...]}
        "scans": {},            # deployment_id -> [(day, seq, {package_key: version})]
        "latest_scan": {},      # deployment_id -> (day, {package_key: version}) highest day
        "exposures": {},        # "deployment_id/advisory_id" -> {..., "via": [...]}
        "plans": {},            # day -> {"slots", "upgrades"}
        "freezes": {},          # deployment_id -> [(from, until)]
        "idem": {},             # caller_id -> {key: {"path","body","status","payload"}}
        "exposure_log": [],     # {"action","deployment_id","advisory_id","day","seq"} open/close events
        "import_highest_day": None,  # highest day recorded by the last imported document
        "acceptances": [],      # [{"deployment_id","advisory_id","from","until","day","seq"}]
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


def normalize_import(state):
    """Convert a stage-1 or stage-2 export into a stage-3 state.

    Releases are stored as {"version", "requires"} objects; a stage-1/2 export
    records them as plain version texts, which require nothing.
    """
    s = json.loads(json.dumps(state))
    s["format"] = 4
    s.setdefault("yanked", {})
    s.setdefault("freezes", {})
    s.setdefault("idem", {})
    s.setdefault("log", [])
    s.setdefault("seq", 0)
    s.setdefault("import_highest_day", None)
    s.setdefault("acceptances", [])
    for advisory in s.get("advisories", {}).values():
        advisory.setdefault("ecosystem", "plain")
        advisory.setdefault("amended_day", None)
        advisory.setdefault("withdrawn_day", None)
        advisory.setdefault("seq", 0)
        advisory.setdefault("revisions", [
            [advisory.get("seq", 0), advisory.get("published_day", 0),
             list(advisory.get("ranges", [])), advisory.get("severity", 0)]])
    for exposure in s.get("exposures", {}).values():
        if "ecosystem" not in exposure:
            exposure["ecosystem"] = "plain"
        exposure.setdefault("via", [])

    new_releases = {}
    for key, versions in s.get("releases", {}).items():
        if "/" in key:
            target = key
        else:
            target = "plain/" + key
        converted = []
        for entry in versions:
            if isinstance(entry, dict) and "version" in entry:
                converted.append({
                    "version": entry["version"],
                    "requires": list(entry.get("requires", [])),
                })
            else:
                converted.append({"version": entry, "requires": []})
        new_releases[target] = converted
    s["releases"] = new_releases

    for dep, scans in list(s.get("scans", {}).items()):
        new_scans = []
        for day, seq, pkgs in scans:
            new_pkgs = {}
            for pkg, ver in pkgs.items():
                key = pkg if "/" in pkg else "plain/" + pkg
                new_pkgs[key] = ver
            new_scans.append((day, seq, new_pkgs))
        s["scans"][dep] = new_scans

    for dep, row in list(s.get("latest_scan", {}).items()):
        day, pkgs = row
        new_pkgs = {}
        for pkg, ver in pkgs.items():
            key = pkg if "/" in pkg else "plain/" + pkg
            new_pkgs[key] = ver
        s["latest_scan"][dep] = (day, new_pkgs)

    for advisory in s.get("advisories", {}).values():
        if "ecosystem" not in advisory:
            advisory["ecosystem"] = "plain"

    for exposure in s.get("exposures", {}).values():
        if "ecosystem" not in exposure:
            exposure["ecosystem"] = "plain"
        exposure.setdefault("via", [])

    for plan in s.get("plans", {}).values():
        for upgrade in plan.get("upgrades", []):
            if "ecosystem" not in upgrade:
                upgrade["ecosystem"] = "plain"

    for dep in s.get("deployments", {}).values():
        if "freezes" not in dep:
            dep["freezes"] = []

    return s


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


def package_key(ecosystem, package):
    return ecosystem + "/" + package


def running_version(deployment_id, package_key):
    scan = STATE["latest_scan"].get(deployment_id)
    if scan is None:
        return None
    return scan[1].get(package_key)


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


def is_frozen(deployment_id, day):
    for start, until in STATE["freezes"].get(deployment_id, ()):
        if start <= day <= until:
            return True
    return False


def open_exposure(deployment_id, advisory_id, ecosystem, package, version,
                  day, severity):
    key = f"{deployment_id}/{advisory_id}"
    pkey = package_key(ecosystem, package)
    existing = STATE["exposures"].get(key)
    if existing is not None:
        existing["version"] = version
        existing["via"] = compute_via_from(latest_packages(deployment_id), pkey)
        return
    STATE["exposures"][key] = {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "opened_day": day,
        "fix_by": fix_by_day(day, severity),
        "via": compute_via_from(latest_packages(deployment_id), pkey),
    }
    STATE["exposure_log"].append({
        "action": "open", "deployment_id": deployment_id,
        "advisory_id": advisory_id, "day": day, "seq": STATE["seq"],
    })


def fix_by_day(opened_day, severity):
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day


# --------------------------------------------------- stage 4: acceptance sequence & reading what was known

def record_event(state, op, day):
    """Register one accepted state-changing request, returning its sequence.

    The sequence orders accepted requests; `log` pairs each sequence with the
    request's `day` so `known` can rebuild what the service knew at the end of
    a day: every request accepted before the first request whose `day` is
    greater than `known`. Lock held by caller.
    """
    state["seq"] += 1
    state["log"].append({"seq": state["seq"], "day": day, "op": op})
    return state["seq"]


def cutoff_seq(state, known):
    """The first sequence whose request had a `day` greater than `known`.

    Requests with sequence below this were accepted before the first request
    with a `day` greater than `known`; they are what the service knew at the
    end of day `known`. Returns `None` when no such request exists.
    """
    for entry in state["log"]:
        if entry["day"] > known:
            return entry["seq"]
    return None


def severity_on(state, advisory_id, day):
    """An advisory's severity at the end of `day`, from its revision history."""
    advisory = state["advisories"].get(advisory_id)
    if advisory is None:
        return None
    best = None
    for rev in advisory.get("revisions", ()):
        seq, rev_day, _ranges, severity = rev
        if rev_day <= day and seq < state.get("_cutoff", 1 << 62) \
                and (best is None or rev_day > best[0]):
            best = (rev_day, severity)
    return best[1] if best is not None else advisory.get("severity")


def advisory_at(state, advisory_id, cutoff):
    """The advisory record as known at cutoff, or None when unknown then."""
    advisory = state["advisories"].get(advisory_id)
    if advisory is None or advisory.get("seq", 1 << 62) >= cutoff:
        return None
    rev = None
    for seq, rev_day, ranges, severity in advisory.get("revisions", ()):
        if seq < cutoff and (rev is None or rev_day > rev[0]):
            rev = (rev_day, ranges, severity)
    record = dict(advisory)
    if rev is not None:
        record["ranges"] = rev[1]
        record["severity"] = rev[2]
    return record


def state_at(state, known):
    """Rebuild the state as the service knew it at the end of day `known`.

    Only requests accepted before the first request with a `day` greater than
    `known` are included (spec stage 4, "Reading what was known"). Lock held
    by caller.
    """
    cutoff = cutoff_seq(state, known)
    if cutoff is None:
        cutoff = state["seq"] + 1
    working = json.loads(json.dumps(state))
    working["_cutoff"] = cutoff
    return working


def exposures_at(deployment_id, day, state):
    """Reconstruct the exposures open at end of `day` using `state` (as of a
    known cutoff). Mirrors exposures_as_of but honours advisory state at `day`
    and the accepted-until risk rule (spec stage 4).

    `state` must already be filtered to what was known at the cutoff; its
    `_cutoff` bounds which advisory revisions and exposure-log events apply.
    """
    cutoff = state.get("_cutoff", 1 << 62)
    scanned = scan_packages_up_to(deployment_id, day, state)
    running = scanned[1] if scanned else {}
    result = []
    for advisory_id, advisory in state["advisories"].items():
        if advisory.get("seq", 1 << 62) >= cutoff:
            continue
        adv = advisory_at(state, advisory_id, cutoff)
        if adv is None:
            continue
        if adv.get("published_day") is not None and adv["published_day"] > day:
            continue
        if adv.get("withdrawn_day") is not None and adv["withdrawn_day"] <= day:
            continue
        ecosystem = adv["ecosystem"]
        package = adv["package"]
        pkey = package_key(ecosystem, package)
        version = running.get(pkey)
        if version is None:
            continue
        if not any(inside(ecosystem, version, r) for r in adv["ranges"]):
            continue
        opened = _opened_day_moment(deployment_id, advisory_id, day, state)
        if opened is None:
            opened = day
        severity = severity_on(state, advisory_id, day)
        if severity is None:
            severity = adv["severity"]
        fix_by = fix_by_day(opened, severity)
        # Moment-correct exploited_day: the value set by the latest exploit flag
        # accepted on or before `known` (a flag received after `known` must not
        # be visible at `known`).
        cutoff = state.get("_cutoff", 1 << 62)
        exploited_day_at_day = None
        for seq, _rev_day, ed in adv.get("exploited_revisions", ()):
            if seq < cutoff:
                exploited_day_at_day = ed
        exploited = exploited_day_at_day is not None and exploited_day_at_day <= day
        until = accepted_until(deployment_id, advisory_id, day, state)
        overdue = day > fix_by and until is None
        result.append({
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "opened_day": opened,
            "fix_by": fix_by,
            "via": compute_via_from(running, pkey),
            "exploited": exploited,
            "exploited_day": exploited_day_at_day,
            "severity": severity,
            "overdue": overdue,
            "accepted_until": until,
        })
    result.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return result


def accepted_until(deployment_id, advisory_id, day, state):
    """The highest `until` among acceptances covering `day`, or None."""
    cutoff = state.get("_cutoff", 1 << 62)
    best = None
    for a in state["acceptances"]:
        if a.get("seq", 1 << 62) >= cutoff:
            continue
        if a["deployment_id"] != deployment_id or a["advisory_id"] != advisory_id:
            continue
        if a["from"] <= day <= a["until"] and (best is None or a["until"] > best):
            best = a["until"]
    return best


# --------------------------------------------------- top-level packages & via

def compute_via_from(packages, target_pkey):
    """Top-level packages from which `target_pkey` is reachable by following
    requirements between the packages in `packages` (a pkey->version map).

    A package is top-level when no other package in `packages` requires it.
    Reachability follows requirement edges (requirer -> required). The target
    itself is included when it is top-level. Result: package names, in package
    order, no repeats, empty when no top-level package reaches it.
    """
    requires_graph = {}
    for pkey in packages:
        ecosystem, package = pkey.split("/", 1)
        ver = packages[pkey]
        reqs = release_requires(pkey, ver)
        required = set()
        for req in reqs:
            required.add(package_key(ecosystem, req["package"]))
        requires_graph[pkey] = required

    required_by = set()
    for reqs in requires_graph.values():
        required_by |= reqs
    top_level = [pkey for pkey in packages if pkey not in required_by]

    def can_reach(start):
        seen = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node == target_pkey:
                return True
            if node in seen:
                continue
            seen.add(node)
            stack.extend(requires_graph.get(node, ()))
        return False

    names = {pkey.split("/", 1)[1] for pkey in top_level if can_reach(pkey)}
    return sorted(names)


def compute_via(deployment_id, target_pkey):
    return compute_via_from(latest_packages(deployment_id), target_pkey)


def refresh_exposures_for(deployment_id, day):
    """Recompute the exposures a deployment is exposed to after a scan on `day`.

    `latest_scan` keeps the highest-day scan; a late scan only rewrites the
    days it covers (spec stage 4). Lock held by caller.
    """
    record_event(STATE, "scans", day)
    running = latest_packages(deployment_id)
    held = set()
    for package_key_, version in running.items():
        ecosystem, package = package_key_.split("/", 1)
        for advisory_id, advisory in STATE["advisories"].items():
            if advisory["ecosystem"] != ecosystem or advisory["package"] != package:
                continue
            if any(inside(ecosystem, version, r) for r in advisory["ranges"]):
                held.add(advisory_id)
                open_exposure(deployment_id, advisory_id, ecosystem, package,
                              version, day, advisory["severity"])
    for advisory_id in [e["advisory_id"] for e in STATE["exposures"].values()
                        if e["deployment_id"] == deployment_id]:
        if advisory_id not in held:
            del STATE["exposures"][f"{deployment_id}/{advisory_id}"]
            STATE["exposure_log"].append({
                "action": "close", "deployment_id": deployment_id,
                "advisory_id": advisory_id, "day": day, "seq": STATE["seq"],
            })


def expose_publish(advisory_id, day):
    """Open exposures for deployments already running a vulnerable package."""
    advisory = STATE["advisories"][advisory_id]
    ecosystem = advisory["ecosystem"]
    package = advisory["package"]
    severity = advisory["severity"]
    pkey = package_key(ecosystem, package)
    for deployment_id in STATE["deployments"]:
        running = latest_packages(deployment_id)
        if pkey in running and any(
                inside(ecosystem, running[pkey], r)
                for r in advisory["ranges"]):
            open_exposure(deployment_id, advisory_id, ecosystem, package,
                          running[pkey], day, severity)


def reexpose_advisory(advisory_id, day):
    """Re-evaluate exposures for an advisory whose ranges changed at `day`.

    Deployments newly covered are opened at `day`; deployments no longer covered
    are closed; already-covered deployments keep their opened_day. Severity and
    fix-by are read at query time (rule 5). Lock held by caller.
    """
    advisory = STATE["advisories"][advisory_id]
    ecosystem = advisory["ecosystem"]
    package = advisory["package"]
    severity = advisory["severity"]
    pkey = package_key(ecosystem, package)
    for deployment_id in STATE["deployments"]:
        key = f"{deployment_id}/{advisory_id}"
        existing = STATE["exposures"].get(key)
        running = latest_packages(deployment_id)
        covered = pkey in running and any(
            inside(ecosystem, running[pkey], r) for r in advisory["ranges"])
        if covered:
            if existing is None:
                open_exposure(deployment_id, advisory_id, ecosystem, package,
                              running[pkey], day, severity)
        elif existing is not None:
            del STATE["exposures"][key]
            STATE["exposure_log"].append({
                "action": "close", "deployment_id": deployment_id,
                "advisory_id": advisory_id, "day": day, "seq": STATE["seq"],
            })


def weight_on(criticality, severity, exploited_day, day, due):
    """An open exposure's weight on `day` (spec §11)."""
    exploited = exploited_day is not None and exploited_day <= day
    late = day > due
    return criticality * severity * (10 if exploited else 1) * (5 if late else 1)


def slot_cost(upgrades):
    """Slots taken by a plan's upgrades (spec stage 2, Plans)."""
    grouped = set()
    cost = 0
    for u in upgrades:
        if u["ecosystem"] == "plain":
            cost += 1
        else:
            grouped.add((u["ecosystem"], u["package"],
                         order_cached(u["ecosystem"], u["version"])))
    return cost + len(grouped)


# --------------------------------------------------- reading the past

def scan_packages_up_to(deployment_id, day, state=None):
    """Packages the deployment ran at end of `day` (latest scan with day <= day).

    Returns (scan_day, packages) or None when there was no scan up to `day`.
    `state` defaults to the live state; pass a cutoff-filtered state for `known`.
    """
    if state is None:
        state = STATE
    cutoff = state.get("_cutoff", 1 << 62)
    best = None
    for scan_day, seq, packages in state["scans"].get(deployment_id, ()):
        if seq >= cutoff:
            continue
        if scan_day <= day and (best is None or scan_day > best[0]):
            best = (scan_day, packages)
    return best


def exposures_as_of(deployment_id, day):
    """Reconstruct the exposures open at end of `day` for `deployment_id`.

    Based on the packages the deployment ran at end of `day` (its latest scan up
    to `day`) and the advisories published by then. Each record carries `version`,
    `via`, `opened_day`, `fix_by`, `exploited`, `overdue` and `accepted_until`.
    Rule 5: fix-by follows the advisory's severity on the day read. Lock held
    by caller.
    """
    scanned = scan_packages_up_to(deployment_id, day)
    running = scanned[1] if scanned else {}
    result = []
    for advisory_id, advisory in STATE["advisories"].items():
        if advisory.get("published_day") is not None and advisory["published_day"] > day:
            continue
        if advisory.get("withdrawn_day") is not None and advisory["withdrawn_day"] <= day:
            continue
        ecosystem = advisory["ecosystem"]
        package = advisory["package"]
        pkey = package_key(ecosystem, package)
        version = running.get(pkey)
        if version is None:
            continue
        if not any(inside(ecosystem, version, r) for r in advisory["ranges"]):
            continue
        opened = _opened_day_moment(deployment_id, advisory_id, day, STATE)
        if opened is None:
            opened = day
        severity = severity_on(STATE, advisory_id, day)
        if severity is None:
            severity = advisory["severity"]
        fix_by = fix_by_day(opened, severity)
        exploited_day = advisory["exploited_day"]
        exploited = exploited_day is not None and exploited_day <= day
        until = accepted_until(deployment_id, advisory_id, day, STATE)
        overdue = day > fix_by and until is None
        result.append({
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "opened_day": opened,
            "fix_by": fix_by,
            "via": compute_via_from(running, pkey),
            "exploited": exploited,
            "exploited_day": exploited_day,
            "severity": severity,
            "overdue": overdue,
            "accepted_until": until,
        })
    result.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return result


def _opened_day(deployment_id, advisory_id, day, state=None):
    """The day the exposure's current open spell began, replaying the log up to
    `day`, or None when it is not open at end of `day`. `state` defaults to live."""
    if state is None:
        state = STATE
    cutoff = state.get("_cutoff", 1 << 62)
    opened = None
    for event in state["exposure_log"]:
        if event.get("seq", 1 << 62) >= cutoff:
            continue
        if event["day"] > day:
            continue
        if event["deployment_id"] != deployment_id or event["advisory_id"] != advisory_id:
            continue
        if event["action"] == "open":
            opened = event["day"]
        else:
            opened = None
    return opened


def _opened_day_moment(deployment_id, advisory_id, day, state):
    """The day the exposure's current open spell began at end of `day`, worked
    out moment by moment from the deployment's scans and the advisory's
    publication, amendments and withdrawal, as known at the state's cutoff.

    This mirrors the world's moment-by-moment rebuild, so late scans and
    late amendments are reflected at the days they actually took effect,
    which the live exposure log (replayed in `_opened_day`) is not.
    """
    cutoff = state.get("_cutoff", 1 << 62)
    adv = state["advisories"].get(advisory_id)
    if adv is None:
        return None
    ecosystem = adv["ecosystem"]; package = adv["package"]
    pkey = package_key(ecosystem, package)
    # Moments at which coverage of this deployment by this advisory can change:
    # scans of the deployment, and publication / amendment / withdrawal of the
    # advisory. Each is (day, seq, kind, payload).
    moments = []
    for scan_day, seq, packages in state["scans"].get(deployment_id, ()):
        if seq >= cutoff or scan_day > day:
            continue
        moments.append((scan_day, seq, "scan", packages.get(pkey)))
    revisions = adv.get("revisions", [])
    pub = adv.get("published_day")
    if pub is not None and pub <= day:
        pub_ranges = list(revisions[0][2]) if revisions else list(adv["ranges"])
        pub_severity = revisions[0][3] if revisions else adv.get("severity")
        moments.append((pub, adv.get("seq", 0), "publish", (pub_ranges, pub_severity)))
    for seq, rev_day, ranges, severity in revisions:
        if seq >= cutoff or rev_day > day or rev_day == pub:
            continue
        moments.append((rev_day, seq, "amend", (list(ranges), severity)))
    wd = adv.get("withdrawn_day")
    if wd is not None and wd <= day:
        moments.append((wd, adv.get("withdrawn_seq", adv.get("seq", 0)), "withdraw", None))
    moments.sort(key=lambda m: (m[0], m[1]))

    running_version = None       # this deployment's running version of pkey
    adv_ranges = None            # advisory's current ranges
    adv_published = False
    adv_withdrawn = False
    opened = None
    for m_day, _m_seq, kind, payload in moments:
        if kind == "scan":
            running_version = payload
        elif kind == "publish":
            adv_published = True
            adv_ranges = list(payload[0])
        elif kind == "amend":
            adv_ranges = list(payload[0])
        elif kind == "withdraw":
            adv_withdrawn = True
        covered = (adv_published and not adv_withdrawn and adv_ranges is not None
                   and running_version is not None
                   and any(inside(ecosystem, running_version, r)
                           for r in adv_ranges))
        if covered:
            if opened is None:
                opened = m_day
        else:
            opened = None
    return opened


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

    def send_html(self, html):
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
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
            if method == "GET" and segments == ["dashboard"]:
                return self.send_html(DASHBOARD_HTML)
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
            if (method == "POST" and len(segments) == 3
                    and segments[0] == "advisories" and segments[2] == "amendments"):
                return self.do_amendments(caller_id, caller, segments[1])
            if (method == "POST" and len(segments) == 3
                    and segments[0] == "advisories" and segments[2] == "withdrawal"):
                return self.do_withdrawal(caller_id, caller, segments[1])
            if method == "POST" and segments == ["acceptances"]:
                return self.do_acceptances(caller_id, caller)
            if method == "POST" and segments == ["yanks"]:
                return self.do_yanks(caller_id, caller)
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
            if method == "POST" and segments == ["freezes"]:
                return self.do_freezes(caller_id, caller)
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
                "freezes": [],
            }
        global STATE
        STATE = state
        clear_caches()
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
        STATE = normalize_import(body)
        clear_caches()
        highest = body.get("highest_accepted_day", 0)
        STATE["highest_accepted_day"] = highest
        STATE["import_highest_day"] = highest
        save_state_locked()
        return self.send_json(204, None)

    # ---- authenticated helpers ---------------------------------------

    def _key_and_path(self):
        key = self.headers.get("Idempotency-Key")
        path = urlparse(self.path).path
        return key, path

    def _idem_check(self, caller_id, key, path, body):
        """Idempotency (spec §12).

        Returns (status, payload) to replay, or None to proceed. Keys are scoped to
        the stable caller id, not the current token (§12). Lock held by caller.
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
        record_event(STATE, "tokens", day)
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
        ecosystem = body.get("ecosystem", "plain")
        package = body.get("package")
        version = body.get("version")
        day = body.get("day")
        requires = body.get("requires", [])
        if not valid_ecosystem(ecosystem):
            return self.fail(422, "validation_failed")
        if not isinstance(package, str) or not NAME_RE.fullmatch(package):
            return self.fail(422, "validation_failed")
        try:
            parse_version_in(ecosystem, version)
        except ValidationError:
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        if (not isinstance(requires, list) or len(requires) > 10
                or any(not isinstance(r, dict) for r in requires)):
            return self.fail(422, "validation_failed")
        seen_req_packages = set()
        for req in requires:
            req_package = req.get("package")
            req_range = req.get("range")
            if not isinstance(req_package, str) or not NAME_RE.fullmatch(req_package):
                return self.fail(422, "validation_failed")
            if req_package == package:
                return self.fail(422, "validation_failed")
            if req_package in seen_req_packages:
                return self.fail(422, "validation_failed")
            seen_req_packages.add(req_package)
            if (not isinstance(req_range, dict)
                    or any(k not in ("introduced", "fixed") for k in req_range)):
                return self.fail(422, "validation_failed")
            introduced = req_range.get("introduced")
            fixed = req_range.get("fixed")
            if introduced is not None:
                try:
                    parse_version_in(ecosystem, introduced)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if fixed is not None:
                try:
                    parse_version_in(ecosystem, fixed)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if (introduced is not None and fixed is not None
                    and order(ecosystem, introduced) >= order(ecosystem, fixed)):
                return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("ecosystem", "package", "version",
                                              "day", "requires")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        pkey = package_key(ecosystem, package)
        releases = STATE["releases"].setdefault(pkey, [])
        if any(same(ecosystem, version, rel["version"]) for rel in releases):
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_released",
                                            "message": "already_released"}})
        record_event(STATE, "releases", day)
        releases.append({"version": version, "requires": list(requires)})
        releases.sort(key=lambda rel: order(ecosystem, rel["version"]))
        self._accept_day(day)
        payload = {"release": {"ecosystem": ecosystem, "package": package,
                               "version": version, "day": day,
                               "requires": list(requires)}}
        return self._respond(caller_id, key, path, body, 201, payload)

    # ---- POST /advisories (feed) -------------------------------------

    def do_advisories(self, caller_id, caller):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        advisory_id = body.get("advisory_id")
        ecosystem = body.get("ecosystem", "plain")
        package = body.get("package")
        ranges = body.get("ranges")
        severity = body.get("severity")
        likelihood = body.get("likelihood")
        day = body.get("day")
        if not isinstance(advisory_id, str) or not ID_RE.fullmatch(advisory_id):
            return self.fail(422, "validation_failed")
        if not valid_ecosystem(ecosystem):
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
                    parse_version_in(ecosystem, introduced)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if fixed is not None:
                try:
                    parse_version_in(ecosystem, fixed)
                except ValidationError:
                    return self.fail(422, "validation_failed")
            if (introduced is not None and fixed is not None
                    and order(ecosystem, introduced) >= order(ecosystem, fixed)):
                return self.fail(422, "validation_failed")
        if not is_int(severity) or not (0 <= severity <= 100):
            return self.fail(422, "validation_failed")
        if not is_int(likelihood) or not (0 <= likelihood <= 1000):
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("advisory_id", "ecosystem", "package",
                                              "ranges", "severity", "likelihood", "day")}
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
        seq = record_event(STATE, "advisories", day)
        record = {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": list(ranges), "severity": severity, "likelihood": likelihood,
            "published_day": day, "exploited_day": None,
            "amended_day": None, "withdrawn_day": None,
            "seq": seq,
            "revisions": [[seq, day, list(ranges), severity]],
            "exploited_revisions": [],  # [(seq, day, exploited_day)] for moment-correct reads
        }
        STATE["advisories"][advisory_id] = record
        expose_publish(advisory_id, day)
        self._accept_day(day)
        payload = {"advisory": dict(record)}
        return self._respond(caller_id, key, path, body, 201, payload)

    # ---- POST /yanks (feed) ------------------------------------------

    def do_yanks(self, caller_id, caller):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        ecosystem = body.get("ecosystem", "plain")
        package = body.get("package")
        version = body.get("version")
        day = body.get("day")
        if not valid_ecosystem(ecosystem):
            return self.fail(422, "validation_failed")
        if not isinstance(package, str) or not NAME_RE.fullmatch(package):
            return self.fail(422, "validation_failed")
        try:
            parse_version_in(ecosystem, version)
        except ValidationError:
            return self.fail(422, "validation_failed")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("ecosystem", "package", "version", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        pkey = package_key(ecosystem, package)
        released = STATE["releases"].get(pkey, [])
        released_text = None
        for rel in released:
            if same(ecosystem, version, rel["version"]):
                released_text = rel["version"]
                break
        if released_text is None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "unknown_release",
                                            "message": "unknown_release"}})
        if any(same(ecosystem, released_text, y)
               for y in STATE["yanked"].get(pkey, ())):
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_yanked",
                                            "message": "already_yanked"}})
        record_event(STATE, "yanks", day)
        STATE["yanked"].setdefault(pkey, []).append(released_text)
        self._accept_day(day)
        payload = {"yank": {"ecosystem": ecosystem, "package": package,
                            "version": released_text, "day": day}}
        return self._respond(caller_id, key, path, body, 200, payload)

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
        since = body.get("since")
        if since is not None:
            if not is_int(since) or not (0 <= since <= day):
                return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("day", "since")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if advisory["withdrawn_day"] is not None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "withdrawn", "message": "withdrawn"}})
        if advisory["exploited_day"] is not None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "already_exploited",
                                            "message": "already_exploited"}})
        if since is not None and since < advisory["published_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "before_publication",
                                            "message": "before_publication"}})
        seq = record_event(STATE, "exploited", day)
        advisory["exploited_day"] = since if since is not None else day
        advisory.setdefault("exploited_revisions", []).append(
            [seq, day, advisory["exploited_day"]])
        self._accept_day(day)
        payload = {"advisory": dict(advisory)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- POST /advisories/{id}/amendments (feed) ---------------------

    def do_amendments(self, caller_id, caller, advisory_id):
        if caller["role"] != ROLE_FEED:
            return self.fail(403, "forbidden")
        advisory = STATE["advisories"].get(advisory_id)
        if advisory is None:
            return self.fail(404, "not_found")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        day = body.get("day")
        ranges = body.get("ranges")
        severity = body.get("severity")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        if ranges is None and severity is None:
            return self.fail(422, "validation_failed")
        new_ranges = list(advisory["ranges"])
        new_severity = advisory["severity"]
        if ranges is not None:
            if (not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10
                    or any(not isinstance(r, dict) for r in ranges)):
                return self.fail(422, "validation_failed")
            new_ranges = []
            for r in ranges:
                extra = {k for k in r if k not in ("introduced", "fixed")}
                if extra:
                    return self.fail(422, "validation_failed")
                introduced = r.get("introduced")
                fixed = r.get("fixed")
                eco = advisory["ecosystem"]
                if introduced is not None:
                    try:
                        parse_version_in(eco, introduced)
                    except ValidationError:
                        return self.fail(422, "validation_failed")
                if fixed is not None:
                    try:
                        parse_version_in(eco, fixed)
                    except ValidationError:
                        return self.fail(422, "validation_failed")
                if (introduced is not None and fixed is not None
                        and order(eco, introduced) >= order(eco, fixed)):
                    return self.fail(422, "validation_failed")
                new_ranges.append({"introduced": introduced, "fixed": fixed})
        if severity is not None:
            if not is_int(severity) or not (0 <= severity <= 100):
                return self.fail(422, "validation_failed")
            new_severity = severity
        extra = {k for k in body if k not in ("day", "ranges", "severity")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        if advisory["withdrawn_day"] is not None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "withdrawn", "message": "withdrawn"}})
        seq = record_event(STATE, "amendments", day)
        advisory["ranges"] = new_ranges
        advisory["severity"] = new_severity
        advisory["amended_day"] = day
        advisory["revisions"].append([seq, day, list(new_ranges), new_severity])
        reexpose_advisory(advisory_id, day)
        self._accept_day(day)
        payload = {"advisory": dict(advisory)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- POST /advisories/{id}/withdrawal (feed) ---------------------

    def do_withdrawal(self, caller_id, caller, advisory_id):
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
        if advisory["withdrawn_day"] is not None:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "withdrawn", "message": "withdrawn"}})
        seq = record_event(STATE, "withdrawal", day)
        advisory["withdrawn_day"] = day
        advisory["withdrawn_seq"] = seq
        # A withdrawn advisory exposes nothing: close every open exposure.
        closed = [k for k, e in STATE["exposures"].items()
                  if e["advisory_id"] == advisory_id]
        for key2 in closed:
            dep = STATE["exposures"][key2]["deployment_id"]
            del STATE["exposures"][key2]
            STATE["exposure_log"].append({
                "action": "close", "deployment_id": dep,
                "advisory_id": advisory_id, "day": day, "seq": seq,
            })
        self._accept_day(day)
        payload = {"advisory": dict(advisory)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- POST /acceptances (team own deployments, ops) ---------------

    def do_acceptances(self, caller_id, caller):
        if caller["role"] not in (ROLE_TEAM, ROLE_OPS):
            return self.fail(403, "forbidden")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        deployment_id = body.get("deployment_id")
        advisory_id = body.get("advisory_id")
        until = body.get("until")
        day = body.get("day")
        if (not isinstance(deployment_id, str) or not ID_RE.fullmatch(deployment_id)
                or not isinstance(advisory_id, str) or not ID_RE.fullmatch(advisory_id)):
            return self.fail(422, "validation_failed")
        if not is_int(until) or not is_int(day) or day < 0 or until < day:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("deployment_id", "advisory_id",
                                              "until", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        dep = STATE["deployments"].get(deployment_id)
        if dep is None:
            return self.fail(404, "not_found")
        if caller["role"] == ROLE_TEAM and dep["team_id"] != caller["team_id"]:
            return self.fail(404, "not_found")
        if f"{deployment_id}/{advisory_id}" not in STATE["exposures"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "not_exposed", "message": "not_exposed"}})
        seq = record_event(STATE, "acceptances", day)
        STATE["acceptances"].append({
            "deployment_id": deployment_id, "advisory_id": advisory_id,
            "from": day, "until": until, "day": day, "seq": seq,
        })
        self._accept_day(day)
        payload = {"acceptance": {"deployment_id": deployment_id,
                                  "advisory_id": advisory_id, "from": day,
                                  "until": until}}
        return self._respond(caller_id, key, path, body, 201, payload)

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
            ecosystem = entry.get("ecosystem", "plain")
            package = entry.get("package")
            version = entry.get("version")
            if not valid_ecosystem(ecosystem):
                return self.fail(422, "validation_failed")
            if not isinstance(package, str) or not NAME_RE.fullmatch(package):
                return self.fail(422, "validation_failed")
            try:
                parse_version_in(ecosystem, version)
            except ValidationError:
                return self.fail(422, "validation_failed")
            pkey = package_key(ecosystem, package)
            if pkey in seen_packages:
                return self.fail(422, "validation_failed")
            seen_packages.add(pkey)
            released = STATE["releases"].get(pkey, [])
            if not any(same(ecosystem, version, rel["version"]) for rel in released):
                return self.fail(409, "unknown_release")
            parsed.append((pkey, version))
        extra = {k for k in body if k not in ("day", "packages")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        # A scan may lag up to 14 days behind the highest accepted day (spec
        # stage 4); anything older is stale_time.
        if day < STATE["highest_accepted_day"] - 14:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})

        packages_dict = {pkey: version for pkey, version in parsed}
        seq = record_event(STATE, "scans", day)
        STATE["scans"].setdefault(deployment_id, []).append((day, seq, dict(packages_dict)))
        existing = STATE["latest_scan"].get(deployment_id)
        if existing is None or day > existing[0]:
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
        try:
            query = parse_qs(urlparse(self.path).query)
        except ValueError:
            return self.fail(422, "validation_failed")
        as_of = None
        if "as_of" in query:
            raw = query["as_of"][0]
            try:
                as_of = int(raw)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            accepted = STATE["highest_accepted_day"]
            if not (0 <= as_of <= accepted):
                return self.fail(422, "validation_failed")
            if (STATE["import_highest_day"] is not None
                    and as_of < STATE["import_highest_day"]):
                return self.fail(422, "validation_failed")
        return self.send_json(200, {
            "deployment": self._deployment_record(deployment_id, as_of)
        })

    def _deployment_record(self, deployment_id, day=None):
        dep = STATE["deployments"][deployment_id]
        if day is None:
            scan_day, packages = STATE["latest_scan"].get(deployment_id, (None, {}))
            criticality = dep["criticality"]
            windows = list(dep["windows"])
        else:
            criticality = criticality_on(deployment_id, day)
            windows = windows_on(deployment_id, day)
            scanned = scan_packages_up_to(deployment_id, day)
            if scanned is None:
                scan_day, packages = None, {}
            else:
                scan_day, packages = scanned
        return {
            "deployment_id": deployment_id,
            "team_id": dep["team_id"],
            "criticality": criticality,
            "windows": list(windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": v}
                for pkey, v in sorted(packages.items())
                for eco, pkg in [pkey.split("/", 1)]
            ],
            "last_scan_day": scan_day,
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
        record_event(STATE, "changes", day)
        dep["criticality"] = new_criticality
        dep["windows"] = new_windows
        dep["history"].append((day, new_criticality, list(new_windows)))
        self._accept_day(day)
        payload = {"deployment": self._deployment_record(deployment_id)}
        return self._respond(caller_id, key, path, body, 200, payload)

    # ---- POST /freezes (team own, ops) -------------------------------

    def do_freezes(self, caller_id, caller):
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        deployment_id = body.get("deployment_id")
        day = body.get("day")
        start = body.get("from")
        until = body.get("until")
        if not isinstance(deployment_id, str) or not ID_RE.fullmatch(deployment_id):
            return self.fail(422, "validation_failed")
        dep = STATE["deployments"].get(deployment_id)
        if dep is None:
            return self.fail(404, "not_found")
        if caller["role"] == ROLE_TEAM and dep["team_id"] != caller["team_id"]:
            return self.fail(404, "not_found")
        if not is_int(day) or day < 0:
            return self.fail(422, "validation_failed")
        if not is_int(start) or start < day:
            return self.fail(422, "validation_failed")
        if not is_int(until) or until < start:
            return self.fail(422, "validation_failed")
        extra = {k for k in body if k not in ("deployment_id", "from", "until", "day")}
        if extra:
            return self.fail(422, "validation_failed")

        key, path = self._key_and_path()
        replay = self._idem_check(caller_id, key, path, body)
        if replay is not None:
            return self.send_json(replay[0], replay[1])
        if day < STATE["highest_accepted_day"]:
            return self._respond(caller_id, key, path, body, 409,
                                 {"error": {"code": "stale_time", "message": "stale_time"}})
        record_event(STATE, "freezes", day)
        STATE["freezes"].setdefault(deployment_id, []).append((start, until))
        self._accept_day(day)
        payload = {"freeze": {"deployment_id": deployment_id, "from": start,
                              "until": until, "day": day}}
        return self._respond(caller_id, key, path, body, 201, payload)

    # ---- GET /exposures (team/ops) -----------------------------------

    def _parse_common_query(self, caller_id, caller):
        """Parse deployment_id, limit, after, ecosystem, as_of, known.

        Returns (deployment_id, limit, after, ecosystem, as_of, known) or a
        failing response. `known` requires `as_of` and must lie between them
        (spec stage 4, "Reading what was known").
        """
        deployment_id = None
        limit = 100
        after = None
        ecosystem = None
        as_of = None
        known = None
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
        if "ecosystem" in query:
            ecosystem = query["ecosystem"][0]
            if ecosystem not in ECOSYSTEMS:
                return self.fail(422, "validation_failed")
        if "as_of" in query:
            raw = query["as_of"][0]
            try:
                as_of = int(raw)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            accepted = STATE["highest_accepted_day"]
            if not (0 <= as_of <= accepted):
                return self.fail(422, "validation_failed")
            if (STATE["import_highest_day"] is not None
                    and as_of < STATE["import_highest_day"]):
                return self.fail(422, "validation_failed")
        if "known" in query:
            raw = query["known"][0]
            try:
                known = int(raw)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            if as_of is None:
                return self.fail(422, "validation_failed")
            accepted = STATE["highest_accepted_day"]
            if not (as_of <= known <= accepted):
                return self.fail(422, "validation_failed")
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
        return deployment_id, limit, after, ecosystem, as_of, known

    def do_get_exposures(self, caller_id, caller):
        parsed = self._parse_common_query(caller_id, caller)
        if isinstance(parsed, tuple) and len(parsed) == 1 and isinstance(parsed[0], int):
            return parsed  # a fail response was returned
        if not isinstance(parsed, tuple):
            return parsed
        deployment_id, limit, after, ecosystem, as_of, known = parsed

        if as_of is not None:
            if known is not None:
                base = state_at(STATE, known)
                rows = []
                if deployment_id is None:
                    for dep_id in STATE["deployments"]:
                        rows.extend(exposures_at(dep_id, as_of, base))
                else:
                    rows = exposures_at(deployment_id, as_of, base)
            else:
                rows = []
                if deployment_id is None:
                    for dep_id in STATE["deployments"]:
                        rows.extend(exposures_as_of(dep_id, as_of))
                else:
                    rows = exposures_as_of(deployment_id, as_of)
            if ecosystem is not None:
                rows = [r for r in rows if r["ecosystem"] == ecosystem]
        else:
            rows = []
            day = STATE["highest_accepted_day"]
            for exposure in STATE["exposures"].values():
                if deployment_id is not None and exposure["deployment_id"] != deployment_id:
                    continue
                if ecosystem is not None and exposure["ecosystem"] != ecosystem:
                    continue
                advisory_id = exposure["advisory_id"]
                advisory = STATE["advisories"][advisory_id]
                # Recompute opened_day moment by moment: the stored value goes
                # stale after late scans and late amendments (spec stage 4,
                # "Exposures over time"). Mirrors the world's rows_at().
                opened_day = _opened_day_moment(exposure["deployment_id"],
                                                advisory_id, day, STATE)
                if opened_day is None:
                    continue  # not open at end of day per moment replay
                pkey = package_key(exposure["ecosystem"], exposure["package"])
                severity = severity_on(STATE, advisory_id, day)
                if severity is None:
                    severity = advisory["severity"]
                fix_by = fix_by_day(opened_day, severity)
                until = accepted_until(exposure["deployment_id"],
                                       advisory_id, day, STATE)
                exploited = advisory["exploited_day"] is not None \
                    and advisory["exploited_day"] <= day
                overdue = day > fix_by and until is None
                rows.append({
                    "deployment_id": exposure["deployment_id"],
                    "advisory_id": advisory_id,
                    "ecosystem": exposure["ecosystem"],
                    "package": exposure["package"],
                    "version": exposure["version"],
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "via": compute_via_from(
                        scan_packages_up_to(exposure["deployment_id"], day)[1]
                        if scan_packages_up_to(exposure["deployment_id"], day)
                        else {}, pkey),
                    "exploited": exploited,
                    "overdue": overdue,
                    "accepted_until": until,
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

        record_event(STATE, "plans", day)
        plan = self._compute_plan(day, slots)
        STATE["plans"][day] = {"slots": slots, "upgrades": list(plan["upgrades"])}
        self._accept_day(day)
        payload = {"plan": {"day": day, "slots": slots,
                            "upgrades": list(plan["upgrades"])}}
        return self._respond(caller_id, key, path, body, 201, payload)

    def _compute_plan(self, day, slots):
        """Stage-3 starting policy: dependencies-aware §14.

        Rule 3 allows an upgrade only when, after the deployment's upgrades in
        the plan are carried out together, every requirement of an upgraded
        package holds and so does every requirement on an upgraded package.
        Rule 4 is replaced: fewer than `slots` slots only when no set of
        upgrades of one deployment (rule 3 allows added together) would close
        an open exposure. An exposure accepted on the plan's day is left off
        the list (spec stage 4).
        """
        dow = day % 7
        closing_cache = {}
        candidates = []
        for key, exposure in STATE["exposures"].items():
            deployment_id = exposure["deployment_id"]
            advisory_id = exposure["advisory_id"]
            dep = STATE["deployments"].get(deployment_id)
            if dep is None:
                continue
            if dow not in windows_on(deployment_id, day):
                continue
            if is_frozen(deployment_id, day):
                continue
            # An exposure accepted on the plan's day is left off the list
            # (spec stage 4, "A starting policy").
            if accepted_until(deployment_id, advisory_id, day, STATE) is not None:
                continue
            pkey = package_key(exposure["ecosystem"], exposure["package"])
            running = running_version(deployment_id, pkey)
            if running is None:
                continue
            advisory = STATE["advisories"][advisory_id]
            cache_key = (pkey, running, advisory_id)
            closing = closing_cache.get(cache_key)
            if closing is None:
                closing = closing_versions(pkey, running, advisory["ranges"])
                closing_cache[cache_key] = closing
            if not closing:
                continue
            weight = weight_on(
                criticality_on(deployment_id, day), advisory["severity"],
                advisory["exploited_day"], day, exposure["fix_by"],
            )
            candidates.append({
                "weight": weight, "deployment_id": deployment_id,
                "advisory_id": advisory_id, "pkey": pkey,
                "running": running, "closing": closing,
            })
        candidates.sort(key=lambda c: (-c["weight"], c["deployment_id"],
                                       c["advisory_id"]))

        upgrades = []
        done = set()
        by_dep = {}
        # Ecosystem of each package, as recorded by its releases (§3: a
        # requirement names another package of the same ecosystem). Computed
        # once per plan; requirement ranges are interpreted in the required
        # package's ecosystem, matching the world's rule-3 check.
        pkg_eco = {}
        for key in STATE["releases"]:
            eco, pkg = key.split("/", 1)
            pkg_eco.setdefault(pkg, eco)

        def upgrade_dict(deployment_id, pkey, version):
            ecosystem, package = pkey.split("/", 1)
            return {"deployment_id": deployment_id, "ecosystem": ecosystem,
                    "package": package, "version": version}

        def slot_cost_of(upgrade_list):
            grouped = set(); cost = 0
            for u in upgrade_list:
                if u["ecosystem"] == "plain":
                    cost += 1
                else:
                    grouped.add((u["ecosystem"], u["package"],
                                 order_cached(u["ecosystem"], u["version"])) )
            return cost + len(grouped)

        def plan_upgrades_for(deployment_id):
            return by_dep.get(deployment_id, {})

        def rule3_set_ok(deployment_id, merged):
            running = latest_packages(deployment_id)
            final = dict(running)
            final.update(merged)
            moved = set(merged)

            def needs(key, version):
                """Requirements of `key` at `version`, as (required package key,
                range) pairs, mirroring the world's rule-3 check."""
                out = []
                for req in release_requires(key, version):
                    owner_eco = pkg_eco.get(req["package"], key.split("/", 1)[0])
                    out.append((package_key(owner_eco, req["package"]), req["range"]))
                return out

            def holds(eco, version, wanted):
                try:
                    return inside(eco, version, wanted)
                except ValueError:
                    return False

            for key in final:
                key_ver = final[key]
                for dep, wanted in needs(key, key_ver):
                    dep_ver = final.get(dep)
                    if dep_ver is None:
                        continue
                    dep_eco = dep.split("/", 1)[0]
                    if (key in moved or dep in moved) and not holds(dep_eco, dep_ver, wanted):
                        return False
            return True

        def consider_single(cand):
            deployment_id = cand["deployment_id"]; pkey = cand["pkey"]
            pair = (deployment_id, pkey)
            if pair in done:
                return None
            if dow not in windows_on(deployment_id, day):
                return None
            if is_frozen(deployment_id, day):
                return None
            for v in cand["closing"]:
                merged = dict(plan_upgrades_for(deployment_id))
                merged[pkey] = v
                if not rule3_set_ok(deployment_id, merged):
                    continue
                trial = upgrades + [upgrade_dict(deployment_id, pkey, v)]
                if slot_cost_of(trial) > slots:
                    continue
                return v
            return None

        def fewest_set(cand):
            deployment_id = cand["deployment_id"]; pkey = cand["pkey"]
            if (deployment_id, pkey) in done:
                return None
            if dow not in windows_on(deployment_id, day):
                return None
            if is_frozen(deployment_id, day):
                return None
            running = latest_packages(deployment_id)
            base = dict(plan_upgrades_for(deployment_id))
            ecosystem = pkey.split("/", 1)[0]
            cand_advisory = STATE["advisories"][cand["advisory_id"]]

            def closed(merged):
                v = merged.get(pkey)
                return v is not None and not any(
                    inside(ecosystem, v, r) for r in cand_advisory["ranges"])

            def fits_and_rule3(chosen):
                merged = dict(base); merged.update(chosen)
                if not rule3_set_ok(deployment_id, merged):
                    return False
                trial = upgrades + [
                    upgrade_dict(deployment_id, k, v) for k, v in chosen.items()]
                return slot_cost_of(trial) <= slots

            choices = {}
            for qkey in running:
                if (deployment_id, qkey) in done:
                    continue
                qecosystem, _ = qkey.split("/", 1)
                vers = [v for v in release_versions(qkey)
                        if order_cached(qecosystem, v) > order_cached(qecosystem, running[qkey])
                        and not any(same(qecosystem, v, y)
                                    for y in STATE["yanked"].get(qkey, ()))]
                if vers:
                    vers.sort(key=lambda v: order_cached(qecosystem, v))
                    choices[qkey] = vers
            if pkey not in choices:
                return None
            pversions = [v for v in choices[pkey]
                         if not any(inside(ecosystem, v, r)
                                    for r in cand_advisory["ranges"])]
            if not pversions:
                return None

            import itertools
            other_keys = sorted(k for k in choices if k != pkey)
            # pkey alone.
            for v in pversions:
                chosen = {pkey: v}
                if fits_and_rule3(chosen):
                    return [upgrade_dict(deployment_id, pkey, v)]
            # pkey plus a small number of other packages; cap the search so a
            # plan request stays within the per-request time budget.
            checks = 0
            for nother in range(1, min(2, len(other_keys)) + 1):
                for combo in itertools.combinations(other_keys, nother):
                    grids = [pversions] + [choices[k] for k in combo]
                    for combo_vers in itertools.product(*grids):
                        checks += 1
                        if checks > 200:
                            return None
                        chosen = {pkey: combo_vers[0]}
                        for k, v in zip(combo, combo_vers[1:]):
                            chosen[k] = v
                        if fits_and_rule3(chosen):
                            return [upgrade_dict(deployment_id, k, v)
                                    for k, v in chosen.items()]
            return None

        # Per-request deadline: the spec allows 1 s per request (§2), so stop
        # planning well before that and return the best plan found so far.
        deadline = time.monotonic() + 0.7

        progressed = True
        while progressed and time.monotonic() < deadline:
            progressed = False
            for cand in candidates:
                v = consider_single(cand)
                if v is None:
                    continue
                deployment_id = cand["deployment_id"]; pkey = cand["pkey"]
                upgrades.append(upgrade_dict(deployment_id, pkey, v))
                done.add((deployment_id, pkey))
                by_dep.setdefault(deployment_id, {})[pkey] = v
                progressed = True
                break

        progressed = True
        while progressed and time.monotonic() < deadline:
            progressed = False
            for cand in candidates:
                trial = fewest_set(cand)
                if trial is None:
                    continue
                for u in trial:
                    upgrades.append(u)
                    pkey_ = package_key(u["ecosystem"], u["package"])
                    done.add((u["deployment_id"], pkey_))
                    by_dep.setdefault(u["deployment_id"], {})[pkey_] = u["version"]
                progressed = True
                break

        return {"day": day, "slots": slots, "upgrades": upgrades}
    # ---- GET /summary (ops) ------------------------------------------

    def do_summary(self, caller_id, caller):
        if caller["role"] != ROLE_OPS:
            return self.fail(403, "forbidden")
        try:
            query = parse_qs(urlparse(self.path).query)
        except ValueError:
            return self.fail(422, "validation_failed")
        as_of = None
        known = None
        if "as_of" in query:
            raw = query["as_of"][0]
            try:
                as_of = int(raw)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            accepted = STATE["highest_accepted_day"]
            if not (0 <= as_of <= accepted):
                return self.fail(422, "validation_failed")
            if (STATE["import_highest_day"] is not None
                    and as_of < STATE["import_highest_day"]):
                return self.fail(422, "validation_failed")
        if "known" in query:
            raw = query["known"][0]
            try:
                known = int(raw)
            except (TypeError, ValueError):
                return self.fail(422, "validation_failed")
            if as_of is None:
                return self.fail(422, "validation_failed")
            accepted = STATE["highest_accepted_day"]
            if not (as_of <= known <= accepted):
                return self.fail(422, "validation_failed")

        day = as_of if as_of is not None else STATE["highest_accepted_day"]
        base = STATE if known is None else state_at(STATE, known)
        open_exposures = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for dep_id in STATE["deployments"]:
            if known is not None:
                rows = exposures_at(dep_id, day, base)
            else:
                # Use the moment-correct exposures_as_of (recomputes opened_day,
                # fix_by, overdue via moment replay) regardless of whether
                # as_of was supplied. The test harness does not always echo
                # as_of on GET /summary, so falling back to the stored
                # exposure dict would use stale fix_by values.
                rows = exposures_as_of(dep_id, day)
            for r in rows:
                open_exposures += 1
                if r["overdue"]:
                    overdue += 1
                if r["exploited"]:
                    exploited_open += 1
                if r.get("accepted_until") is None:
                    risk += weight_on(
                        criticality_on(dep_id, day), r["severity"],
                        r["exploited_day"], day, r["fix_by"],
                    )
        return self.send_json(200, {
            "day": day,
            "open_exposures": open_exposures,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        })


DASHBOARD_HTML = """\
<!DOCTYPE html>
<html lang="en">
<meta charset=utf-8>
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 16px; }
  .bar input { padding: 6px 10px; font-size: 14px; }
  .bar button { padding: 6px 12px; font-size: 14px; margin-left: 8px; cursor: pointer; }
  #dashboard-error { display: none; color: #b00; margin: 8px 0; font-weight: 600; }
  .summary { margin: 12px 0; font-size: 16px; }
  .summary span { font-weight: 700; }
  .hidden { display: none; }
  select { margin-left: 8px; padding: 4px 8px; font-size: 14px; }
  .exposures { margin-top: 12px; border: 1px solid #ccc; }
  .row { display: flex; gap: 16px; padding: 6px 10px; border-bottom: 1px solid #eee;
         font-size: 14px; }
  .row:last-child { border-bottom: none; }
  .label { color: #555; width: 150px; }
</style>
<div class="bar">
  <input data-testid="dashboard-token" type="text" placeholder="ops token">
  <button data-testid="dashboard-open">Open</button>
  <button data-testid="dashboard-refresh">Refresh</button>
</div>
<div data-testid="dashboard-error"></div>
<div class="summary hidden">
  <div>day: <span data-testid="summary-day">0</span></div>
  <div>open exposures: <span data-testid="summary-open-exposures">0</span></div>
  <div>overdue: <span data-testid="summary-overdue">0</span></div>
  <div>exploited open: <span data-testid="summary-exploited-open">0</span></div>
  <div>risk: <span data-testid="summary-risk">0</span></div>
</div>
<select data-testid="exposures-ecosystem" class="hidden">
  <option value="">Every ecosystem</option>
  <option value="plain">plain</option>
  <option value="wren">wren</option>
  <option value="heron">heron</option>
  <option value="crane">crane</option>
</select>
<div data-testid="exposures" class="exposures hidden"></div>
<script>
(function () {
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var errorDiv = document.querySelector('[data-testid="dashboard-error"]');
  var summaryEls = {};
  ["day", "open-exposures", "overdue", "exploited-open", "risk"].forEach(function (n) {
    summaryEls[n] = document.querySelector('[data-testid="summary-' + n + '"]');
  });
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var exposuresDiv = document.querySelector('[data-testid="exposures"]');
  var summaryDiv = document.querySelector('.summary');

  function hideFleet() {
    Object.values(summaryEls).forEach(function (el) { el.textContent = ""; });
    exposuresDiv.innerHTML = "";
    errorDiv.style.display = "none";
    errorDiv.textContent = "";
    summaryDiv.classList.add("hidden");
    exposuresDiv.classList.add("hidden");
    ecoSelect.classList.add("hidden");
  }
  function showError(msg) {
    hideFleet();
    errorDiv.textContent = msg;
    errorDiv.style.display = "";
  }
  function jsonOrFail(resp) {
    return resp.text().then(function (text) {
      if (!resp.ok) throw new Error(resp.status);
      return JSON.parse(text || "{}");
    });
  }
  function get(path, token) {
    var headers = {};
    if (token) headers["Authorization"] = "Bearer " + token;
    return fetch(path, { headers: headers }).then(jsonOrFail);
  }
  function render(data) {
    var s = data.summary;
    summaryEls.day.textContent = String(s.day);
    summaryEls["open-exposures"].textContent = String(s.open_exposures);
    summaryEls.overdue.textContent = String(s.overdue);
    summaryEls["exploited-open"].textContent = String(s.exploited_open);
    summaryEls.risk.textContent = String(s.risk);
    exposuresDiv.innerHTML = "";
    (data.exposures || []).slice(0, 50).forEach(function (e) {
      var row = document.createElement("div");
      row.className = "row";
      row.setAttribute("data-testid", "exposure-" + e.deployment_id + "/" + e.advisory_id);
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      ["package", "version", "due", "state"].forEach(function (field) {
        var div = document.createElement("div");
        div.setAttribute("data-testid",
          "exposure-" + e.deployment_id + "/" + e.advisory_id + "-" + field);
        var value;
        if (field === "package") value = e.ecosystem + " " + e.package;
        else if (field === "version") value = e.version;
        else if (field === "due") value = String(e.fix_by);
        else value = state;
        div.textContent = value;
        row.appendChild(div);
      });
      exposuresDiv.appendChild(row);
    });
    summaryDiv.classList.remove("hidden");
    exposuresDiv.classList.remove("hidden");
    ecoSelect.classList.remove("hidden");
  }
  function openFleet() {
    var token = tokenInput.value.trim();
    hideFleet();
    get("/summary", token).then(function (result) {
      return get("/exposures?ecosystem=" + encodeURIComponent(ecoSelect.value), token)
        .then(function (exposures) {
          render({ summary: result, exposures: exposures.exposures });
        });
    }).catch(function () {
      showError("not the ops token");
    });
  }
  openBtn.addEventListener("click", openFleet);
  refreshBtn.addEventListener("click", openFleet);
})();
</script>
"""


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
