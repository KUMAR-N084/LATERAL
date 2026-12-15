"""Immediate detection rules for live events.

Each rule looks at one new event and the same account's (or computer's) recent events, counted by the time the events
happened (`ts`), not by when they arrived. Thresholds and windows live in the `detection_rules` collection, so an
administrator can change them without touching code; the defaults below are only the starting values.

A rule result is not an incident. Informational and low results mean "unusual"; medium and above mean "suspicious";
only an analyst can mark an incident "confirmed".
"""
import logging
from datetime import timedelta

from .db import now

log = logging.getLogger("lateral.rules")

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
FAIL_TYPES = ["auth.login.failure", "windows.logon.failure"]
SUCCESS_TYPES = ["auth.login.success", "windows.logon.success"]

DOCUMENT_APPS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe", "acrobat.exe",
                 "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"]

DEFAULT_RULES = [
    dict(rule_id="AUTH-FAIL-BURST", version=1, enabled=True, severity="medium", title="Repeated failed sign-ins",
         description="Several failed sign-ins for one account within a short time.",
         params={"threshold": 5, "window_minutes": 5, "high_at": 10},
         action="Check whether the account owner made these attempts; look at where they came from (address, device)."),
    dict(rule_id="AUTH-SUCCESS-AFTER-FAIL", version=1, enabled=True, severity="high", title="Sign-in succeeded after repeated failures",
         description="A successful sign-in right after several failures for the same account: possibly a guessed password.",
         params={"failures": 3, "window_minutes": 10},
         action="Contact the account owner; if they did not sign in, reset the password and review the session's activity."),
    dict(rule_id="ACCESS-DENIED", version=1, enabled=True, severity="low", title="Request for a resource the account may not use",
         description="An account asked for a resource outside its permissions; repeated requests raise the severity.",
         params={"window_minutes": 10, "medium_at": 3},
         action="See which resources were requested and whether the account's role should allow them."),
    dict(rule_id="DOWNLOAD-BURST", version=1, enabled=True, severity="medium", title="Many document downloads in a short time",
         description="An account downloaded more documents than usual within a few minutes.",
         params={"threshold": 8, "window_minutes": 5},
         action="Check which documents were taken and whether this account normally needs them."),
    dict(rule_id="NEW-DEVICE", version=1, enabled=True, severity="informational", title="Sign-in from a device or address not seen before",
         description="A successful sign-in from a device or network address this account has not used in the last 30 days. "
                     "Unusual, not by itself suspicious.",
         params={"history_days": 30, "min_history": 3},
         action="No action on its own; it matters when it comes together with other warnings for the same account."),
    dict(rule_id="AUTH-NEW-HOSTS", version=1, enabled=True, severity="medium", title="Sign-ins to several computers this account never used",
         description="One account signed in to several computers within an hour that it had not signed in to in the past days. This "
                     "is what someone moving from computer to computer with one account looks like; so is a new job, a helpdesk "
                     "round or a software rollout. It needs the account's history, so it says nothing about a new account.",
         params={"window_minutes": 60, "threshold": 4, "history_days": 30, "min_history": 20},
         action="Ask the account owner whether they used those computers; look at where each sign-in came from."),
    dict(rule_id="OFF-HOURS", version=1, enabled=True, severity="low", title="Sign-in outside working hours",
         description="A successful sign-in outside the configured working hours (local time).",
         params={"start_hour": 8, "end_hour": 20, "utc_offset_minutes": 330},
         action="Confirm with the account owner if the account does not usually work at this time."),
    dict(rule_id="PROC-DUAL-USE", version=2, enabled=True, severity="low", title="Program often misused by attackers was started",
         description="A process from a list of administrative tools that attackers also use (for example certutil, mshta, psexec). "
                     "Unusual, not proof of harm: a tool this computer runs regularly from the same parent drops to informational, "
                     "and one started by a program that opens documents or web pages (Word, Outlook, a browser) is raised a level.",
         params={"names": ["certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "wmic.exe", "psexec.exe", "bitsadmin.exe",
                           "cscript.exe", "wscript.exe"], "powershell_flags": ["-enc", "-encodedcommand", "-nop -w hidden"],
                 "familiar_runs": 5, "history_days": 14, "exclude": [], "document_apps": list(DOCUMENT_APPS)},
         action="Check the command line and the parent program; many of these are also used for normal administration."),
    dict(rule_id="PROC-NEW", version=2, enabled=True, severity="informational", title="Program never seen on this computer before",
         description="The first time this program runs on this computer, once the computer has enough history.",
         params={"min_history": 50, "exclude": []},
         action="No action on its own; useful context when the computer has other warnings."),
    dict(rule_id="PROC-NEW-PARENT", version=1, enabled=True, severity="informational", title="Familiar program started in an unfamiliar way",
         description="A program this computer runs often was started by a parent it has never had here (for example cmd.exe started "
                     "by Word). Raised to low when the parent opens documents or web pages, because that is how a booby-trapped "
                     "document or page starts commands. Unusual, not proof of harm.",
         params={"min_runs": 20, "history_days": 30, "exclude": [], "document_apps": list(DOCUMENT_APPS)},
         action="Look at the command line and at what the parent program had open at the time."),
    # DNS (requirement 11): Sysmon event 22 on the Windows collector. Each is measured against the computer's own past.
    dict(rule_id="DNS-BURST", version=1, enabled=True, severity="low", title="Far more DNS lookups than this computer usually makes",
         description="Many more name lookups in a few minutes than this computer makes in a typical active hour, scaled to the same "
                     "length. Malware that checks in or hides data in DNS looks like this; so can a large software update.",
         params={"window_minutes": 5, "threshold": 300, "factor": 4, "history_days": 7, "min_history": 500},
         action="See which programs made the lookups (in the reason) and whether the computer was installing updates at the time."),
    dict(rule_id="DNS-MANY-DOMAINS", version=1, enabled=True, severity="low", title="Lookups of unusually many different domains",
         description="Many different domain names looked up in a few minutes from one computer. Scanning, some malware and data hidden "
                     "in made-up subdomains do this; an ordinary browser rarely comes close.",
         params={"window_minutes": 10, "threshold": 150},
         action="Look at the example domains and the programs in the reason; long random-looking names are the worrying kind."),
    dict(rule_id="DNS-NEW-DOMAINS", version=1, enabled=True, severity="informational", title="Many domains this computer has never looked up",
         description="Several domains in a short time that this computer had not looked up in the past days. A new domain on its own is "
                     "normal (people visit new sites), so this never opens an incident by itself; it adds context to one.",
         params={"window_minutes": 10, "threshold": 25, "history_days": 30, "min_history": 500},
         action="No action on its own; read it together with the computer's other warnings."),
    dict(rule_id="DNS-NEW-PROCESS", version=1, enabled=True, severity="informational", title="A program looked up a name for the first time on this computer",
         description="A program that had never made a DNS lookup on this computer did so. Raised to low when the program is one that "
                     "attackers often misuse (the list in PROC-DUAL-USE), because those rarely need the network.",
         params={"min_history": 500},
         action="Check whether the program was expected to reach the internet, and which domain it looked up."),
    # Network connections (requirement 12): Sysmon event 3, outgoing connections only. Sysmon records that a connection was
    # made (program, address, port), not how much data moved, so no rule here speaks of bytes, packets or volume.
    dict(rule_id="NET-BURST", version=1, enabled=True, severity="low", title="Far more outgoing connections than this computer usually makes",
         description="Many more outgoing connections in a few minutes than this computer makes in a typical active hour, scaled to the "
                     "same length. Counts connections Sysmon recorded, not data volume. Scanners and some malware look like this; so "
                     "can a backup or sync program catching up.",
         params={"window_minutes": 5, "threshold": 200, "factor": 4, "history_days": 7, "min_history": 500},
         action="See which programs made the connections (in the reason) and whether one of them was a backup or update."),
    dict(rule_id="NET-MANY-DESTS", version=1, enabled=True, severity="low", title="Connections to unusually many different addresses",
         description="Outgoing connections to many different addresses in a few minutes. Raised a level when many of them are on the "
                     "local network, because reaching one machine after another inside the network is how an intruder looks around.",
         params={"window_minutes": 10, "threshold": 100, "internal_at": 25},
         action="Look at the example addresses and ports and the programs in the reason; many local addresses on one port is a sweep."),
    dict(rule_id="NET-NEW-DESTS", version=1, enabled=True, severity="informational", title="Many addresses this computer has never connected to",
         description="Several addresses in a short time that this computer had not connected to in the past days. New addresses on their "
                     "own are normal (websites move between servers), so this never opens an incident by itself.",
         params={"window_minutes": 10, "threshold": 25, "history_days": 30, "min_history": 500},
         action="No action on its own; read it together with the computer's other warnings."),
    dict(rule_id="NET-NEW-PROCESS", version=1, enabled=True, severity="informational", title="A program made its first network connection on this computer",
         description="A program that had never connected anywhere from this computer did so. Raised to low when the program is one that "
                     "attackers often misuse (the list in PROC-DUAL-USE). The reason says when and by what the program was started.",
         params={"min_history": 500},
         action="Check whether the program was expected to use the network, and where it connected."),
    dict(rule_id="NET-ADMIN-PORT", version=1, enabled=True, severity="low", title="Remote-administration connection to another computer on the network",
         description="A program connected to a remote-administration port (file sharing, remote desktop, remote PowerShell, RPC, SSH) "
                     "on a local address, and this program had not done that from this computer before. This is how one computer is "
                     "controlled from another; administrators do it too. Raised a level when the program is in the PROC-DUAL-USE list.",
         params={"ports": ["445", "135", "139", "3389", "5985", "5986", "22"], "min_history": 200},
         action="Ask who was administering the other computer at that time; check the program and the account in the reason."),
]

from .behaviour import HELP as _AI_HELP, LIMITS as _AI_LIMITS, RULE as _AI_RULE  # noqa: E402  (the behaviour model's rule, 13 Dec 2026)
DEFAULT_RULES.append(_AI_RULE)

# What each setting may be (7 Dec 2026, requirement 6). Numbers: inclusive range. Lists: how many entries.
# The relationships between settings are checked in check_params. A change that breaks any of these is refused whole.
LIMITS = {
    "AUTH-FAIL-BURST": {"threshold": (2, 1000), "window_minutes": (1, 1440), "high_at": (3, 10000)},
    "AUTH-SUCCESS-AFTER-FAIL": {"failures": (1, 1000), "window_minutes": (1, 1440)},
    "ACCESS-DENIED": {"window_minutes": (1, 1440), "medium_at": (2, 1000)},
    "DOWNLOAD-BURST": {"threshold": (2, 10000), "window_minutes": (1, 1440)},
    "NEW-DEVICE": {"history_days": (1, 365), "min_history": (1, 1000)},
    "AUTH-NEW-HOSTS": {"window_minutes": (5, 1440), "threshold": (2, 1000), "history_days": (1, 90), "min_history": (5, 100000)},
    "OFF-HOURS": {"start_hour": (0, 23), "end_hour": (0, 23), "utc_offset_minutes": (-720, 840)},
    "PROC-DUAL-USE": {"names": (1, 100), "powershell_flags": (0, 20), "familiar_runs": (1, 10000), "history_days": (1, 90),
                      "exclude": (0, 200), "document_apps": (0, 50)},
    "PROC-NEW": {"min_history": (10, 100000), "exclude": (0, 200)},
    "PROC-NEW-PARENT": {"min_runs": (5, 100000), "history_days": (1, 90), "exclude": (0, 200), "document_apps": (0, 50)},
    "DNS-BURST": {"window_minutes": (1, 60), "threshold": (20, 100000), "factor": (2, 100), "history_days": (1, 90), "min_history": (50, 1000000)},
    "DNS-MANY-DOMAINS": {"window_minutes": (1, 60), "threshold": (10, 100000)},
    "DNS-NEW-DOMAINS": {"window_minutes": (1, 120), "threshold": (5, 10000), "history_days": (1, 90), "min_history": (50, 1000000)},
    "DNS-NEW-PROCESS": {"min_history": (50, 1000000)},
    "NET-BURST": {"window_minutes": (1, 60), "threshold": (20, 100000), "factor": (2, 100), "history_days": (1, 90), "min_history": (50, 1000000)},
    "NET-MANY-DESTS": {"window_minutes": (1, 60), "threshold": (10, 100000), "internal_at": (2, 100000)},
    "NET-NEW-DESTS": {"window_minutes": (1, 120), "threshold": (5, 10000), "history_days": (1, 90), "min_history": (50, 1000000)},
    "NET-NEW-PROCESS": {"min_history": (50, 1000000)},
    "NET-ADMIN-PORT": {"ports": (1, 30), "min_history": (10, 1000000)},
    "AI-BEHAVIOUR": _AI_LIMITS,
}
HELP = {
    "threshold": "How many in the window raise the alert.",
    "window_minutes": "How far back to count, in minutes (at most one day).",
    "high_at": "From this many the alert is one level higher. Must be above the threshold.",
    "failures": "Failed sign-ins needed before the successful one.",
    "medium_at": "From this many denied requests the alert is one level higher. Must be at least 2.",
    "history_days": "Days of sign-ins to compare with. Cannot be longer than events are kept.",
    "min_history": "Earlier records needed before anything counts as new.",
    "start_hour": "Working day starts at this hour (0-23, local time).",
    "end_hour": "Working day ends at this hour (0-23). Below the start hour means the day runs past midnight.",
    "utc_offset_minutes": "Local time zone as minutes from UTC, in steps of 15 (India is 330).",
    "names": "Program names, one per line, without a folder (for example certutil.exe).",
    "powershell_flags": "PowerShell command-line options to flag, one per line.",
    "factor": "How many times the computer's usual amount (for the same length of time) counts as unusual.",
    "internal_at": "From this many different local-network addresses the alert is one level higher.",
    "familiar_runs": "Runs of the same tool by the same parent program in the history days that make it familiar (then informational only).",
    "exclude": "Programs this rule leaves out, one per line: a name (backup.exe) or parent>program (svchost.exe>wmic.exe). Their events "
               "are still stored, and each one left out is counted on this page.",
    "document_apps": "Programs that open documents or web pages, one per line; a program they start is raised a level.",
    "min_runs": "Earlier runs of the program on this computer needed before its parent is compared.",
    "ports": "Destination port numbers, one per line (445 file sharing, 3389 remote desktop, 5985 remote PowerShell).",
    **_AI_HELP,
}


def normalise_params(params: dict) -> dict:
    """Lists as the rules compare them: trimmed, lower case, no repeats, in the given order."""
    out = {}
    for k, v in params.items():
        out[k] = list(dict.fromkeys(x.strip().lower() for x in v if x.strip())) if isinstance(v, list) else v
    return out


def check_params(rule_id: str, params: dict, retention_days: int) -> list[str]:
    """Every problem with a rule's complete settings, in words; an empty list means they may be saved."""
    base = next((r["params"] for r in DEFAULT_RULES if r["rule_id"] == rule_id), None)
    limits = LIMITS.get(rule_id, {})
    errs = []
    if base is not None and set(params) != set(base):
        missing, unknown = sorted(set(base) - set(params)), sorted(set(params) - set(base))
        errs += [f"{k} is missing" for k in missing] + [f"{k} is not a setting of this rule" for k in unknown]
    for k, v in params.items():
        lo, hi = limits.get(k, (0, 100_000))
        if base is not None and k in base and isinstance(base[k], list) != isinstance(v, list):
            errs.append(f"{k} must be {'a list' if isinstance(base[k], list) else 'a whole number'}")
        elif isinstance(v, list):
            if not lo <= len(v) <= hi:
                errs.append(f"{k} needs {lo} to {hi} entries")
            bad = [x for x in v if not isinstance(x, str) or not 1 <= len(x) <= 80 or "\\" in x or "/" in x]
            if bad:
                errs.append(f"{k}: each entry must be 1 to 80 characters with no folder in it")
        elif type(v) is not int:
            errs.append(f"{k} must be a whole number")
        elif not lo <= v <= hi:
            errs.append(f"{k.replace('_', ' ')} must be between {lo} and {hi}")
    if errs:
        return errs
    p = params
    if rule_id == "AUTH-FAIL-BURST" and p["high_at"] <= p["threshold"]:
        errs.append(f"high at ({p['high_at']}) must be above the threshold ({p['threshold']})")
    if rule_id == "OFF-HOURS":
        if p["start_hour"] == p["end_hour"]:
            errs.append("start hour and end hour must differ")
        if p["utc_offset_minutes"] % 15:
            errs.append("utc offset minutes must be a multiple of 15 (real time zones are)")
    if rule_id == "AI-BEHAVIOUR" and p["high_rarer_than"] <= p["rarer_than"]:
        errs.append(f"high rarer than ({p['high_rarer_than']}) must be above rarer than ({p['rarer_than']})")
    if rule_id == "NET-ADMIN-PORT" and any(not x.isdigit() or not 1 <= int(x) <= 65535 for x in p["ports"]):
        errs.append("ports: each entry must be a port number from 1 to 65535")
    if "history_days" in p and p["history_days"] > retention_days:
        errs.append(f"history days ({p['history_days']}) cannot be longer than events are kept ({retention_days} days)")
    return errs


def seed_rules(db) -> int:
    """Add rules that are missing. A rule stored by an earlier version gets the settings added since then, at their default
    values, and keeps every setting an administrator changed; without this the worker would refuse the old settings and
    leave the rule out."""
    added = 0
    for r in DEFAULT_RULES:
        res = db.detection_rules.update_one({"rule_id": r["rule_id"]}, {"$setOnInsert": {**r, "created_at": now()}}, upsert=True)
        added += int(res.upserted_id is not None)
        if res.upserted_id is None:
            stored = db.detection_rules.find_one({"rule_id": r["rule_id"]}, {"params": 1, "version": 1})
            missing = {f"params.{k}": v for k, v in r["params"].items() if k not in (stored.get("params") or {})}
            if missing:
                db.detection_rules.update_one({"rule_id": r["rule_id"]}, {"$set": {**missing, "version": max(r["version"], stored.get("version", 1)),
                                                                                    "description": r["description"], "updated_at": now()}})
                log.info("rule %s: settings added by this version: %s", r["rule_id"], ", ".join(k[7:] for k in missing))
    return added


def load_rules(db) -> dict:
    """The rules that are on. One whose stored settings are invalid (changed outside LATERAL) is left out and logged,
    instead of stopping the worker."""
    from .config import RETENTION_DAYS
    rules = {}
    for r in db.detection_rules.find({"enabled": True}):
        errs = check_params(r["rule_id"], r.get("params") or {}, RETENTION_DAYS)
        if errs:
            log.error("rule %s not used: invalid settings (%s)", r["rule_id"], "; ".join(errs))
            continue
        rules[r["rule_id"]] = r
    return rules


def _bump(severity: str, steps: int = 1) -> str:
    return SEVERITIES[min(SEVERITIES.index(severity) + steps, len(SEVERITIES) - 1)]


def _recent(db, ev: dict, minutes: float, types: list[str], field: str = "account", outcome: str | None = None) -> list[dict]:
    """The entity's events of these types in the `minutes` up to and including this event (by event time)."""
    if not ev.get(field):
        return []
    q = {field: ev[field], "event_type": {"$in": types}, "ts": {"$gte": ev["ts"] - timedelta(minutes=minutes), "$lte": ev["ts"]},
         "provenance": ev["provenance"]}                       # never mix live events with replayed or test ones
    if outcome:
        q["outcome"] = outcome
    return list(db.security_events.find(q, {"event_id": 1, "ts": 1, "src_ip": 1, "resource": 1, "_id": 0}).sort("ts", 1))


def _hit(rule, ev, severity, evidence, reason, entity_field="account", extra=None):
    return {"rule": rule, "severity": severity, "evidence": evidence, "reason": reason, "entity_field": entity_field,
            "entity": ev.get(entity_field), "extra": extra or {}}


def evaluate(db, ev: dict, rules: dict) -> list[dict]:
    """Rule hits for one stored event. Each hit names its evidence events, its reason in words and its severity."""
    hits = []
    t = ev["event_type"]

    r = rules.get("AUTH-FAIL-BURST")
    if r and t in FAIL_TYPES:
        p = r["params"]
        ev_list = _recent(db, ev, p["window_minutes"], FAIL_TYPES)
        if len(ev_list) >= p["threshold"]:
            sev = r["severity"] if len(ev_list) < p["high_at"] else _bump(r["severity"])
            hits.append(_hit(r, ev, sev, ev_list, f"{len(ev_list)} failed sign-ins in {p['window_minutes']} minutes "
                                                  f"(rule: {p['threshold']} or more; {p['high_at']} or more is high)"))

    r = rules.get("AUTH-SUCCESS-AFTER-FAIL")
    if r and t in SUCCESS_TYPES:
        p = r["params"]
        fails = [e for e in _recent(db, ev, p["window_minutes"], FAIL_TYPES) if e["ts"] <= ev["ts"]]
        if len(fails) >= p["failures"]:
            hits.append(_hit(r, ev, r["severity"], fails + [{"event_id": ev["event_id"], "ts": ev["ts"]}],
                             f"successful sign-in after {len(fails)} failures in the previous {p['window_minutes']} minutes"))

    r = rules.get("ACCESS-DENIED")
    if r and t == "resource.denied":
        p = r["params"]
        ev_list = _recent(db, ev, p["window_minutes"], ["resource.denied"])
        sev = r["severity"] if len(ev_list) < p["medium_at"] else _bump(r["severity"])
        res = sorted({e.get("resource") or "?" for e in ev_list})
        hits.append(_hit(r, ev, sev, ev_list, f"{len(ev_list)} denied request(s) in {p['window_minutes']} minutes: {', '.join(res)[:200]}"))

    r = rules.get("DOWNLOAD-BURST")
    if r and t == "file.download":
        p = r["params"]
        ev_list = _recent(db, ev, p["window_minutes"], ["file.download"])
        if len(ev_list) >= p["threshold"]:
            hits.append(_hit(r, ev, r["severity"], ev_list, f"{len(ev_list)} downloads in {p['window_minutes']} minutes "
                                                            f"(rule: {p['threshold']} or more)"))

    r = rules.get("NEW-DEVICE")
    if r and t == "auth.login.success" and ev.get("account"):
        p = r["params"]
        device = (ev.get("details") or {}).get("device")
        past = list(db.security_events.find({"account": ev["account"], "event_type": "auth.login.success", "provenance": ev["provenance"],
                                             "ts": {"$gte": ev["ts"] - timedelta(days=p["history_days"]), "$lt": ev["ts"]}},
                                            {"src_ip": 1, "details": 1, "_id": 0}))
        if len(past) >= p["min_history"]:
            seen_dev = {(e.get("details") or {}).get("device") for e in past}
            seen_ip = {e.get("src_ip") for e in past}
            new = [w for w, flag in (("device", device and device not in seen_dev), ("address", ev.get("src_ip") not in seen_ip)) if flag]
            if new:
                hits.append(_hit(r, ev, r["severity"], [{"event_id": ev["event_id"], "ts": ev["ts"]}],
                                 f"{' and '.join(new)} not used by this account in the last {p['history_days']} days "
                                 f"({len(past)} earlier sign-ins)"))

    r = rules.get("AUTH-NEW-HOSTS")
    if r and t in SUCCESS_TYPES and ev.get("account") and ev.get("host"):
        p = r["params"]
        base = {"account": ev["account"], "event_type": {"$in": SUCCESS_TYPES}, "provenance": ev["provenance"]}
        earlier = {**base, "ts": {"$gte": ev["ts"] - timedelta(days=p["history_days"]), "$lt": ev["ts"] - timedelta(minutes=p["window_minutes"])}}
        before = db.security_events.count_documents(earlier, limit=p["min_history"])
        if before >= p["min_history"]:
            window = {**base, "ts": {"$gte": ev["ts"] - timedelta(minutes=p["window_minutes"]), "$lte": ev["ts"]}}
            hosts = set(db.security_events.distinct("host", window)) - {None}
            new = hosts - set(db.security_events.distinct("host", {**earlier, "host": {"$in": sorted(hosts)}}))
            if ev["host"] in new and len(new) >= p["threshold"]:
                sev = _bump(r["severity"]) if len(new) >= 2 * p["threshold"] else r["severity"]
                evidence = list(db.security_events.find({**window, "host": {"$in": sorted(new)}}, {"event_id": 1, "ts": 1, "_id": 0})
                                .sort("ts", 1).limit(EVIDENCE_CAP))
                hits.append(_hit(r, ev, sev, evidence,
                                 f"{ev['account']} signed in to {len(new)} computers in {p['window_minutes']} minutes that it had not signed "
                                 f"in to in the previous {p['history_days']} days ({before if before < p['min_history'] else str(p['min_history']) + '+'} "
                                 f"earlier sign-ins): {_examples(new)}"))

    r = rules.get("OFF-HOURS")
    if r and t in SUCCESS_TYPES and ev.get("account"):
        p = r["params"]
        local = ev["ts"] + timedelta(minutes=p["utc_offset_minutes"])
        s_, e_ = p["start_hour"], p["end_hour"]
        working = s_ <= local.hour < e_ if s_ < e_ else (local.hour >= s_ or local.hour < e_)   # a day past midnight
        if not working:
            hits.append(_hit(r, ev, r["severity"], [{"event_id": ev["event_id"], "ts": ev["ts"]}],
                             f"signed in at {local:%H:%M} local time; working hours are {p['start_hour']:02d}:00-{p['end_hour']:02d}:00"))

    if t == "process.start" and ev.get("host") and ev.get("process"):
        hits += _process(db, ev, rules)

    if t == "dns.query" and ev.get("host") and ev.get("dest"):
        hits += _dns(db, ev, rules)
    if t == "network.connection" and ev.get("host") and ev.get("dest") and (ev.get("details") or {}).get("outgoing"):
        hits += _net(db, ev, rules)
    return hits


# ------------------------------------------------------------------ processes (requirement 13)
def _excluded(db, r: dict, name: str, parent: str) -> bool:
    """True when the rule's exclusion list names this program (or parent>program). Each match is counted, so the rules page
    shows how much an exclusion hides; the event itself is stored as usual."""
    ex = r["params"].get("exclude") or []
    if name in ex or f"{parent}>{name}" in ex:
        db.rule_counters.update_one({"rule_id": r["rule_id"]}, {"$inc": {"excluded": 1}, "$set": {"last_excluded_at": now(),
                                                                                                 "last_excluded": f"{parent}>{name}"}},
                                    upsert=True)
        return True
    return False


def _process(db, ev: dict, rules: dict) -> list[dict]:
    hits, host, ts = [], ev["host"], ev["ts"]
    name, parent = _prog(ev["process"]), _prog(ev.get("parent_process")) if ev.get("parent_process") else "unknown parent"
    details = ev.get("details") or {}
    cmd = str(details.get("command_line") or "")
    base = {"host": host, "event_type": "process.start", "provenance": ev["provenance"]}
    this = [{"event_id": ev["event_id"], "ts": ts}]

    r = rules.get("PROC-DUAL-USE")
    if r:
        p = r["params"]
        flagged = name in p["names"] or (name in ("powershell.exe", "pwsh.exe") and any(f in cmd.lower() for f in p["powershell_flags"]))
        if flagged and not _excluded(db, r, name, parent):
            hist = {**base, "process": ev["process"], "ts": {"$gte": ts - timedelta(days=p["history_days"]), "$lt": ts}}
            if ev.get("parent_process"):
                hist["parent_process"] = ev["parent_process"]
            runs = db.security_events.count_documents(hist, limit=p["familiar_runs"])
            from_doc = parent in p["document_apps"]
            if from_doc:
                sev, why = _bump(r["severity"]), f"started by {parent}, a program that opens documents or web pages"
            elif runs >= p["familiar_runs"]:
                sev, why = "informational", (f"familiar here: {parent} started it at least {runs} times in the past "
                                             f"{p['history_days']} days")
            else:
                sev, why = r["severity"], (f"started by {parent}; {runs} earlier run(s) by the same parent in the past "
                                           f"{p['history_days']} days")
            extra = [f"integrity {details['integrity']}" if details.get("integrity") else None,
                     f"elevation {details['elevation']}" if details.get("elevation") else None,
                     f"command line: {cmd[:160]}" if cmd else None]
            hits.append(_hit(r, ev, sev, this, f"{name} started on {host}" + (f" as {ev['account']}" if ev.get("account") else "")
                             + f"; {why}" + "".join(f"; {x}" for x in extra if x), entity_field="host"))

    r = rules.get("PROC-NEW")
    if r:
        p = r["params"]
        before = {**base, "ts": {"$lt": ts}}
        if db.security_events.count_documents(before, limit=p["min_history"]) >= p["min_history"] and \
                db.security_events.count_documents({**before, "process": ev["process"]}, limit=1) == 0 and \
                not _excluded(db, r, name, parent):
            hits.append(_hit(r, ev, r["severity"], this, f"first run of {name} on {host}" + (f", started by {parent}" if ev.get("parent_process") else ""),
                             entity_field="host"))

    r = rules.get("PROC-NEW-PARENT")
    if r and ev.get("parent_process"):
        p = r["params"]
        hist = {**base, "process": ev["process"], "ts": {"$gte": ts - timedelta(days=p["history_days"]), "$lt": ts}}
        runs = db.security_events.count_documents(hist, limit=p["min_runs"])
        if runs >= p["min_runs"] and db.security_events.count_documents({**hist, "parent_process": ev["parent_process"]}, limit=1) == 0 \
                and not _excluded(db, r, name, parent):
            usual = sorted({_prog(x) for x in db.security_events.distinct("parent_process", hist) if x})
            from_doc = parent in p["document_apps"]
            hits.append(_hit(r, ev, _bump(r["severity"]) if from_doc else r["severity"], this,
                             f"{name} on {host} was started by {parent}, which never started it here in the past {p['history_days']} days "
                             f"(at least {runs} runs, usually by {_examples(usual, 3)})"
                             + ("; the parent opens documents or web pages" if from_doc else "")
                             + (f"; command line: {cmd[:160]}" if cmd else ""), entity_field="host"))
    return hits


# ------------------------------------------------------------------ DNS (requirement 11)
EVIDENCE_CAP = 50              # events kept as an alert's evidence; the reason gives the full count


def _prog(path: str | None) -> str:
    return (path or "unknown program").replace("/", "\\").split("\\")[-1].lower()


def _top_programs(db, q: dict, n: int = 3) -> str:
    counts = {}
    for e in db.security_events.find(q, {"process": 1, "_id": 0}):
        k = _prog(e.get("process"))
        counts[k] = counts.get(k, 0) + 1
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return ", ".join(f"{k} ({v})" for k, v in top)


def _examples(names, n: int = 5) -> str:
    names = sorted(names)
    return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def _active_hours(db, q: dict) -> int:
    """How many distinct clock hours had events matching q (counted in the database, not by reading the events)."""
    hour = {"y": {"$year": "$ts"}, "m": {"$month": "$ts"}, "d": {"$dayOfMonth": "$ts"}, "h": {"$hour": "$ts"}}
    return len(list(db.security_events.aggregate([{"$match": q}, {"$group": {"_id": hour}}])))


def _evidence(db, q):
    return list(db.security_events.find(q, {"event_id": 1, "ts": 1, "_id": 0}).sort("ts", -1).limit(EVIDENCE_CAP))


def _burst(db, ev: dict, r: dict, base: dict, what: str, verb: str) -> list[dict]:
    """`what` in the rule's window against this computer's usual amount in an active hour of the past days."""
    p, ts, host = r["params"], ev["ts"], ev["host"]
    q = {**base, "ts": {"$gte": ts - timedelta(minutes=p["window_minutes"]), "$lte": ts}}
    n = db.security_events.count_documents(q)
    if n < p["threshold"]:                       # cheap count first; the baseline only when it could matter
        return []
    hist = {**base, "ts": {"$gte": ts - timedelta(days=p["history_days"]), "$lt": ts - timedelta(minutes=p["window_minutes"])}}
    past = db.security_events.count_documents(hist)
    if past < p["min_history"]:
        return []
    usual = past / max(_active_hours(db, hist), 1) * p["window_minutes"] / 60
    if n < p["factor"] * usual:
        return []
    sev = _bump(r["severity"]) if n >= 2 * p["threshold"] and n >= 2 * p["factor"] * usual else r["severity"]
    return [_hit(r, ev, sev, _evidence(db, q),
                 f"{n} {what} in {p['window_minutes']} minutes on {host}; in an active hour of the past {p['history_days']} days it "
                 f"{verb} about {usual:.0f} in {p['window_minutes']} minutes. Busiest programs: {_top_programs(db, q)}",
                 entity_field="host")]


def _dns(db, ev: dict, rules: dict) -> list[dict]:
    hits, host, ts = [], ev["host"], ev["ts"]
    base = {"host": host, "event_type": "dns.query", "provenance": ev["provenance"]}

    def window(minutes):
        return {**base, "ts": {"$gte": ts - timedelta(minutes=minutes), "$lte": ts}}

    r = rules.get("DNS-BURST")
    if r:
        hits += _burst(db, ev, r, base, "DNS lookups", "made")

    r = rules.get("DNS-MANY-DOMAINS")
    if r:
        p = r["params"]
        q = window(p["window_minutes"])
        names = db.security_events.distinct("dest", q)
        if len(names) >= p["threshold"]:
            hits.append(_hit(r, ev, r["severity"], _evidence(db, q),
                             f"{len(names)} different domains looked up in {p['window_minutes']} minutes on {host}, for example "
                             f"{_examples(names)}. Programs: {_top_programs(db, q)}", entity_field="host"))

    r = rules.get("DNS-NEW-DOMAINS")
    if r:
        p = r["params"]
        earlier = {**base, "ts": {"$gte": ts - timedelta(days=p["history_days"]), "$lt": ts - timedelta(minutes=p["window_minutes"])}}
        if db.security_events.count_documents({**earlier, "dest": ev["dest"]}, limit=1) == 0 and \
                db.security_events.count_documents(earlier, limit=p["min_history"]) >= p["min_history"]:
            q = window(p["window_minutes"])
            names = set(db.security_events.distinct("dest", q))
            new = names - set(db.security_events.distinct("dest", {**earlier, "dest": {"$in": sorted(names)}}))
            if len(new) >= p["threshold"]:
                hits.append(_hit(r, ev, r["severity"], _evidence(db, {**q, "dest": {"$in": sorted(new)}}),
                                 f"{len(new)} domains in {p['window_minutes']} minutes that {host} had not looked up in the previous "
                                 f"{p['history_days']} days, for example {_examples(new)}. New domains on their own are normal",
                                 entity_field="host"))

    r = rules.get("DNS-NEW-PROCESS")
    if r and ev.get("process"):
        p = r["params"]
        before = {**base, "ts": {"$lt": ts}}
        if db.security_events.count_documents(before, limit=p["min_history"]) >= p["min_history"] and \
                db.security_events.count_documents({**before, "process": ev["process"]}, limit=1) == 0:
            name = _prog(ev["process"])
            tools = (rules.get("PROC-DUAL-USE") or {}).get("params", {}).get("names") or \
                next(x["params"]["names"] for x in DEFAULT_RULES if x["rule_id"] == "PROC-DUAL-USE")
            tool = name in tools
            hits.append(_hit(r, ev, _bump(r["severity"]) if tool else r["severity"], [{"event_id": ev["event_id"], "ts": ev["ts"]}],
                             f"{name} looked up {ev['dest']}: the first DNS lookup by this program on {host}"
                             + (" (a program attackers often misuse)" if tool else ""), entity_field="host"))
    return hits


# ------------------------------------------------------------------ network connections (requirement 12)
def _addr(dest: str) -> tuple[str, str]:
    """"ip:port" -> (ip, port); IPv6 addresses keep their own colons."""
    ip, _, port = dest.rpartition(":")
    return (ip or dest).strip("[]"), port


def _private(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback and not a.is_link_local


def _started(db, ev: dict) -> tuple[list[dict], str]:
    """The latest start of this program on this computer in the day before the connection: process evidence for the
    network alert, and a sentence saying when and by what it was started."""
    q = {"host": ev["host"], "event_type": "process.start", "process": ev["process"], "provenance": ev["provenance"],
         "ts": {"$gte": ev["ts"] - timedelta(days=1), "$lte": ev["ts"]}}
    start = next(iter(db.security_events.find(q).sort("ts", -1).limit(1)), None)
    if start is None:
        return [], "no start of this program was recorded in the day before"
    by = f" by {_prog(start.get('parent_process'))}" if start.get("parent_process") else ""
    who = f" as {start['account']}" if start.get("account") else ""
    return [{"event_id": start["event_id"], "ts": start["ts"]}], f"it was started {start['ts']:%d %b %H:%M} UTC{by}{who}"


def _tools(rules: dict) -> list[str]:
    return (rules.get("PROC-DUAL-USE") or {}).get("params", {}).get("names") or \
        next(x["params"]["names"] for x in DEFAULT_RULES if x["rule_id"] == "PROC-DUAL-USE")


def _net(db, ev: dict, rules: dict) -> list[dict]:
    hits, host, ts = [], ev["host"], ev["ts"]
    base = {"host": host, "event_type": "network.connection", "provenance": ev["provenance"], "details.outgoing": True}

    def window(minutes):
        return {**base, "ts": {"$gte": ts - timedelta(minutes=minutes), "$lte": ts}}

    r = rules.get("NET-BURST")
    if r:
        hits += _burst(db, ev, r, base, "outgoing connections", "made")

    r = rules.get("NET-MANY-DESTS")
    if r:
        p = r["params"]
        q = window(p["window_minutes"])
        dests = db.security_events.distinct("dest", q)
        ips = {_addr(d)[0] for d in dests}
        if len(ips) >= p["threshold"]:
            inside = sorted(i for i in ips if _private(i))
            ports = sorted({_addr(d)[1] for d in dests if _addr(d)[0] in inside}, key=lambda x: (len(x), x))
            sev = _bump(r["severity"]) if len(inside) >= p["internal_at"] else r["severity"]
            hits.append(_hit(r, ev, sev, _evidence(db, q),
                             f"{len(ips)} different addresses in {p['window_minutes']} minutes from {host}, {len(inside)} of them on "
                             f"the local network" + (f" (ports {_examples(ports, 4)}; for example {_examples(inside, 4)})" if inside else "")
                             + f". Programs: {_top_programs(db, q)}", entity_field="host"))

    r = rules.get("NET-NEW-DESTS")
    if r:
        p = r["params"]
        earlier = {**base, "ts": {"$gte": ts - timedelta(days=p["history_days"]), "$lt": ts - timedelta(minutes=p["window_minutes"])}}
        if db.security_events.count_documents({**earlier, "dest": ev["dest"]}, limit=1) == 0 and \
                db.security_events.count_documents(earlier, limit=p["min_history"]) >= p["min_history"]:
            q = window(p["window_minutes"])
            dests = set(db.security_events.distinct("dest", q))
            new = dests - set(db.security_events.distinct("dest", {**earlier, "dest": {"$in": sorted(dests)}}))
            if len(new) >= p["threshold"]:          # compared as address and port, so the database does the matching
                hits.append(_hit(r, ev, r["severity"], _evidence(db, {**q, "dest": {"$in": sorted(new)}}),
                                 f"{len(new)} destinations (address and port) in {p['window_minutes']} minutes that {host} had not "
                                 f"connected to in the previous {p['history_days']} days, for example {_examples(new)}. "
                                 f"New addresses on their own are normal", entity_field="host"))

    if not ev.get("process"):
        return hits
    name = _prog(ev["process"])
    tool = name in _tools(rules)
    dest_name = (ev.get("details") or {}).get("dest_name")
    where = ev["dest"] + (f" ({dest_name})" if dest_name else "")

    r = rules.get("NET-NEW-PROCESS")
    if r:
        p = r["params"]
        before = {**base, "ts": {"$lt": ts}}
        if db.security_events.count_documents(before, limit=p["min_history"]) >= p["min_history"] and \
                db.security_events.count_documents({**before, "process": ev["process"]}, limit=1) == 0:
            start_ev, started = _started(db, ev)
            hits.append(_hit(r, ev, _bump(r["severity"]) if tool else r["severity"],
                             start_ev + [{"event_id": ev["event_id"], "ts": ts}],
                             f"{name} connected to {where}: the first network connection by this program on {host}; {started}"
                             + (" (a program attackers often misuse)" if tool else ""), entity_field="host"))

    r = rules.get("NET-ADMIN-PORT")
    if r:
        p = r["params"]
        ip, port = _addr(ev["dest"])
        if port in p["ports"] and _private(ip):
            before = {**base, "ts": {"$lt": ts}}
            same = {**before, "process": ev["process"], "dest": {"$regex": f":{port}$"}}
            if db.security_events.count_documents(before, limit=p["min_history"]) >= p["min_history"] and \
                    db.security_events.count_documents(same, limit=1) == 0:
                start_ev, started = _started(db, ev)
                label = {"445": "file sharing (SMB)", "139": "file sharing (NetBIOS)", "135": "RPC", "3389": "remote desktop",
                         "5985": "remote PowerShell", "5986": "remote PowerShell (TLS)", "22": "SSH"}.get(port, f"port {port}")
                hits.append(_hit(r, ev, _bump(r["severity"]) if tool else r["severity"],
                                 start_ev + [{"event_id": ev["event_id"], "ts": ts}],
                                 f"{name} on {host}" + (f" (account {ev['account']})" if ev.get("account") else "")
                                 + f" connected to {where}, {label}; it had not used this port from {host} before; {started}"
                                 + (" (a program attackers often misuse)" if tool else ""), entity_field="host"))
    return hits
