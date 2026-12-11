"""Turns Windows event records into LATERAL events. Plain Python with no Windows calls, so it is tested on any system.

Read from the Security log: 4624 (logon), 4625 (failed logon), 4688 (process started; only when Windows is set to
audit process creation). Read from Sysmon when it is installed: 1 (process started), 3 (network connection),
22 (DNS query). Sysmon gives the program and the address of a connection, not bytes or packets.

What is left out on purpose: the computer's own accounts (names ending in $), built-in service accounts, and service
and batch logons; together they are most of the log and say nothing about people. Command lines are scrubbed of
anything that looks like a password before they leave the computer (best effort, see scrub_command_line).
"""
import ipaddress
import re
import xml.etree.ElementTree as ET

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SECURITY = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-", ""}
LOGON_TYPES = {2: "interactive", 3: "network", 7: "unlock", 8: "network (clear text)", 9: "new credentials",
               10: "remote desktop", 11: "cached interactive", 12: "cached remote", 13: "cached unlock"}   # 4 batch, 5 service: skipped
FAILURES = {"0xc000006a": "wrong password", "0xc0000064": "no such user", "0xc0000234": "account locked out",
            "0xc0000072": "account disabled", "0xc000006f": "outside allowed hours", "0xc0000070": "not allowed from this computer",
            "0xc0000071": "password expired", "0xc0000193": "account expired", "0xc0000133": "clocks out of step",
            "0xc000015b": "logon type not allowed", "0xc0000224": "password must change", "0xc000006d": "bad user name or password"}

_SECRET_FLAG = re.compile(r"""(?ix)((?:^|\s)(?:-{1,2}|/)(?:password|passwd|pwd|pass|secret|token|apikey|api-key|key)(?:[:=]|\s+))
                              ("[^"]*"|'[^']*'|\S+)""")
_SECRET_PAIR = re.compile(r"(?i)\b(\w*(?:password|passwd|pwd|secret|token|apikey|api_key)\w*)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&]+)")
_URL_CREDS = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_NET_USER = re.compile(r"(?i)\b(net1?(?:\.exe)?\s+(?:user|use))\b.*")
_SECURE_STRING = re.compile(r"(?i)(convertto-securestring\s+(?:-string\s+)?)(\"[^\"]*\"|'[^']*'|\S+)")
_ENCODED = re.compile(r"(?i)((?:^|\s)-e(?:nc(?:odedcommand)?|c)?\s+)([A-Za-z0-9+/=]{16,})")


def scrub_command_line(cmd: str | None, limit: int = 500) -> str | None:
    """Remove what commonly carries a secret: -password values, password=..., credentials in URLs, everything after
    'net user' / 'net use', ConvertTo-SecureString strings, and the body of an encoded PowerShell command (only its
    length is kept, so the '-enc' flag stays visible to the rules). Best effort: a secret in an unusual form can pass."""
    if not cmd:
        return None
    s = _ENCODED.sub(lambda m: f"{m.group(1)}[encoded, {len(m.group(2))} characters]", cmd)
    s = _NET_USER.sub(lambda m: f"{m.group(1)} [arguments removed]", s)
    s = _SECURE_STRING.sub(lambda m: f"{m.group(1)}[redacted]", s)
    s = _SECRET_FLAG.sub(lambda m: f"{m.group(1)}[redacted]", s)
    s = _SECRET_PAIR.sub(lambda m: f"{m.group(1)}=[redacted]", s)
    s = _URL_CREDS.sub(lambda m: f"{m.group(1)}[redacted]@", s)
    s = re.sub(r"[\x00-\x1f\x7f]", " ", s)
    return s[:limit]


def parse_xml(xml: str) -> dict:
    """One rendered event (EvtRender XML) as a plain dict: id, record number, time, computer, channel and its data fields."""
    root = ET.fromstring(xml)
    sysn = root.find("e:System", NS)
    data = {}
    for d in root.iterfind("e:EventData/e:Data", NS):
        if d.get("Name"):
            data[d.get("Name")] = (d.text or "").strip()
    t = sysn.find("e:TimeCreated", NS).get("SystemTime")
    return {"event_id": int(sysn.find("e:EventID", NS).text), "record": int(sysn.find("e:EventRecordID", NS).text),
            "time": _iso(t), "computer": (sysn.find("e:Computer", NS).text or "").strip(),
            "channel": (sysn.find("e:Channel", NS).text or "").strip(), "data": data}


def _iso(t: str) -> str:
    """Windows writes 7 decimal places ('2026-12-07T12:34:56.1234567Z'); keep 6 and an explicit UTC offset."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$", t.strip())
    if not m:
        raise ValueError(f"unexpected time {t!r}")
    return m.group(1) + (f".{m.group(2)[:6]}" if m.group(2) else "") + "+00:00"


def _person(name: str | None) -> str | None:
    """A person's account name, or None for the computer's own and built-in service accounts."""
    n = (name or "").strip()
    if "\\" in n:
        n = n.split("\\", 1)[1]
    low = n.lower()
    if low in SERVICE_ACCOUNTS or low.endswith("$") or low.startswith(("dwm-", "umfd-", "font driver host", "window manager")):
        return None
    return low[:128]


def _ip(v: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((v or "").strip().removeprefix("::ffff:")))
    except ValueError:
        return None                                   # "-", empty, or a name


def _int(v: str | None) -> int | None:
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return None


def to_event(rec: dict) -> dict | None:
    """A LATERAL event for one parsed record, or None when it is left out on purpose."""
    d, eid, ch = rec["data"], rec["event_id"], rec["channel"]
    stamp = re.sub(r"\D", "", rec["time"].split("+")[0])   # record numbers start again at 1 when a log is cleared
    base = {"source_event_id": f"{'sec' if ch == SECURITY else 'sysmon'}-{rec['record']}-{stamp}", "ts": rec["time"],
            "host": rec["computer"][:128] or None}
    if ch == SECURITY and eid in (4624, 4625):
        who = _person(d.get("TargetUserName"))
        ltype = _int(d.get("LogonType"))
        if who is None or (eid == 4624 and ltype not in LOGON_TYPES):
            return None
        details = {"logon_type": ltype, "logon_kind": LOGON_TYPES.get(ltype, "other"), "domain": d.get("TargetDomainName") or None,
                   "workstation": (d.get("WorkstationName") or None) if d.get("WorkstationName") != "-" else None,
                   "auth": d.get("AuthenticationPackageName") or None}
        if eid == 4624:
            details["elevated"] = d.get("ElevatedToken") == "%%1842"
            return {**base, "event_type": "windows.logon.success", "outcome": "success", "account": who, "src_ip": _ip(d.get("IpAddress")),
                    "session_ref": (d.get("TargetLogonId") or None), "details": details}
        code = (d.get("SubStatus") if d.get("SubStatus") not in (None, "", "0x0") else d.get("Status")) or ""
        details["reason"] = FAILURES.get(code.lower(), f"status {code}" if code else "unknown")
        return {**base, "event_type": "windows.logon.failure", "outcome": "failure", "account": who, "src_ip": _ip(d.get("IpAddress")),
                "details": details}
    if ch == SECURITY and eid == 4688:
        who = _person(d.get("SubjectUserName"))
        if who is None:
            return None
        return {**base, "event_type": "process.start", "outcome": "info", "account": who, "process": d.get("NewProcessName") or None,
                "parent_process": d.get("ParentProcessName") or None,
                "details": {"command_line": scrub_command_line(d.get("CommandLine")), "via": "security 4688",
                            "elevation": {"%%1936": "full", "%%1937": "elevated", "%%1938": "limited"}.get(d.get("TokenElevationType"))}}
    if ch == SYSMON and eid == 1:
        who = _person(d.get("User"))
        if who is None:
            return None
        return {**base, "event_type": "process.start", "outcome": "info", "account": who, "process": d.get("Image") or None,
                "parent_process": d.get("ParentImage") or None,
                "details": {"command_line": scrub_command_line(d.get("CommandLine")), "via": "sysmon 1",
                            "integrity": d.get("IntegrityLevel") or None}}
    if ch == SYSMON and eid == 3:
        who = _person(d.get("User"))
        if who is None:
            return None
        port = d.get("DestinationPort") or ""
        dest_ip = _ip(d.get("DestinationIp"))
        return {**base, "event_type": "network.connection", "outcome": "info", "account": who, "process": d.get("Image") or None,
                "src_ip": _ip(d.get("SourceIp")), "dest": (f"{dest_ip}:{port}" if dest_ip else None),
                "details": {"protocol": d.get("Protocol") or None, "outgoing": d.get("Initiated", "").lower() == "true",
                            "dest_name": (d.get("DestinationHostname") or None)}}
    if ch == SYSMON and eid == 22:
        who = _person(d.get("User"))
        if who is None:
            return None
        return {**base, "event_type": "dns.query", "outcome": "info", "account": who, "process": d.get("Image") or None,
                "dest": (d.get("QueryName") or "")[:256] or None, "details": {"status": d.get("QueryStatus") or None}}
    return None
