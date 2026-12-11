"""Reading the Windows event logs with pywin32 (Windows only). Kept small so the rest of the collector can be tested
anywhere; this part is checked on the laptop.

Reading the Security log needs administrator rights, or membership of the 'Event Log Readers' group. This module never
changes audit settings, group memberships or services: when something is missing it says what, and a person decides.
"""
import pywintypes
import win32evtlog

NOT_FOUND = (15007, 2)                 # ERROR_EVT_CHANNEL_NOT_FOUND, file not found: the log does not exist (no Sysmon)
DENIED = (5,)                          # access denied: not administrator and not in Event Log Readers
NO_MORE = 259                          # ERROR_NO_MORE_ITEMS


class Unavailable(Exception):
    def __init__(self, state: str):
        super().__init__(state)
        self.state = state


def _query(channel: str, xpath: str, reverse: bool = False):
    flags = win32evtlog.EvtQueryChannelPath | (win32evtlog.EvtQueryReverseDirection if reverse else win32evtlog.EvtQueryForwardDirection)
    try:
        return win32evtlog.EvtQuery(channel, flags, xpath)
    except pywintypes.error as e:
        if e.winerror in NOT_FOUND:
            raise Unavailable("not installed") from None
        if e.winerror in DENIED:
            raise Unavailable("no permission: run as administrator, or join the Event Log Readers group") from None
        raise Unavailable(f"error {e.winerror}: {e.strerror}") from None


def _next(handle, n: int):
    try:
        return win32evtlog.EvtNext(handle, n, 1000, 0)
    except pywintypes.error as e:
        if e.winerror == NO_MORE:
            return ()
        raise


def _edge(channel: str, newest: bool) -> int:
    got = _next(_query(channel, "*", reverse=newest), 1)
    if not got:
        return 0                                      # an empty log (just cleared, for example)
    from .mapping import parse_xml
    return parse_xml(win32evtlog.EvtRender(got[0], win32evtlog.EvtRenderEventXml))["record"]


def latest_record(channel: str) -> int:
    """The newest record number in the log, so a first start begins from now instead of reading years of history."""
    return _edge(channel, newest=True)


def oldest_record(channel: str) -> int:
    """The oldest record still in the log. It only grows while the log wraps; if it goes back, the log was cleared."""
    return _edge(channel, newest=False)


def read_after(channel: str, event_ids: list[int], after: int, limit: int = 500) -> list[str]:
    """XML of up to `limit` events with these ids and a record number above `after`, oldest first."""
    ids = " or ".join(f"EventID={i}" for i in event_ids)
    h = _query(channel, f"*[System[({ids}) and EventRecordID>{int(after)}]]")
    out = []
    while len(out) < limit:
        batch = _next(h, min(100, limit - len(out)))
        if not batch:
            break
        out.extend(win32evtlog.EvtRender(e, win32evtlog.EvtRenderEventXml) for e in batch)
    return out
