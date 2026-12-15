"""Live pages of the LATERAL console (operational beta).

They show what LATERAL sees on your own network: the Corvane demo intranet and the Windows collector. Everything comes
from the live service's API with the signed-in person's token; the API decides what each role may see and change,
and these pages only hide the buttons a role could not use anyway. The research pages (LANL Cyber1) are separate and
need no sign-in, because they hold only the public dataset.
"""
import datetime as dt
import io
import json
import pathlib
import math
import re
import struct
import time as _time
import wave

import altair as alt
import pandas as pd
import streamlit as st

from . import live_api as L

ui = None          # set by streamlit_app: head, kpis, label, table, note, tip, E, C, filter_bar, chart_cfg
pages = {}         # set by streamlit_app: the live st.Page objects, for links between pages

SEV = ["informational", "low", "medium", "high", "critical"]
SEV_COLOR = {"critical": "#EF6B63", "high": "#E8833A", "medium": "#D9B23A", "low": "#6A9DDF", "informational": "#939DAB"}
SEV_MARK = {"critical": "◆◆", "high": "◆", "medium": "■", "low": "●", "informational": "○"}       # shape, not colour alone
PROV = {"live-portal": "Live · intranet", "live-windows": "Live · Windows", "live-external": "Live · external",
        "replay-lanl": "Replay · LANL", "test-fixture": "Test"}
STATUS = {"new": "New", "open": "Open", "investigating": "Investigating", "confirmed": "Confirmed attack",
          "dismissed": "Dismissed (benign)", "inconclusive": "Inconclusive", "resolved": "Resolved", "closed": "Closed"}
DECISIONS = {"confirmed", "dismissed", "inconclusive", "resolved", "closed"}
EVENT_NAMES = {"auth.login.success": "Sign-in", "auth.login.failure": "Failed sign-in", "auth.logout": "Sign-out",
               "resource.access": "Page opened", "resource.denied": "Refused", "file.download": "Download",
               "session.activity": "Session", "windows.logon.success": "Windows logon", "windows.logon.failure": "Failed Windows logon",
               "process.start": "Program started", "network.connection": "Network connection", "dns.query": "DNS lookup"}
LOCAL = dt.datetime.now().astimezone().tzinfo
# Activity kinds, in stack order, with the chart guidelines' validated dark categorical colours (checked on #1B2028)
KIND_ORDER = ["browsing", "failed sign-ins", "sign-ins", "downloads", "refused", "computer activity"]
KIND_COLOR = dict(zip(KIND_ORDER, ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#4CB782"]))
_I = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
KIND_ICON = {"sign-ins": _I + '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="M10 17l5-5-5-5"/><path d="M15 12H3"/></svg>',
             "failed sign-ins": _I + '<circle cx="12" cy="12" r="9"/><path d="M15 9l-6 6M9 9l6 6"/></svg>',
             "refused": _I + '<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/></svg>',
             "downloads": _I + '<path d="M12 4v11"/><path d="M7 10l5 5 5-5"/><path d="M5 20h14"/></svg>',
             "browsing": _I + '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>',
             "computer activity": _I + '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M7 9l3 2.5L7 14M12 14h4M9 21h6"/></svg>'}
# What the dashboard band says about open alerts (10 Dec 2026). Alerts are leads, not confirmed attacks, so the words describe
# the work waiting rather than the network's state; and "nothing open" is never shown in green while part of the
# monitoring is down, because then LATERAL cannot see everything.
LEVELS = {"attack": ("Needs attention", "#EF6B63"), "watch": ("Review", "#D9B23A"), "calm": ("No open alerts", "#4CB782"),
          "blind": ("Monitoring incomplete", "#939DAB")}


def kind_of(event_type: str | None) -> str:
    t = event_type or ""
    if t.endswith(".failure"):
        return "failed sign-ins"
    if t in ("auth.login.success", "windows.logon.success"):
        return "sign-ins"
    return {"resource.denied": "refused", "file.download": "downloads", "process.start": "computer activity",
            "network.connection": "computer activity", "dns.query": "computer activity"}.get(t, "browsing")


def ago(seconds: int | None) -> str:
    if seconds is None:
        return "no events yet"
    if seconds < 60:
        return f"{seconds} s ago"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} h ago"
REFRESH = 5        # seconds between automatic refreshes, unless the person chose another in Settings
DEFAULT_PREFS = {"onboarded": False, "toured": False, "sound": False, "sound_from": "high", "popups": True, "refresh_seconds": REFRESH, "density": "comfortable",
                 "layout": "stacked", "time_range": 1440, "saved_views": [], "panel_rows": 8}
SOUND_FROM = {"medium": "Medium, high and critical", "high": "High and critical", "critical": "Critical only"}

CSS = """<style>
.sev { display:inline-flex; align-items:center; gap:6px; font-family:var(--mono); font-size:.72rem; font-weight:600; letter-spacing:.04em;
  border-radius:4px; padding:2px 8px; border:1px solid currentColor; text-transform:uppercase; white-space:nowrap; }
.lbanner { display:flex; gap:14px; align-items:center; border-radius:10px; padding:11px 16px; margin:0 0 14px 0; font-size:.92rem;
  background:linear-gradient(90deg, rgba(240,97,109,.16), rgba(240,97,109,.04)); border:1px solid rgba(240,97,109,.45); color:var(--text); }
.lbanner b { color:#EF6B63; font-family:var(--mono); letter-spacing:.06em; }
.lcard { background:var(--panel); border:1px solid var(--line2); border-radius:10px; padding:16px 18px; margin-bottom:12px; }
.lcard h3 { margin:6px 0 4px 0; font-size:1.2rem; font-weight:600; color:var(--text); }
.lcard .meta { font-size:.82rem; color:var(--muted); } .lcard .meta b { color:var(--text2); font-weight:500; }
.lcard p { color:var(--text2); margin:8px 0 0 0; line-height:1.55; }
.lgrid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px,1fr)); gap:10px; margin-top:12px; }
.lgrid div { background:var(--panel2); border-radius:7px; padding:8px 10px; font-size:.86rem; color:var(--text); overflow-wrap:anywhere; }
.lgrid span { display:block; font-family:var(--mono); font-size:.66rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); }
.seq { border-left:2px solid var(--line2); margin:6px 0 0 10px; padding-left:18px; }
.seq .st { position:relative; padding:4px 0 12px 0; }
.seq .st::before { content:""; position:absolute; left:-25px; top:9px; width:10px; height:10px; border-radius:50%; background:var(--bg); border:2px solid var(--amber); }
.seq .lk { font-family:var(--mono); font-size:.7rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); }
.seq .tt { color:var(--text); font-weight:600; } .seq .tm { font-family:var(--mono); font-size:.78rem; color:var(--muted); }
.bell { display:flex; align-items:center; gap:10px; background:#1F252E; border:1px solid #303844; border-radius:9px; padding:8px 11px; margin:0 0 6px 0; }
.bell svg { flex-shrink:0; } .bell .n { font-family:var(--mono); font-weight:600; font-size:.8rem; border-radius:10px; padding:1px 8px; background:#303844; color:#C5CDD8; }
.bell .n.hot { background:#EF6B63; color:#1A0B0D; } .bell .who { font-size:12.5px; color:#B4BDC9; line-height:1.25; flex:1; min-width:0; }
.mon { display:flex; align-items:center; gap:6px; font-size:12px; color:#C5CDD8; padding:0 4px 8px 4px; white-space:nowrap; }
.mon i { font-style:normal; color:var(--mc); font-size:10px; } .mon b { font-weight:500; color:var(--mc); overflow:hidden; text-overflow:ellipsis; }
.mon span { margin-left:auto; font-family:var(--mono); font-size:10.5px; color:#8A94A2; }
.bell .who small { display:block; font-family:var(--mono); font-size:10.5px; color:#8A94A2; letter-spacing:.08em; text-transform:uppercase; }
.arow { display:grid; grid-template-columns:118px minmax(0,1fr); gap:10px; align-items:start; padding:8px 2px; border-bottom:1px solid var(--line); }
.arow b { display:block; color:var(--text); font-weight:500; font-size:.9rem; line-height:1.3; }
.arow span:not(.sev) { font-family:var(--mono); font-size:.75rem; color:var(--muted); }
.nitem { border-bottom:1px solid var(--line); padding:9px 2px; } .nitem.unread .nt { color:var(--text); font-weight:600; }
.nitem .nt { color:var(--text2); } .nitem .nm { font-size:.78rem; color:var(--muted); font-family:var(--mono); }
.livepill { font-family:var(--mono); font-size:9.5px; letter-spacing:.12em; border:1px solid #4CB782; color:#4CB782; border-radius:3px; padding:0 5px; margin-left:6px; }
[class*="st-key-live_beep_"] { display:none; }
/* operations board */
.tband { display:grid; grid-template-columns:minmax(230px,1.1fr) minmax(0,2fr) minmax(0,1.5fr); gap:22px; align-items:center;
  background:var(--panel); border:1px solid var(--line2); border-radius:12px; padding:16px 20px; margin:0 0 16px 0; position:relative; overflow:hidden; }
.tband::before { content:""; position:absolute; inset:0 auto 0 0; width:5px; background:var(--lvl); }
.tlvl { display:flex; gap:14px; align-items:center; padding-left:6px; }
.pulse { width:12px; height:12px; border-radius:50%; background:var(--lvl); flex-shrink:0; }
.tk { font-family:var(--mono); font-size:.66rem; letter-spacing:.16em; color:var(--muted); text-transform:uppercase; }
.tw { font-size:1.55rem; font-weight:600; color:var(--lvl); line-height:1.15; letter-spacing:-.01em; }
.tsub { font-size:.8rem; color:var(--text2); }
.tnums { display:grid; grid-template-columns:repeat(5, minmax(0,1fr)); gap:4px; border-left:1px solid var(--line); border-right:1px solid var(--line); padding:0 18px; }
.tnums b { display:block; font-family:var(--mono); font-size:1.35rem; font-weight:600; color:var(--text); font-variant-numeric:tabular-nums; line-height:1.2; }
.tnums b small { font-size:.8rem; color:var(--muted); font-weight:500; }
.tnums span { font-size:.72rem; color:var(--muted); }
.thealth { display:flex; flex-wrap:wrap; gap:6px; justify-content:flex-end; }
.hp { display:inline-flex; align-items:center; gap:6px; font-size:.74rem; color:var(--text2); background:var(--panel2); border:1px solid var(--line); border-radius:20px; padding:3px 10px 3px 8px; white-space:nowrap; }
.hp i { width:8px; height:8px; border-radius:50%; background:#4CB782; } .hp.off i { background:transparent; border:1.5px solid #EF6B63; } .hp.off { color:#EF6B63; }
.bcard { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:15px 18px; height:100%; }
.bhead { display:flex; justify-content:space-between; align-items:baseline; gap:10px; margin-bottom:10px; }
.bhead .t { font-family:var(--mono); font-size:.7rem; letter-spacing:.13em; color:var(--muted); text-transform:uppercase; }
.bhead .r { font-size:.74rem; color:var(--muted); }
.ihead h3 { margin:6px 0 2px 0; font-size:1.15rem; font-weight:600; color:var(--text); }
.ihead .m { font-size:.8rem; color:var(--muted); } .ihead .m b { color:var(--text2); font-weight:500; }
.chain { display:grid; align-items:stretch; margin:16px 0 4px 0; }
.step { min-width:0; background:var(--panel2); border:1px solid var(--line2); border-top:3px solid var(--sev); border-radius:8px; padding:11px 13px; }
.step .n { font-family:var(--mono); font-size:.66rem; color:var(--muted); letter-spacing:.1em; }
.step .tt { font-size:.9rem; font-weight:600; color:var(--text); line-height:1.3; margin:3px 0 6px 0; word-break:normal; overflow-wrap:normal; }
.step .tm { font-family:var(--mono); font-size:.72rem; color:var(--muted); white-space:nowrap; }
.step .sv { font-family:var(--mono); font-size:.66rem; font-weight:600; letter-spacing:.06em; text-transform:uppercase; color:var(--sev); }
.link { display:flex; flex-direction:column; align-items:center; justify-content:center; gap:3px; }
.link i { display:block; width:100%; height:2px; background:var(--line2); position:relative; }
.link i::after { content:""; position:absolute; right:0; top:-4px; border:5px solid transparent; border-left:7px solid var(--line2); border-right:0; }
.link.ov i { background:repeating-linear-gradient(90deg, var(--line2) 0 5px, transparent 5px 9px); }
.link span { font-family:var(--mono); font-size:.62rem; letter-spacing:.08em; color:var(--muted); text-transform:uppercase; }
.risk .lt { font-family:var(--mono); font-size:.74rem; color:var(--muted); }
.risk { display:grid; grid-template-columns:34px minmax(0,1fr); gap:10px; align-items:center; padding:9px 0; border-bottom:1px solid var(--line); }
.risk:last-child { border-bottom:none; }
.risk .av { width:34px; height:34px; border-radius:8px; display:grid; place-items:center; font-weight:600; font-size:.9rem;
  color:var(--sev); background:color-mix(in srgb, var(--sev) 16%, transparent); border:1px solid color-mix(in srgb, var(--sev) 45%, transparent); }
.risk b { display:block; color:var(--text); font-weight:500; font-size:.9rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.risk span { font-size:.74rem; color:var(--muted); }
.ev { display:grid; grid-template-columns:62px 24px minmax(0,1fr); gap:8px; align-items:center; padding:6px 0; border-bottom:1px solid var(--line); font-size:.82rem; }
.ev:last-child { border-bottom:none; }
.ev .tm { font-family:var(--mono); font-size:.74rem; color:var(--muted); }
.ev .ic { width:24px; height:24px; border-radius:6px; display:grid; place-items:center; color:var(--k); background:color-mix(in srgb, var(--k) 16%, transparent); }
.ev .tx { color:var(--text2); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; } .ev .tx b { color:var(--text); font-weight:500; }
.ev .tx em { font-style:normal; color:var(--muted); }
.quiet { color:var(--muted); font-size:.86rem; padding:18px 0; }
.stale { display:flex; gap:12px; align-items:flex-start; border:1px solid #6B3A1E; background:#24170F; color:#F5C9A8; border-radius:10px;
  padding:10px 14px; margin:0 0 12px; font-size:.86rem; } .stale b { font-family:var(--mono); letter-spacing:.12em; color:#E8833A; }
.livestate { font-family:var(--mono); font-size:10px; letter-spacing:.14em; border-radius:3px; padding:1px 6px; margin-left:8px; vertical-align:2px; }
.livestate.on { border:1px solid #4CB782; color:#4CB782; } .livestate.off { border:1px solid #E8833A; color:#E8833A; }
.method { font-family:var(--mono); font-size:.68rem; letter-spacing:.06em; color:var(--muted); border:1px dashed var(--line2); border-radius:4px; padding:2px 7px; }
/* 9 Dec 2026: states, search, guided demo, breadcrumbs, shortcuts */
.empty { display:flex; gap:14px; align-items:center; border:1px dashed var(--line2); border-radius:12px; padding:18px 20px; margin:8px 0 14px;
  background:color-mix(in srgb, var(--panel) 70%, transparent); color:var(--text2); }
.empty .ico { width:40px; height:40px; border-radius:10px; display:grid; place-items:center; color:var(--amber); background:rgba(242,169,59,.1); flex-shrink:0; }
.empty b { display:block; color:var(--text); font-weight:600; } .empty span { font-size:.86rem; color:var(--muted); }
.callout.down { border-color:#6B3A1E; background:#24170F; color:#F5C9A8; } .callout.down b { color:#E8833A; }
.pausebar { border:1px solid #3A4350; background:#1F252E; color:var(--text2); border-radius:9px; padding:8px 14px; margin:0 0 12px; font-size:.86rem; }
.pausebar b:first-child { font-family:var(--mono); letter-spacing:.14em; color:var(--amber); margin-right:8px; }
.chip { display:inline-block; border:1px solid var(--amber); color:var(--text2); background:rgba(242,169,59,.08); border-radius:20px;
  padding:5px 12px; font-size:.84rem; } .chip b { color:var(--amber); }
.srow { padding:7px 2px; border-bottom:1px solid var(--line); color:var(--text2); font-size:.9rem; }
.srow b { color:var(--text); font-weight:600; } .srow em { font-style:normal; font-family:var(--mono); font-size:.74rem; color:var(--muted); margin-left:6px; }
.checks { display:grid; grid-template-columns:repeat(2, minmax(0,1fr)); gap:8px; }
.ck { display:flex; gap:12px; align-items:flex-start; background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:10px 12px; }
.ck i { font-style:normal; width:26px; height:26px; flex-shrink:0; border-radius:50%; display:grid; place-items:center; font-family:var(--mono);
  font-size:.8rem; font-weight:600; color:var(--muted); border:1.5px solid var(--line2); }
.ck.ok i { color:#101318; background:#4CB782; border-color:#4CB782; }
.ck b { display:block; color:var(--text); font-weight:600; font-size:.92rem; } .ck span { font-size:.82rem; color:var(--muted); }
.ck.step { margin:4px 0; } .ck.step.ok { border-color:rgba(60,196,180,.45); }
.crumbtxt { font-family:var(--mono); font-size:.72rem; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); line-height:2.4; }
.crumbtxt b { color:var(--text2); font-weight:500; } .crumbtxt.sub { line-height:1.6; margin:4px 0 2px; }
.st-key-crumbrow [data-testid="stPageLink"] a { padding:2px 8px !important; min-height:0 !important; }
.st-key-crumbrow [data-testid="stPageLink"] p { font-size:.78rem !important; color:#8DB5EA !important; }
.st-key-crumbrow [data-testid="stPageLink"] a span { color:#8DB5EA !important; }
.st-key-crumbrow { margin-bottom:-8px; }
.keys { display:grid; grid-template-columns:repeat(2, minmax(0,1fr)); gap:6px 14px; }
.keys div { display:flex; gap:10px; align-items:center; font-size:.84rem; color:var(--text2); }
.keys kbd { font-family:var(--mono); font-size:.74rem; color:var(--text); background:var(--panel2); border:1px solid var(--line2);
  border-bottom-width:2px; border-radius:5px; padding:1px 7px; min-width:56px; text-align:center; }
.st-key-kbdjs { display:none; }
@media (max-width: 1200px) {                       /* side by side needs room; on a laptop it falls back to one above the other */
  .st-key-lsplit > div > [data-testid="stHorizontalBlock"], .st-key-lsplit > [data-testid="stHorizontalBlock"] { flex-wrap: wrap; }
  .st-key-lsplit > div > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"],
  .st-key-lsplit > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] { flex: 1 1 100% !important; min-width: 100% !important; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation:none !important; transition:none !important; scroll-behavior:auto !important; }
  .pulse { box-shadow:none !important; }
}
@media (max-width: 900px) { .checks, .keys { grid-template-columns:1fr; } }
@media (max-width: 1100px) { .tband { grid-template-columns:1fr; } .tnums { border:none; padding:0; } .thealth { justify-content:flex-start; } }
@media (max-width: 900px) { .lgrid { grid-template-columns:repeat(2, minmax(0,1fr)); } }
</style>"""


# ------------------------------------------------------------------ small helpers
def css():
    st.markdown(CSS, unsafe_allow_html=True)
    if auth() and prefs().get("density") == "compact":          # tighter cards and gaps for people who want more on screen
        st.markdown("<style>.lcard{padding:11px 14px}.lgrid{gap:6px;margin-top:8px}.lgrid div{padding:5px 8px}"
                    ".bcard{padding:11px 14px}[data-testid='stVerticalBlock']{gap:.6rem}</style>", unsafe_allow_html=True)


def sev_html(s: str | None) -> str:
    s = s or "informational"
    return f'<span class="sev" style="color:{SEV_COLOR.get(s, "#939DAB")}">{SEV_MARK.get(s, "")} {ui.E(s)}</span>'


def sev_text(s: str | None) -> str:
    return f"{SEV_MARK.get(s, '')} {s}" if s else ""


def when(v, with_day: bool = False) -> str:
    """API time (UTC) shown in this computer's local time."""
    if not v:
        return "–"
    t = pd.Timestamp(v)
    t = (t.tz_localize("UTC") if t.tzinfo is None else t).tz_convert(LOCAL)
    today = dt.datetime.now(LOCAL).date()
    return t.strftime("%H:%M:%S") if (t.date() == today and not with_day) else t.strftime("%d %b %H:%M:%S")


def auth() -> dict | None:
    return st.session_state.get("live_auth")


def prefs() -> dict:
    return DEFAULT_PREFS | st.session_state.get("live_prefs", {})


def every() -> str:
    return f"{prefs()['refresh_seconds']}s"


def can(perm: str) -> bool:
    a = auth()
    return bool(a) and perm in a["user"]["permissions"]


def down_notice():
    st.markdown(f'<div class="callout down"><b>Disconnected.</b> The live service is not running, or this console cannot reach it at '
                f'<code>{ui.E(L.API_URL)}</code>. Start it with <code>start.bat</code> in the <code>operational</code> folder '
                f'(it starts MongoDB checks, the API and the detection worker). The LANL research pages work without it.</div>',
                unsafe_allow_html=True)


def api(method: str, path: str, **kw):
    """Call the API as the signed-in person. Ends the page (or the refreshing part) when the service is down or the
    session ended; a refusal is raised to the caller to show."""
    a = auth()
    try:
        return L.call(method, path, a["token"] if a else None, **kw)
    except L.SignedOut:
        st.session_state.pop("live_auth", None)
        st.warning("Your session ended (it lasts 8 hours, and changes to your account end it). Sign in again.")
        st.stop()
    except L.Down:
        down_notice()
        st.stop()
    except L.Refused as e:
        if method != "GET":                        # a change: the caller shows the API's own message
            raise
        st.markdown(f'<div class="callout down"><b>{"LATERAL hit an error" if isinstance(e, L.Broken) else "This could not be shown"}.</b> '
                    f'{ui.E(str(e))} {"The service is running; the details are in operational/logs/api.log." if isinstance(e, L.Broken) else ""}'
                    '</div>', unsafe_allow_html=True)
        st.stop()


def act(method: str, path: str, done: str, **kw) -> bool:
    """A change made by a button: shows the API's own message when refused."""
    try:
        api(method, path, **kw)
    except L.Refused as e:
        st.error(str(e))
        return False
    st.session_state["live_flash"] = done
    return True


def flash():
    msg = st.session_state.pop("live_flash", None)
    if msg:
        st.success(msg)


@st.cache_data(ttl=15, show_spinner=False)
def service_up() -> bool:
    return L.up()


def fit(n: int, cap: int = 12) -> int:
    """Table height for n rows, so short lists are not padded with empty rows."""
    return 38 + 35 * max(1, min(n, cap))


def frame(rows: list[dict], cols: dict) -> pd.DataFrame:
    """API rows to a display table: cols maps a label to a function of the row."""
    return pd.DataFrame([{k: f(r) for k, f in cols.items()} for r in rows], columns=list(cols))


def gate(perm: str, title: str, sub: str = "") -> bool:
    """Sign-in first, then the role. Returns True when the page may draw."""
    if not auth():
        signin()
        return False
    crumbs(title, st.session_state.pop("crumb_extra", ""))
    st.markdown(f'<h1 class="ptitle">{ui.E(title)}</h1>' + (f'<p class="psub">{sub}</p>' if sub else ""), unsafe_allow_html=True)
    st.session_state["live_page"] = title          # the bell redraws list pages at once when something changes
    err = st.session_state.pop("live_flash_error", None)
    if err:
        st.error(err)
    if paused() and title in LIVE_LISTS:
        st.markdown('<div class="pausebar"><b>PAUSED</b> Live updates are off: this page stays as it is until you turn '
                    '<b>Live</b> back on in the sidebar (or press p).</div>', unsafe_allow_html=True)
    if not can(perm):
        role = auth()["user"]["role"]
        st.info(f"Your role ({role}) cannot open this page. An administrator can change roles on the Users page.")
        return False
    flash()
    return True


# ------------------------------------------------------------------ sign-in
SIGNIN_CSS = """<style>
/* the sign-in screen stands alone: no sidebar, no menu, one card in the middle (10 Dec 2026) */
section[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], [data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapseButton"] { display: none !important; }
[data-testid="stMainBlockContainer"] { max-width: 1100px; padding-top: 9vh; }
.sgn { text-align: left; margin: 0 0 18px 0; }
.sgn .mk { display: flex; align-items: center; gap: 10px; margin-bottom: 22px; }
.sgn .mk b { font-size: 15px; font-weight: 700; letter-spacing: .16em; color: #E6EAF0; }
.sgn h1 { font-size: 1.45rem; font-weight: 600; margin: 0 0 6px 0; padding: 0; color: #E6EAF0; letter-spacing: -.01em; }
.sgn p { color: #A3ADBA; font-size: .9rem; line-height: 1.5; margin: 0; }
.sgn-foot { color: #8A94A2; font-size: .8rem; line-height: 1.55; margin-top: 14px; }
.sgn-foot b { color: #C5CDD8; font-weight: 500; }
.sgn-org { color: #7F8998; font-size: .74rem; margin-top: 36px; text-align: center; }
</style>"""


def signin():
    """The first thing anyone sees while the live service runs: a sign-in card on its own. There is no sign-up: in a
    security tool an account is given by an administrator, because anyone with an account can read the alerts."""
    st.markdown(SIGNIN_CSS, unsafe_allow_html=True)
    _, mid, _ = st.columns([1, 1.05, 1])
    with mid:
        st.markdown(f'<div class="sgn"><div class="mk">{getattr(ui, "MARK", "")}<b>LATERAL</b></div>'
                    '<h1>Sign in</h1><p>Security monitoring and incident investigation for your network.</p></div>',
                    unsafe_allow_html=True)
        if not L.up():
            down_notice()
            return
        with st.form("live_signin", border=True):
            user = st.text_input("Username", max_chars=64, autocomplete="username")
            pw = st.text_input("Password", type="password", max_chars=256, autocomplete="current-password")
            go = st.form_submit_button("Sign in", type="primary", width="stretch")
        st.markdown('<div class="sgn-foot"><b>No account?</b> Ask your LATERAL administrator; accounts are not created from '
                    'this page. Five wrong passwords lock an account for 15 minutes. You stay signed in until you sign out, '
                    'reload or close this tab, and for at most 8 hours.</div>'
                    '<div class="sgn-org">MCA Project Work 25PRJ312 · AMC Engineering College</div>', unsafe_allow_html=True)
    if go:
        if not user or not pw:
            mid.error("Enter your username and password.")
            return
        try:
            data, _ = L.call("POST", "/auth/login", json={"username": user.strip(), "password": pw})
            me, _ = L.call("GET", "/auth/me", data["token"])
        except L.Refused as e:
            mid.error(str(e))
            return
        except (L.Down, L.SignedOut):
            mid.error("The live service did not answer. Try again in a moment.")
            return
        st.session_state["live_auth"] = {"token": data["token"], "user": me}
        try:
            st.session_state["live_prefs"], _ = L.call("GET", "/me/preferences", data["token"])
        except (L.Down, L.Refused, L.SignedOut):
            st.session_state["live_prefs"] = dict(DEFAULT_PREFS)
        st.session_state.pop("live_seen", None)
        st.session_state["live_just_signed_in"] = True     # a first sign-in goes to Getting started once
        st.rerun()


def needs_sign_in() -> bool:
    """While the live service runs, nothing but the sign-in card is shown to someone who is not signed in."""
    return not auth() and service_up()


def first_visit(current_path: str):
    """Right after a sign-in: a person who has never seen Getting started is taken there, once. The page marks itself
    as seen, and the mark is kept with the account, so it does not come back after signing out."""
    if not st.session_state.pop("live_just_signed_in", False) or prefs().get("onboarded") or "start" not in pages:
        return
    if current_path != pages["start"].url_path:
        st.switch_page(pages["start"])


def sign_out():
    a = auth()
    if a:
        try:
            L.call("POST", "/auth/logout", a["token"])
        except (L.Down, L.Refused, L.SignedOut):
            pass
    for k in ("live_auth", "live_seen", "live_prefs"):
        st.session_state.pop(k, None)


# ------------------------------------------------------------------ sidebar: who is signed in, the bell, sound
def _beep() -> bytes:
    """Two short tones, made here so no sound file is needed."""
    rate, out = 22050, io.BytesIO()
    frames = b"".join(struct.pack("<h", int(9000 * math.sin(2 * math.pi * f * i / rate) * min(1, (n - i) / 400)))
                      for f, n in ((880, 3300), (660, 4400)) for i in range(n))
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(frames)
    return out.getvalue()


BEEP = _beep()
BELL_SVG = ('<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#C5CDD8" stroke-width="1.8" stroke-linecap="round" '
            'stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>')


def sidebar():
    a = auth()
    if not a:
        return
    st.fragment(_bell, run_every="1s")()                  # every second: new warnings and changes show at once
    sidebar_tools()
    if st.button("Sign out", key="live_signout", width="stretch"):
        sign_out()
        if "live" in PAGEREF:                  # the next sign-in starts from the dashboard, not the last page open
            st.switch_page(PAGEREF["live"])
        st.rerun()


def _bell():
    a = auth()
    if not a:
        return
    try:
        notes, meta = L.call("GET", "/notifications", a["token"], params={"page_size": 20})
    except L.SignedOut:
        sign_out()
        st.rerun(scope="app")
    except (L.Down, L.Refused):
        st.markdown('<div class="bell">' + BELL_SVG + '<div class="who">Live service unreachable</div></div>', unsafe_allow_html=True)
        return
    _redraw_on_change(a)
    unread = meta.get("unread", 0)
    u = a["user"]
    st.markdown(f'<div class="bell">{BELL_SVG}<div class="who">{ui.E(u.get("display_name") or u["username"])}<small>{ui.E(u["role"])}</small></div>'
                f'<span class="n{" hot" if unread else ""}" title="Unread notifications">{unread}</span></div>' + monitor_line(), unsafe_allow_html=True)
    seen = st.session_state.get("live_seen")
    ids = {n["notification_id"] for n in notes}
    if seen is None:                                   # first look after signing in: no pop-ups for what was already there
        st.session_state["live_seen"] = ids
        return
    fresh = [n for n in notes if n["notification_id"] not in seen and not n.get("read")]
    st.session_state["live_seen"] = seen | ids
    p = prefs()
    loud = any(SEV.index(n["severity"]) >= SEV.index(p["sound_from"]) for n in fresh)
    if p["popups"]:
        for n in reversed(fresh[:5]):
            st.toast(f"**{n['severity'].upper()}** · {_md(n['title'])}", icon=":material/notifications_active:")
    if loud and p["sound"]:
        _play_beep()


MONITOR = {"ok": ("Monitoring operational", "#4CB782", "●"), "degraded": ("Monitoring degraded", "#D9B23A", "◐"),
           "down": ("Detection stopped", "#EF6B63", "■"), "none": ("No sources connected", "#E8833A", "○"),
           "unset": ("No sources set up", "#939DAB", "○"), "unknown": ("Monitoring status unknown", "#939DAB", "?")}


def monitor_state(m: dict | None) -> tuple[str, str]:
    """How much LATERAL can see, apart from how worrying the alerts are (10 Dec 2026, from the redesign brief): a stopped
    worker or a silent collector must never look like a quiet network."""
    if not m:
        return "unknown", "The figures could not be read."
    srcs = [x for x in m.get("sources_state", []) if x.get("enabled")]
    if not m.get("worker_alive"):
        return "down", "The detection worker is not running: events are received but not checked."
    if not srcs:
        return "unset", "No event source is registered yet (Sources page)."
    on = [x for x in srcs if x.get("online")]
    if not on:
        return "none", "No event source is connected."
    quiet = [x for x in srcs if not x.get("online") or x.get("stale")]
    if quiet:
        return "degraded", ", ".join(x.get("name") or x["kind"] for x in quiet) + (" is" if len(quiet) == 1 else " are") + \
            " offline or silent; the others are working."
    return "ok", f"The worker and all {len(srcs)} source{'s' if len(srcs) != 1 else ''} are working."


def monitor_line() -> str:
    """One line under the bell: monitoring state in words and a mark (not colour alone) and when it was checked."""
    if not can("dashboard:read"):
        return ""
    cache = st.session_state.get("live_monitor")
    t = _time.monotonic()
    if not cache or t - cache[0] > 5:
        try:
            m, _ = L.call("GET", "/metrics", auth()["token"])
        except (L.Down, L.Refused, L.SignedOut):
            m = None
        cache = st.session_state["live_monitor"] = (t, m, dt.datetime.now(LOCAL))
    state, why = monitor_state(cache[1])
    word, colour, mark = MONITOR[state]
    return (f'<div class="mon" style="--mc:{colour}" title="{ui.E(why)}"><i aria-hidden="true">{mark}</i><b>{word}</b>'
            f'<span title="Last checked">{cache[2]:%H:%M:%S}</span></div>')


def _md(text: str) -> str:
    """Plain text for Streamlit's markdown: account names in warnings come from whatever someone typed on a sign-in page,
    so markdown characters (links, images, emphasis) are shown as typed, never acted on (9 Dec 2026)."""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>~])", r"\\\1", str(text))


LIVE_LISTS = {"Live dashboard", "Alert centre", "Live incidents", "Notifications", "Event explorer", "Getting started"}


def _redraw_on_change(a):
    """Redraw the open list page as soon as alerts, incidents or notifications change (9 Dec 2026: before, a new alert
    showed only at the next timed refresh, and the alert and incident pages never refreshed by themselves)."""
    try:
        now_, _ = L.call("GET", "/changes", a["token"])
    except (L.Down, L.Refused, L.SignedOut):
        return
    before = st.session_state.get("live_changes")
    if paused():                                   # paused: keep the last state seen, redraw nothing
        return
    st.session_state["live_changes"] = now_
    if before is not None and now_ != before and st.session_state.get("live_page") in LIVE_LISTS:
        st.rerun(scope="app")


def _play_beep():
    """Play the alert sound once. Streamlit plays an autoplaying sound only the first time it sees that sound (same data,
    same settings), so every beep gets its own label; without it only the first alert of a session made a sound."""
    n = st.session_state["live_beeps"] = st.session_state.get("live_beeps", 0) + 1
    with st.container(key=f"live_beep_{n}"):
        st.audio(BEEP, format="audio/wav", autoplay=True, alt=f"Alert sound {n}")


# ------------------------------------------------------------------ live dashboard
METHOD_NOTE = ("Detection: 19 rules and the behaviour model (an Isolation Forest trained on LANL, without attack labels). "
               "Each alert says which one raised it.")
METHOD_NAME = {"rule": "rule-based", "model": "behaviour model (AI)", "ai": "behaviour model (AI)"}


def live_problems(m: dict) -> list[str]:
    """Why the live figures may be out of date (requirement 26): the worker stopped, no source is connected, or a connected
    Windows source has gone quiet."""
    out = []
    if not m.get("worker_alive"):
        last = m.get("worker_last_beat")
        out.append("The detection worker is not running" + (f" (last report {when(last, True)})." if last else " (it has never reported)."))
    live = [x for x in m.get("sources_state", []) if x.get("enabled")]
    if live and not any(x["online"] for x in live):
        out.append(f"No event source is connected (last event {ago(m.get('last_event_seconds'))}).")
    out += [f"{x['name']} is connected but has sent no events for a long time." for x in live if x.get("stale")]
    return out


# ---- the dashboard tour: one part at a time, the first time a person opens the dashboard (10 Dec 2026)
TOUR_STEPS = [
    (".tband", "Open alerts", "How much work is waiting. Needs attention means high or critical alerts that nobody has "
     "acknowledged yet. An alert is a lead to check, not proof of an attack."),
    (".tnums", "The main figures", "Events in the last hour, open alerts and incidents, warnings in the last day, and how long "
     "LATERAL takes from an event to its alert."),
    (".thealth", "Each part of LATERAL", "The database, the detection worker and each source, with a dot when it is working. "
     "Updated is the time these figures were read."),
    (".mon", "Monitoring status", "Apart from the alerts: whether LATERAL can see everything right now. It never shows as "
     "working while the worker is stopped or a source is silent. Point at it for the details."),
    (".bcard .chain || .bcard", "The most serious open incident", "Its alerts in the order they started. Then means one step "
     "began after the other ended. It is a lead for investigation, not proof of an attack."),
    (".st-key-dash_open_inc", "Open the incident", "Investigate it: the relationships, why these alerts belong together, the "
     "timeline, and the forms to assign it, add notes and record a decision."),
    (".bcard:has(.risk)", "At risk now", "Each account or computer with an open incident, worst first."),
    ("[data-testid='stVegaLiteChart']", "Activity in the last 30 minutes", "Events by kind, minute by minute. Click a coloured "
     "block to open exactly the events it counted."),
    (".bcard:has(.ev)", "Live stream", "The newest events as they arrive, from the intranet and the Windows collector."),
    (".bell", "Notifications", "Unread warnings for you. New ones also appear as pop-ups, with a sound if you turn it on in "
     "Settings."),
    ("input[aria-label='Search LATERAL']", "Search", "Find an account, computer, incident, alert or rule. Press / anywhere "
     "to jump here."),
    ("[class*='st-key-g_pause']", "Live updates", "Turn this off to keep the pages still while you read. LATERAL keeps "
     "collecting and detecting in the background. Key: p."),
    ("section[data-testid='stSidebar'] [data-testid='stPageLink']", "The menu", "Operations for daily work, Detection for "
     "rules and sources, Administration, and Help, where this tour and Getting started stay. The research pages are folded "
     "at the bottom."),
]


def tour_script() -> str:
    """The loader for the hidden frame: it adds the tour to the console page itself, once per tab."""
    code = (pathlib.Path(__file__).with_name("tour.js").read_text(encoding="utf-8")
            .replace("__STEPS__", json.dumps([{"sel": a, "title": b, "text": c} for a, b, c in TOUR_STEPS])))
    return ("<script>(function(){const d=window.parent.document;if(d.__lateralTour)return;const s=d.createElement('script');"
            "s.textContent=" + json.dumps(code).replace("</", "<\\/") + ";d.body.appendChild(s);})();</script>")


def tour():
    """Start the tour the first time this person opens the dashboard, or when they asked for it again under Help."""
    again = st.session_state.pop("live_tour_again", False)
    if prefs().get("toured") and not again:
        return
    if not prefs().get("toured"):
        save_prefs(toured=True)
        st.session_state.pop("live_flash_error", None)
    with st.container(key="tourjs"):                   # hidden by CSS; the frame only adds the script to the page
        st.iframe(tour_script(), height=1, alt="Dashboard tour")


def dashboard():
    if not gate("dashboard:read", "Live dashboard",
                "What LATERAL sees on your network right now: the Corvane intranet and the Windows collector. New alerts and "
                f"incidents show within about a second; the counts and the chart also refresh every {prefs()['refresh_seconds']} s "
                "(Settings)."):
        return
    tour()
    st.fragment(_dash, run_every=None if paused() else every())()


def _dash():
    m, _ = api("GET", "/metrics")
    incs, _ = api("GET", "/incidents", params={"open_only": True, "page_size": 50})
    by = m["open_alerts_by_severity"]
    hot = by.get("critical", 0) + by.get("high", 0)
    level = "attack" if hot else ("watch" if by.get("medium", 0) + by.get("low", 0) else "calm")
    stale = live_problems(m)
    if level == "calm" and stale:                 # nothing open, but part of the monitoring is down: not a reason for green
        level = "blind"
    word, colour = LEVELS[level]
    sub = (f"{hot} high or critical alert{'s' if hot != 1 else ''} open, not yet acknowledged" if level == "attack" else
           f"{by.get('medium', 0) + by.get('low', 0)} lower-severity alert{'s' if by.get('medium', 0) + by.get('low', 0) != 1 else ''} open"
           if level == "watch" else "no open alerts, but LATERAL cannot see everything right now" if level == "blind"
           else "no open alerts above informational")
    lat = m["detection_latency"]
    lat_txt = f"{lat['median_ms'] / 1000:.1f}<small> s</small>" if lat else "–"
    if stale:                                   # requirement 26: never let old figures pass for live ones
        st.markdown('<div class="stale"><b>STALE</b><div>' + "<br>".join(ui.E(x) for x in stale) +
                    ' The figures below are what LATERAL had at that point; nothing new is being detected until this is fixed.</div></div>',
                    unsafe_allow_html=True)
    short = {"portal": "Intranet", "windows": "Windows collector", "external": "External feed", "replay": "Replay"}
    # the database counts as up because the figures above were just read from it (if it were down, /metrics would fail)
    health = [("Database", True, "MongoDB, answered just now"), ("Detection", m["worker_alive"], "the detection worker")] + \
        [(short.get(x["kind"], x["kind"]), x["online"] and x["enabled"], x["name"] or x["kind"]) for x in m.get("sources_state", [])]
    st.markdown(
        f'<div class="tband" style="--lvl:{colour}"><div class="tlvl"><span class="pulse"></span><div><div class="tk">Open alerts'
        f'<span class="livestate {"off" if stale else "on"}">{"STALE" if stale else "LIVE"}</span></div>'
        f'<div class="tw">{word}</div><div class="tsub">{ui.E(sub)}</div></div></div>'
        f'<div class="tnums"><div><b>{m["events_last_hour"]:,}</b><span>events / hour</span></div>'
        f'<div><b>{sum(by.values())}</b><span>open alerts</span></div>'
        f'<div><b>{m["open_incidents"]}</b><span>open incidents</span></div>'
        f'<div><b>{m.get("warnings_24h", 0)}</b><span>warnings, 24 h</span></div>'
        f'<div><b>{lat_txt}</b><span>detection time</span></div></div>'
        f'<div class="thealth">' + "".join(f'<span class="hp{"" if on else " off"}" title="{ui.E(full)}: {"online" if on else "offline"}">'
                                           f'<i></i>{ui.E(n)}</span>' for n, on, full in health) +
        f'<span class="hp" style="border-style:dashed"><b style="font-weight:500">last event {ui.E(ago(m.get("last_event_seconds")))}</b></span>'
        f'<span class="hp" style="border-style:dashed" title="When these figures were read">updated {dt.datetime.now(LOCAL):%H:%M:%S}</span>'
        f'</div></div>', unsafe_allow_html=True)

    rank = {s: i for i, s in enumerate(SEV)}
    worst = sorted(incs, key=lambda i: (rank.get(i["severity"], 0), i["last_seen"]), reverse=True)
    # the chain gets the full width: it is the story
    if worst:
        b, _ = api("GET", f"/incidents/{worst[0]['incident_id']}")
        inc, seq = b["incident"], b["sequence"]
        shown = seq[-5:]
        steps = []
        for k, stp in enumerate(shown):
            if k:
                ov = "overlap" in stp["link"]
                steps.append(f'<div class="link{" ov" if ov else ""}"><span>{"overlaps" if ov else "then"}</span><i></i></div>')
            steps.append(f'<div class="step" style="--sev:{SEV_COLOR.get(stp["severity"], "#939DAB")}"><div class="n">STEP {stp["step"]}</div>'
                         f'<div class="tt">{ui.E(stp["title"])}</div><div class="sv">{ui.E(stp["severity"])}</div>'
                         f'<div class="tm">{when(stp["first_seen"])}</div></div>')
        more = f' · {len(seq) - len(shown)} earlier step{"s" if len(seq) - len(shown) != 1 else ""} not shown' if len(seq) > len(shown) else ""
        cols = " 64px ".join(["minmax(0,1fr)"] * len(shown))
        st.markdown(
            f'<div class="bcard"><div class="bhead"><span class="t">Most serious open incident</span>'
            f'<span class="r">{ui.E(inc["incident_id"])} · {ui.E(STATUS.get(inc["status"], inc["status"]))}</span></div>'
            f'<div class="ihead">{sev_html(inc["severity"])}<h3>{ui.E(inc["title"])}</h3>'
            f'<div class="m"><b>{ui.E(", ".join(inc.get("accounts") or []) or inc["entity"])}</b> · {ui.E(inc.get("evidence_kind", ""))} · '
            f'{len(inc["alert_ids"])} alerts · {inc.get("event_count", 0)} events · assigned to <b>{ui.E(inc.get("assigned_to") or "nobody")}</b></div></div>'
            f'<div class="chain" style="grid-template-columns:{cols}">{"".join(steps)}</div>'
            f'<div class="fnote">Candidate sequence in the order things started{ui.E(more)}. A step “then” another only when it began after '
            f'the other ended. It is a lead for investigation, not proof of an attack.</div></div>', unsafe_allow_html=True)
        if st.button("Open this incident", key="dash_open_inc", type="primary"):
            st.session_state["live_incident"] = inc["incident_id"]
            st.switch_page(pages["incidents"])
    else:
        st.markdown('<div class="bcard"><div class="bhead"><span class="t">Most serious open incident</span></div>'
                    '<div class="quiet">No open incidents. When alerts about one account or computer pile up, the chain of what '
                    'happened appears here.</div></div>', unsafe_allow_html=True)
    st.markdown('<div style="height:14px"></div>', unsafe_allow_html=True)
    board = st.container(key="dash_board")       # keyed so the styles can stack its columns on narrow screens
    c_risk, c_chart, c_stream = board.columns([0.27, 0.43, 0.30], gap="medium")
    with c_risk:
        people = {}
        for i in incs:                                    # one row per account or computer, its worst open incident
            cur = people.get(i["entity"])
            if cur is None or rank.get(i["severity"], 0) > rank.get(cur["severity"], 0):
                people[i["entity"]] = i
        rows = sorted(people.values(), key=lambda i: (rank.get(i["severity"], 0), i["last_seen"]), reverse=True)[:6]
        body = "".join(
            f'<div class="risk" style="--sev:{SEV_COLOR.get(i["severity"], "#939DAB")}"><div class="av">{ui.E(i["entity"][:1].upper())}</div>'
            f'<div><b>{ui.E(i["entity"])} <em style="font-style:normal;color:var(--sev);font-weight:600;font-size:.74rem">'
            f'{ui.E(i["severity"])}</em></b><span>{SUBJECT.get(i["entity_type"], "account")}{" · " + SOURCES_TEXT(i) if i.get("cross_source") else ""} · {len(i["alert_ids"])} alert'
            f'{"s" if len(i["alert_ids"]) != 1 else ""} · {when(i["last_seen"])}</span></div></div>'
            for i in rows) or '<div class="quiet">Nobody has an open incident.</div>'
        st.markdown(f'<div class="bcard"><div class="bhead"><span class="t">At risk now</span><span class="r">{len(people)}</span>'
                    f'</div>{body}</div>', unsafe_allow_html=True)

    with c_chart:
        kinds = m.get("events_per_minute_by_kind") or {}
        rows = [{"min": i - 29, "kind": k, "events": v[i]} for k in KIND_ORDER for i, v in [(j, kinds.get(k, [0] * 30)) for j in range(30)]]
        df = pd.DataFrame(rows)
        bars = (alt.Chart(df).mark_bar(size=12, stroke=ui.C["panel"], strokeWidth=1)
                .encode(x=alt.X("min:O", title="minutes ago (0 = now)",
                                axis=alt.Axis(labelExpr="datum.value % 5 == 0 ? datum.value : ''", labelAngle=0)),
                        y=alt.Y("sum(events):Q", title=None, axis=alt.Axis(tickMinStep=1, format="d"),
                                scale=alt.Scale(domain=[0, 5]) if not df["events"].sum() else alt.Undefined),
                        color=alt.Color("kind:N", scale=alt.Scale(domain=KIND_ORDER, range=[KIND_COLOR[k] for k in KIND_ORDER]),
                                        sort=KIND_ORDER, legend=alt.Legend(title=None, orient="top", columns=3, symbolType="square", labelLimit=160)),
                        order=alt.Order("korder:Q"),
                        tooltip=[alt.Tooltip("min:O", title="minutes ago"), alt.Tooltip("kind:N"), alt.Tooltip("events:Q")])
                .transform_calculate(korder="indexof(" + str(KIND_ORDER) + ", datum.kind)"))
        st.markdown('<div class="bhead" style="margin:0 0 -6px 2px"><span class="t">Activity, last 30 minutes, by kind</span></div>',
                    unsafe_allow_html=True)
        seg = alt.selection_point(name="seg", fields=["min", "kind"], on="click")
        bars = bars.add_params(seg).encode(opacity=alt.condition(seg, alt.value(1), alt.value(0.45)))
        got = st.altair_chart(ui.chart_cfg(bars.properties(height=230)), width="stretch", on_select="rerun",
                              key="dash_chart", selection_mode="seg")
        hit = ((got or {}).get("selection") or {}).get("seg") or []
        if hit and hit[0].get("kind") is not None:
            mins_ago = -int(hit[0]["min"])                # the chart counts 0 = now, -29 = half an hour ago
            at = dt.datetime.fromisoformat(m["computed_at"].replace("Z", "+00:00"))   # the moment the chart was counted
            st.session_state["ev_chart"] = {"kind": hit[0]["kind"], "types": [t for t in EVENT_NAMES if kind_of(t) == hit[0]["kind"]],
                                            "from": (at - dt.timedelta(minutes=mins_ago + 1)).isoformat(),
                                            "to": (at - dt.timedelta(minutes=mins_ago)).isoformat(), "ago": mins_ago,
                                            "at": at.astimezone(LOCAL).strftime("%H:%M:%S")}
            st.session_state["f_events"] = {"acc": "", "host": "", "etype": "", "prov": ""}
            st.switch_page(pages["events"])
        st.caption("Click a coloured block to open exactly those events.")
        prov = {PROV.get(k, k): v for k, v in m["events_24h_by_provenance"].items() if v}
        ui.note("Last 24 hours by origin: " + (" · ".join(f"{ui.E(k)} <b>{v:,}</b>" for k, v in prov.items()) or "no events yet") +
                ". Replayed and test events are always counted apart from live ones.")
    with c_stream:
        evs = (m.get("recent_events") or [])[:9]
        body = "".join(
            f'<div class="ev" style="--k:{KIND_COLOR[kind_of(e["event_type"])]}"><span class="tm">{when(e["ts"])}</span>'
            f'<span class="ic" title="{ui.E(kind_of(e["event_type"]))}">{KIND_ICON[kind_of(e["event_type"])]}</span>'
            f'<span class="tx"><b>{ui.E(e.get("account") or "–")}</b> {ui.E(EVENT_NAMES.get(e["event_type"], e["event_type"]).lower())}'
            f'{(" · " + ui.E(e["what"])) if e.get("what") else ""} <em>{ui.E(e.get("where") or "")}</em></span></div>'
            for e in evs) or '<div class="quiet">No events yet. Sign in on the Corvane intranet, or start the Windows collector.</div>'
        st.markdown(f'<div class="bcard"><div class="bhead"><span class="t">Live stream</span><span class="r">newest first</span></div>{body}</div>',
                    unsafe_allow_html=True)
    ui.note(f"Updated {dt.datetime.now(LOCAL).strftime('%H:%M:%S')} (this computer's time), every {prefs()['refresh_seconds']} seconds. Queue: "
            f"{m['queue_pending']} waiting, {m['events_failed']} set aside after errors. "
            f'<span class="method">{METHOD_NOTE}</span>')


# ------------------------------------------------------------------ alert centre
def alerts_page():
    if not gate("alerts:read", "Alert centre", "Every alert LATERAL raised from live events, newest first. An alert is a reason "
                "to look, not proof of an attack, and LATERAL never blocks or changes an account by itself."):
        return
    P = "alerts"
    with ui.filter_bar("live_alerts"):
        c1, c2, c3, c4 = st.columns([1, 1, 1.3, 1.2])
        c1.selectbox("Status", ["new", "acknowledged", "all"], key=keep(P, "status", "new"),
                     format_func=lambda s: {"new": "Unacknowledged", "acknowledged": "Acknowledged", "all": "All"}[s])
        c2.selectbox("At least", SEV, key=keep(P, "minsev", "informational"), format_func=lambda s: s.capitalize())
        c3.text_input("Account or computer", max_chars=128, placeholder="exact name, e.g. asha", key=keep(P, "entity", ""))
        c4.selectbox("Origin", ["", *PROV], format_func=lambda p: PROV.get(p, "Any"), key=keep(P, "prov", ""))
    f_ = remember(P, ("status", "minsev", "entity", "prov"))
    params = {"page_size": 200, "min_severity": f_["minsev"], **since()}
    if f_["status"] != "all":
        params["status"] = f_["status"]
    if (f_["entity"] or "").strip():
        params["entity"] = f_["entity"].strip().lower()
    if f_["prov"]:
        params["provenance"] = f_["prov"]
    rows, meta = api("GET", "/alerts", params=params)
    bar = st.columns([0.62, 0.19, 0.19], vertical_alignment="center")
    saved_views(P, f_, bar[2])
    if not rows:
        bar[0].markdown('<div class="fnote">&nbsp;</div>', unsafe_allow_html=True)
        empty("No alerts match.", f"Nothing in the {ui.E(range_note())} with these filters. Widen the time range in the sidebar, "
              "or choose “All” and “Informational”.")
        return
    df = frame(rows, {"Raised": lambda r: when(r["created_at"], True), "Severity": lambda r: sev_text(r["severity"]),
                      "Alert": lambda r: r["title"], "Who / what": lambda r: r["entity"], "Reason": lambda r: r["reason"],
                      "Origin": lambda r: PROV.get(r["provenance"], r["provenance"]),
                      "Method": lambda r: METHOD_NAME.get(r.get("detection_method", "rule"), r.get("detection_method", "rule")),
                      "Status": lambda r: "acknowledged" if r["status"] == "acknowledged" else "new", "Alert id": lambda r: r["alert_id"]})
    df, ids = table_view(P, df, [r["alert_id"] for r in rows], bar[1], hidden=("Alert id",),
                         raw={"Raised": [r["created_at"] for r in rows], "Severity": [SEV.index(r["severity"]) for r in rows]})
    bar[0].markdown(f'<div class="fnote">{meta["total"]} alert{"s" if meta["total"] != 1 else ""} in the {ui.E(range_note())}'
                    + (" (first 200 shown)" if meta["total"] > 200 else "") + '. Select a row to see its evidence.</div>', unsafe_allow_html=True)
    top, bottom = split()
    with top:
        chosen = pick(P, df, ids, fit(len(df), rows_cap(8) if prefs().get("layout") == "stacked" else 16))
    with bottom:
        _alert_detail(chosen)


def _alert_detail(alert_id: str):
    a, _ = api("GET", f"/alerts/{alert_id}")
    st.markdown(f'<div class="lcard">{sev_html(a["severity"])} <span class="meta">&nbsp; {ui.E(a["alert_id"])} · '
                f'{ui.E(a["assessment"])} · {METHOD_NAME.get(a.get("detection_method", "rule"), "rule-based")} detection, rule '
                f'<b>{ui.E(a["rule_id"])}</b> v{a.get("rule_version", 1)}</span>'
                f'<h3>{ui.E(a["title"])}: {ui.E(a["entity"])}</h3><p>{ui.E(a["reason"])}.</p>'
                f'<p><b>Suggested check:</b> {ui.E(a.get("recommended_action") or "-")}</p>'
                f'<div class="lgrid"><div><span>First event</span>{when(a["first_seen"], True)}</div>'
                f'<div><span>Last event</span>{when(a["last_seen"], True)}</div>'
                f'<div><span>Origin</span>{ui.E(PROV.get(a["provenance"], a["provenance"]))}</div>'
                f'<div><span>Incident</span>{ui.E(a.get("incident_id") or "none (informational)")}</div></div></div>', unsafe_allow_html=True)
    c1 = c2 = st.container(horizontal=True)          # buttons sized to their words: they wrap, never cut, in a narrow panel
    if a["status"] == "new" and can("alerts:ack"):
        if c1.button("Acknowledge", key=f"ack_{alert_id}", type="primary", width="content",
                     help="Says that someone is looking at it. It does not close the incident."):
            if act("POST", f"/alerts/{alert_id}/ack", f"{alert_id} acknowledged."):
                st.rerun()
    elif a["status"] != "new":
        c1.markdown(f'<div class="fnote">Acknowledged by <b>{ui.E(a.get("acked_by") or "-")}</b> at {when(a.get("acked_at"), True)}</div>',
                    unsafe_allow_html=True)
    if a.get("incident_id"):
        if c2.button("Open its incident", key=f"toinc_{alert_id}", width="content"):
            st.session_state["live_incident"] = a["incident_id"]
            st.switch_page(pages["incidents"])
    if a.get("model"):                              # the behaviour model's view of the hour
        m = a["model"]
        ui.label(f"What the behaviour model saw in the hour from {when(m.get('hour_start'), True)}")
        ui.table(frame(m.get("top") or [], {"Feature": lambda t: t["words"], "This hour": lambda t: t["value"],
                                            "Above normal hours": lambda t: ("far above" if t["sd"] >= 10 else f"{t['sd']:+.1f} sd")}))
        with st.expander("All 27 values the model scored"):
            ui.table(frame([{"k": k, "v": v} for k, v in (m.get("features") or {}).items()],
                           {"Feature": lambda r: MODEL_WORDS.get(r["k"], r["k"]), "Value": lambda r: r["v"]}))
        ui.note(f"Score {m.get('score')}: the share of the model's normal training hours that scored as high is 1 in "
                f"{10 ** float(m.get('score') or 0):,.0f}. Model {ui.E(m.get('version', ''))}. A score says how unusual the hour is, "
                "not that it was an attack.")
    if len(a.get("reasons") or []) > 1:            # a grouped alert: every reason it was given, newest last
        ui.label(f"Grouped: {a.get('occurrences', len(a['reasons']))} occurrences")
        ui.table(frame(a["reasons"], {"Time": lambda r: when(r["at"], True), "Severity": lambda r: sev_text(r["severity"]),
                                       "Reason": lambda r: r["reason"]}))
    ui.label(f"Evidence: {len(a['events'])} event{'s' if len(a['events']) != 1 else ''}")
    ui.table(_events_frame(a["events"]), height=fit(len(a["events"]), rows_cap(8)), row_height=row_h())
    copy_block([("Alert id", a["alert_id"]), ("Incident", a.get("incident_id")), ("Account or computer", a["entity"]),
                ("Rule", a["rule_id"]), ("First event (UTC)", a["first_seen"]), ("Last event (UTC)", a["last_seen"]),
                ("Event ids", ", ".join(e.get("event_id", "") for e in a["events"][:50]))])
    json_view("Evidence as JSON", a["events"])


def _events_frame(evs: list[dict]) -> pd.DataFrame:
    return frame(evs, {"Time": lambda e: when(e.get("ts"), True), "Event": lambda e: EVENT_NAMES.get(e["event_type"], e["event_type"]),
                       "Outcome": lambda e: e.get("outcome"), "Account": lambda e: e.get("account") or "–",
                       "Computer / address": lambda e: e.get("host") or e.get("src_ip") or "–",
                       "Page, file or program": lambda e: e.get("resource") or e.get("process") or e.get("dest") or "–",
                       "Device": lambda e: (e.get("details") or {}).get("device", "–"),
                       "Evidence": lambda e: e.get("evidence", "") + (" · archived" if e.get("archived") else ""),
                       "Late": lambda e: "late" if e.get("late") else ""})


# ------------------------------------------------------------------ incidents
def incidents_page():
    if not gate("incidents:read", "Live incidents", "Alerts about the same account, computer or person (through links verified on "
                "People and devices) within an hour form one incident. "
                "Severity starts at the strongest alert and goes up one step only when independent kinds of evidence agree and "
                "something makes it matter more; each incident says why under Why together."):
        return
    P = "incidents"
    with ui.filter_bar("live_inc"):
        c1, c2, _ = st.columns([1, 1, 1.6])
        c1.selectbox("Show", ["open", "all", *STATUS], key=keep(P, "scope", "open"),
                     format_func=lambda s: {"open": "Open ones", "all": "All"}.get(s, STATUS.get(s, s)))
        c2.selectbox("At least", SEV, key=keep(P, "minsev", "informational"), format_func=lambda s: s.capitalize())
    f_ = remember(P, ("scope", "minsev"))
    params = {"page_size": 200, "min_severity": f_["minsev"], **since()}
    if f_["scope"] == "open":
        params["open_only"] = True
    elif f_["scope"] != "all":
        params["status"] = f_["scope"]
    want = st.session_state.pop("live_incident", None)
    if want:                                       # opened from elsewhere: show it whatever the time range
        params.pop("since_minutes", None)
    rows, meta = api("GET", "/incidents", params=params)
    bar = st.columns([0.62, 0.19, 0.19], vertical_alignment="center")
    saved_views(P, f_, bar[2])
    if not rows:
        empty("No incidents match.", f"Nothing in the {ui.E(range_note())} with these filters. Choose “All”, or widen the time "
              "range in the sidebar.")
        return
    if want:
        st.session_state["sel_incidents"] = want
    df = frame(rows, {"Incident": lambda r: r["incident_id"], "Severity": lambda r: sev_text(r["severity"]), "Title": lambda r: r["title"],
                      "Status": lambda r: STATUS.get(r["status"], r["status"]), "Alerts": lambda r: len(r["alert_ids"]),
                      "First activity": lambda r: when(r["first_seen"], True), "Last activity": lambda r: when(r["last_seen"], True),
                      "Assigned to": lambda r: r.get("assigned_to") or "–", "Sources": lambda r: SOURCES_TEXT(r)})
    df, ids = table_view(P, df, [r["incident_id"] for r in rows], bar[1], hidden=("Sources",),
                         raw={"Severity": [SEV.index(r["severity"]) for r in rows], "First activity": [r["first_seen"] for r in rows],
                              "Last activity": [r["last_seen"] for r in rows]})
    bar[0].markdown(f'<div class="fnote">{meta["total"]} incident{"s" if meta["total"] != 1 else ""} with activity in the '
                    f'{ui.E(range_note())}. Select a row to open it.</div>', unsafe_allow_html=True)
    top, bottom = split()
    with top:
        chosen = pick(P, df, ids, fit(len(df), rows_cap(6) if prefs().get("layout") == "stacked" else 14))
    with bottom:
        _incident(chosen)


SUBJECT = {"account": "account", "host": "computer", "identity": "person"}
SOURCE_NAME = {"live-portal": "intranet", "live-windows": "Windows", "live-external": "external", "test-fixture": "test",
               "replay-lanl": "LANL replay"}


def SOURCES_TEXT(inc: dict) -> str:                 # noqa: N802  (reads like a label where it is used)
    return " + ".join(SOURCE_NAME.get(p, p) for p in (inc.get("sources") or [inc.get("provenance")]) if p) or "–"


def _links_table(inc: dict):
    """Why each alert is in this incident: the link it joined on, how sure that link is, and the evidence."""
    links = inc.get("links") or []
    if not links:
        ui.note("This incident was opened before LATERAL recorded why alerts join (8 Dec 2026), so there is nothing to show.")
        return
    ui.table(frame(links, {"Alert": lambda l: f'{l["rule_id"]} · {l["alert_id"]}', "Source": lambda l: SOURCE_NAME.get(l["source"], l["source"]),
                           "Account or device": lambda l: l.get("account") or l.get("host") or l.get("device") or "–",
                           "Joined because": lambda l: l["basis"], "Confidence": lambda l: l["confidence"],
                           "Linked at": lambda l: when(l["at"], True)}))
    st.markdown('<div class="fnote">' + "<br>".join(f'<b>{ui.E(l["alert_id"])}</b> ({ui.E(l["confidence"])}): {ui.E(l["evidence"])}'
                                                    for l in links) + '</div>', unsafe_allow_html=True)   # evidence in full, never cut
    ui.note("Different sources are joined only through links an administrator verified on the People and devices page: high "
            "confidence when the account itself is the person's, medium when only the computer or intranet browser is theirs. "
            "A shared network address or two events close in time never join alerts.")



GRAPH_HTML = """<div id="g"></div><div id="d" role="status" aria-live="polite"></div>
<style>
 body { margin:0; background:transparent; color:#C5CDD8; font:13px/1.45 'IBM Plex Sans', system-ui, sans-serif; }
 #g svg { display:block; width:100%; }
 .lg { font:10.5px 'IBM Plex Mono', ui-monospace, monospace; letter-spacing:.08em; fill:#8A94A2; text-transform:uppercase; }
 .nd rect { fill:#111A28; stroke:#353E4B; stroke-width:1; rx:6; transition:opacity .15s; }
 .nd text { fill:#C5CDD8; font:12px 'IBM Plex Mono', ui-monospace, monospace; pointer-events:none; }
 .nd .k { fill:#8A94A2; font-size:9.5px; letter-spacing:.08em; }
 .nd:focus rect, .nd.on rect { stroke:#D9B23A; stroke-width:1.6; outline:none; }
 .ed { fill:none; transition:opacity .15s; cursor:pointer; }
 .ed.hit { stroke:transparent; stroke-width:12; }
 .dim { opacity:.12; }
 #d { margin-top:8px; min-height:44px; padding:9px 12px; border:1px solid #303844; border-radius:8px; background:#0E1622; font-size:12.5px; }
 #d b { color:#E8EEF6; } #d small { display:block; color:#8A94A2; font:10.5px 'IBM Plex Mono', monospace; letter-spacing:.06em; margin-top:3px; }
</style>
<script>
const G = __DATA__;
const COL = {success:'#4CB782', failure:'#EF6B63', denied:'#EF6B63'}, NEUTRAL = '#7F8998';
const W = Math.max(document.body.clientWidth || 900, 640), PAD = 14, TOP = 40, ROW = 38, NH = 28;
const kinds = G.kinds, cw = (W - PAD * 2) / kinds.length, nw = Math.min(cw - 26, 210);
const pos = {}, rows = {};
G.nodes.forEach(n => { const c = kinds.indexOf(n.kind); rows[c] = (rows[c] || 0);
  pos[n.id] = {x: PAD + c * cw + (cw - nw) / 2, y: TOP + rows[c] * ROW, c: c}; rows[c]++; });
const H = TOP + Math.max(1, ...Object.values(rows)) * ROW + 30;
const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.setAttribute('role', 'img');
svg.setAttribute('aria-label', 'Incident relationship graph: ' + G.nodes.length + ' items, ' + G.edges.length + ' relationships');
const el = (t, a, p) => { const e = document.createElementNS(ns, t); for (const k in a) e.setAttribute(k, a[k]); (p || svg).appendChild(e); return e; };
const KL = {person:'person', address:'address', browser:'browser', account:'account', computer:'computer', process:'program', resource:'document / page', destination:'destination'};
kinds.forEach((k, i) => { const t = el('text', {x: PAD + i * cw + cw / 2, y: 18, 'text-anchor': 'middle', class: 'lg'}); t.textContent = KL[k] || k; });
const d = document.getElementById('d');
const show = (h, s) => { d.innerHTML = h + (s ? '<small>' + s + '</small>' : ''); };
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const label = {}; G.nodes.forEach(n => label[n.id] = n.label);
const lines = [], pairs = {};
G.edges.forEach(e => { const k = [e.from, e.to].sort().join('|'); (pairs[k] = pairs[k] || []).push(e); });
G.edges.forEach((e, i) => {
  const a = pos[e.from], b = pos[e.to]; if (!a || !b) return;
  const group = pairs[[e.from, e.to].sort().join('|')], k = group.indexOf(e);
  const fan = (k - (group.length - 1) / 2) * 9;          // two relationships between the same boxes sit side by side
  const skip = Math.abs(a.c - b.c) > 1 ? 38 : 0;           // a line that passes a column bows below its boxes
  let x1 = a.x + nw, y1 = a.y + NH / 2 + fan / 2, x2 = b.x, y2 = b.y + NH / 2 + fan / 2, path;
  if (a.c === b.c) { x1 = a.x + nw; x2 = b.x + nw; const bx = x1 + 34 + Math.abs(fan); path = `M${x1},${y1} C${bx},${y1} ${bx},${y2} ${x2},${y2}`; }
  else {
    if (a.c > b.c) { x1 = a.x; x2 = b.x + nw; }
    const d = (x2 - x1) / 3, bend = skip ? skip + fan : fan / 2;   // next column: straight, side by side
    path = `M${x1},${y1} C${x1 + d},${y1 + bend} ${x2 - d},${y2 + bend} ${x2},${y2}`;
  }
  const w = 1.2 + Math.min(3, Math.log2(1 + (e.count || 1)) * 0.7);
  const line = el('path', {d: path, class: 'ed', stroke: COL[e.outcome] || NEUTRAL, 'stroke-width': w,
                           'stroke-dasharray': e.basis === 'inferred' ? '5 4' : 'none', opacity: 0.85});
  const hit = el('path', {d: path, class: 'ed hit'});
  const info = () => show(`<b>${esc(label[e.from])}</b> ${esc(e.relation)} <b>${esc(label[e.to])}</b>` +
      (e.outcome ? ` · ${esc(e.outcome)}` : '') + `<br>${esc(e.why)}`,
      `${e.basis === 'inferred' ? 'inferred from a verified link' : 'direct: recorded events'} · confidence ${esc(e.confidence)}` +
      (e.count ? ` · ${e.count} event(s)` : ''));
  hit.addEventListener('click', info); hit.addEventListener('mouseenter', info);
  lines.push({e: e, line: line});
});
const focusOn = id => { lines.forEach(l => l.line.classList.toggle('dim', id && l.e.from !== id && l.e.to !== id));
  const near = new Set([id]); lines.forEach(l => { if (l.e.from === id) near.add(l.e.to); if (l.e.to === id) near.add(l.e.from); });
  document.querySelectorAll('.nd').forEach(n => n.classList.toggle('dim', id && !near.has(n.dataset.id))); };
G.nodes.forEach(n => {
  const p = pos[n.id], g = el('g', {class: 'nd', tabindex: 0, 'data-id': n.id, transform: `translate(${p.x},${p.y})`});
  el('rect', {width: nw, height: NH, rx: 6}, g);
  const t = el('text', {x: 9, y: 18}, g); const max = Math.floor((nw - 16) / 7.3);
  t.textContent = n.label.length > max ? n.label.slice(0, max - 1) + '…' : n.label;
  const tip = el('title', {}, g); tip.textContent = n.label + ' (' + n.events + ' event links)';
  const info = () => { focusOn(n.id); const rel = lines.filter(l => l.e.from === n.id || l.e.to === n.id).length;
    show(`<b>${esc(n.label)}</b> · ${esc(KL[n.kind] || n.kind)}`, `${rel} relationship(s) · first ${esc((n.first_seen || '–').replace('T', ' ').slice(0, 19))} · last ${esc((n.last_seen || '–').replace('T', ' ').slice(0, 19))} UTC`); };
  g.addEventListener('mouseenter', info); g.addEventListener('focus', info); g.addEventListener('click', info);
  g.addEventListener('mouseleave', () => focusOn(null)); g.addEventListener('blur', () => focusOn(null));
});
document.getElementById('g').appendChild(svg);
show('Point at an item or a line to see why it is here.', 'solid line: recorded events · dashed: verified link · teal: succeeded · red: failed or refused');
</script>"""


def _graph_view(g: dict):
    """The incident's relationships: an interactive drawing (hover or focus a box, point at a line) and the same in a table."""
    if not g or not g.get("edges"):
        ui.note("No relationships to draw: the evidence events name no accounts, computers, programs or documents together.")
        return
    c = g["counts"]
    st.markdown(f'<div class="fnote">{ui.E(g["notes"][0])}</div>', unsafe_allow_html=True)
    rows = max([sum(1 for n in g["nodes"] if n["kind"] == k) for k in g["kinds"]] or [1])
    data = json.dumps(g).replace("</", "<\\/")
    st.iframe(GRAPH_HTML.replace("__DATA__", data), height=40 + rows * 38 + 114, alt="Relationships between accounts and computers")
    label = {n["id"]: n["label"] for n in g["nodes"]}
    ui.table(frame(g["edges"], {"From": lambda e: label.get(e["from"], e["from"]), "Relationship": lambda e: e["relation"],
                                "To": lambda e: label.get(e["to"], e["to"]), "Outcome": lambda e: e.get("outcome") or "–",
                                "Basis": lambda e: e["basis"], "Confidence": lambda e: e["confidence"], "Why": lambda e: e["why"]}))
    ui.note(f"{c['direct']} direct relationship(s) from recorded events, {c['inferred']} inferred from verified links, "
            f"{c['failure']} failed or refused. " + " ".join(g["notes"][1:]))


MODEL_WORDS = {"auth_total": "sign-ins", "auth_fail_cnt": "failed sign-ins", "auth_fail_ratio": "share failed",
               "auth_dst_hosts": "computers signed in to", "auth_src_hosts": "computers signed in from",
               "auth_new_dst_hosts": "computers new to the account", "auth_net_logon_ratio": "share network sign-ins",
               "auth_logon_type_entropy": "mix of sign-in kinds", "auth_off_hours": "sign-ins at an unusual hour",
               "proc_start_cnt": "programs started", "proc_distinct": "different programs", "proc_rare_cnt": "rare program starts",
               "proc_new_cnt": "program starts new to the account", "proc_hosts": "computers running programs",
               "dns_query_cnt": "DNS lookups", "dns_distinct_resolved": "different names", "dns_rare_cnt": "rare names looked up",
               "dns_per_host_max": "lookups from one computer", "flow_cnt": "connections", "flow_dst_hosts": "different addresses",
               "flow_dst_ports": "different ports", "flow_rare_dst_ratio": "share to rare addresses",
               "flow_unseen_dst_ratio": "share to addresses never seen", "has_auth": "had sign-ins", "has_proc": "had programs",
               "has_dns": "had DNS", "has_flow": "had connections"}


def _chain_html(computers: list[str], steps: list[dict]) -> str:
    """The computers in the order the path reached them, each hop drawn as an arrow with who, when and how."""
    if not steps:
        return ""
    cells = []
    for i, st_ in enumerate(steps[:24]):
        first = "first time" if st_["first_time"] else "known"
        cls = "hop bad" if st_["outcome"] == "failed" else ("hop new" if st_["first_time"] else "hop")
        if i == 0:
            cells.append(f'<span class="pc">{ui.E(st_["from"])}</span>')
        elif steps[i - 1]["to"] != st_["from"]:
            cells.append(f'<span class="gap">·</span><span class="pc">{ui.E(st_["from"])}</span>')
        cells.append(f'<span class="{cls}" title="{ui.E(st_["account"])} · {ui.E(st_["outcome"])} · {first}">'
                     f'{ui.E(st_["account"])} · {when(st_["time"])}<br><b>{"✕" if st_["outcome"] == "failed" else "→"}</b> {first}</span>'
                     f'<span class="pc{" alerted" if st_.get("alerts_on_destination") else ""}">{ui.E(st_["to"])}</span>')
    more = f'<span class="gap">and {len(steps) - 24} more steps</span>' if len(steps) > 24 else ""
    return ('<style>.pchain{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:6px 0 10px}'
            '.pchain .pc{border:1px solid var(--line,#c9ced6);border-radius:6px;padding:6px 10px;font-weight:600;font-family:var(--mono,monospace)}'
            '.pchain .pc.alerted{border-color:#c2410c;box-shadow:inset 0 -3px 0 #c2410c}'
            '.pchain .hop{font-size:.78rem;line-height:1.15;text-align:center;opacity:.85;padding:0 4px}'
            '.pchain .hop.new b{color:#c2410c}.pchain .hop.bad{opacity:.6}.pchain .hop.bad b{color:#64748b}'
            '.pchain .gap{opacity:.5;padding:0 4px}</style><div class="pchain">' + "".join(cells) + more + '</div>')


def _path_view(p: dict):
    steps = p.get("steps") or []
    if not steps:
        ui.note("No sign-ins from one computer to another while this incident was active, so there is no path to draw. Its "
                "alerts are in the candidate sequence.")
    else:
        st.markdown(_chain_html(p.get("computers") or [], steps), unsafe_allow_html=True)
        ui.table(frame(steps, {"Step": lambda s: s["step"], "Time": lambda s: when(s["time"], True), "Account": lambda s: s["account"],
                               "From": lambda s: s["from"], "To": lambda s: s["to"], "Outcome": lambda s: s["outcome"],
                               "First time": lambda s: "yes" if s["first_time"] else "no", "Sign-ins": lambda s: s["count"],
                               "Alerts on the destination": lambda s: ", ".join(s.get("alerts_on_destination") or []) or "–"}),
                 height=fit(len(steps), rows_cap(8)), row_height=row_h())
        ui.note(f"{p.get('new_successful_hops', 0)} of {len(steps)} steps reached a computer this account had never signed in to from "
                f"there before. A computer with an orange edge had alerts of this incident. {ui.E(p.get('note', ''))}")
    c = p.get("campaign")
    if c:
        others = [i for i in c["incident_ids"] if i != p.get("incident_id")]
        ui.label(f"Joined attack path {c['campaign_id']}")
        st.markdown(f'<div class="fnote">This incident meets {len(others)} other incident(s) at a computer: '
                    f'{ui.E(", ".join(others))}. Accounts: {ui.E(", ".join(c.get("accounts") or []))}.</div>', unsafe_allow_html=True)
        ui.table(frame(c.get("joins") or [], {"Incidents": lambda j: f"{j['a']} and {j['b']}", "Computer": lambda j: j["computer"],
                                              "Why they are joined": lambda j: j["why"]}))
        if "paths" in pages and st.button("Open the joined path", key=f"topath_{p.get('incident_id')}"):
            st.session_state["live_path"] = c["campaign_id"]
            st.switch_page(pages["paths"])


def paths_page():
    if not gate("incidents:read", "Live attack paths", "Incidents that meet at a computer: one account reached it for the first time "
                "and another left it for the first time soon after. Candidates for an analyst, never confirmed attacks."):
        return
    origin = st.radio("Origin", ["live", "historical", "all"], horizontal=True, key="paths_origin",
                      format_func={"live": "Live network", "historical": "LANL replay", "all": "Everything"}.get)
    prov = {"live": None, "historical": "replay-lanl", "all": None}[origin]
    rows, meta = api("GET", "/paths", params={"page_size": 200, **({"provenance": prov} if prov else {})})
    if origin == "live":
        rows = [r for r in rows if r["provenance"].startswith("live")]
    if not rows:
        ui.note("No joined attack paths yet. They appear when two incidents meet at a computer. Each incident's own path (its "
                "sign-ins from computer to computer) is on the incident's Attack path tab.")
        return
    ui.table(frame(rows, {"Path": lambda r: r["campaign_id"], "Incidents": lambda r: r["incident_count"],
                          "Accounts": lambda r: ", ".join(r.get("accounts") or [])[:80], "Computers": lambda r: len(r.get("computers") or []),
                          "Joins": lambda r: r["join_count"], "Activity": lambda r: f"{when(r['first_seen'], True)} to {when(r['last_seen'], True)}",
                          "Origin": lambda r: PROV.get(r["provenance"], r["provenance"])}))
    ids = [r["campaign_id"] for r in rows]
    pre = st.session_state.get("live_path")
    pick = st.selectbox("Open a path", ids, index=ids.index(pre) if pre in ids else 0)
    c, _ = api("GET", f"/paths/{pick}")
    st.markdown(f'<div class="lcard"><span class="meta">{ui.E(c["campaign_id"])} · {len(c["incidents"])} incidents · '
                f'{ui.E(PROV.get(c["provenance"], c["provenance"]))}</span><h3>Attack path through '
                f'{ui.E(", ".join(sorted({j["computer"] for j in c.get("joins") or []})) or "–")}</h3>'
                f'<p>{ui.E(c.get("note", ""))}</p></div>', unsafe_allow_html=True)
    for inc in c["incidents"]:
        ui.label(f"{inc['incident_id']} · {', '.join(inc['accounts']) or '–'} · {inc['severity']} · {STATUS.get(inc['status'], inc['status'])}")
        if inc["steps"]:
            st.markdown(_chain_html([], inc["steps"]), unsafe_allow_html=True)
        else:
            ui.note("No sign-ins between computers in this incident; it joined the path through its computer.")
        if st.button(f"Open {inc['incident_id']}", key=f"pinc_{pick}_{inc['incident_id']}"):
            st.session_state["live_incident"] = inc["incident_id"]
            st.switch_page(pages["incidents"])
    ui.label("Why these incidents are joined")
    ui.table(frame(c.get("joins") or [], {"Incidents": lambda j: f"{j['a']} and {j['b']}", "Computer": lambda j: j["computer"],
                                          "Why": lambda j: j["why"]}))


def _incident(incident_id: str):
    b, _ = api("GET", f"/incidents/{incident_id}")
    inc = b["incident"]
    st.markdown(f'<div class="crumbtxt sub">Live incidents &nbsp;›&nbsp; <b>{ui.E(inc["incident_id"])}</b></div>', unsafe_allow_html=True)
    dec = inc.get("decision") or {}
    st.markdown(f'<div class="lcard">{sev_html(inc["severity"])} <span class="meta">&nbsp; {ui.E(inc["incident_id"])} · priority '
                f'<b>{ui.E(inc.get("priority", "-"))}</b> · {ui.E(STATUS.get(inc["status"], inc["status"]))} · assigned to '
                f'<b>{ui.E(inc.get("assigned_to") or "nobody")}</b></span><h3>{ui.E(inc["title"])}</h3><p>{ui.E(inc["description"])}.</p>'
                f'<div class="lgrid">' + (f'<div><span>Person</span>{ui.E(inc["identity_name"])} ({ui.E(inc["entity"])})</div>'
                                         if inc.get("identity_name") else "") +
                f'<div><span>Sources</span>{ui.E(SOURCES_TEXT(inc))}</div>'
                f'<div><span>Accounts</span>{ui.E(", ".join(inc.get("accounts") or []) or "–")}</div>'
                f'<div><span>Computers</span>{ui.E(", ".join(inc.get("hosts") or []) or "–")}</div>'
                f'<div><span>Evidence</span>{ui.E(inc.get("evidence_kind", "-"))}</div>'
                f'<div><span>Activity</span>{when(inc["first_seen"], True)} to {when(inc["last_seen"])}</div></div>'
                + (f'<p><b>Decision</b> by {ui.E(dec.get("by", ""))}: {ui.E(dec.get("text", ""))}</p>' if dec else "")
                + (f'<p><b>Reopened</b> by {ui.E(inc["reopened"]["by"])} (was {ui.E(STATUS.get(inc["reopened"]["was"], ""))}): '
                   f'{ui.E(inc["reopened"]["reason"])}</p>' if inc.get("reopened") and not dec else "")
                + (f'<p><b>Related decided incident</b>: {ui.E(", ".join(inc["related_incidents"]))}. New activity for the same '
                   f'{SUBJECT.get(inc["entity_type"], "account")} came after that decision, so it opened this '
                   f'incident instead of changing that one.</p>' if inc.get("related_incidents") else "") + '</div>',
                unsafe_allow_html=True)
    if b.get("shared_host_accounts"):
        st.warning("Several accounts used this computer (" + ", ".join(b["shared_host_accounts"]) + "). The evidence is host-level: "
                   "it does not show which person did what.")
    path = b.get("path") or {}
    t1, tp, tg, tw, t2, t3, t4 = st.tabs(["Candidate sequence", f"Attack path ({len(path.get('steps') or [])})",
                                          f"Relationships ({len((b.get('graph') or {}).get('edges') or [])})",
                                      f"Why together ({len(inc.get('links') or [])})", f"Timeline ({len(b['timeline'])})",
                                      f"Alerts ({len(b['alerts'])})", f"History ({len(b['actions'])})"])
    with tp:
        _path_view(path)
    with tg:
        _graph_view(b.get("graph"))
    with tw:
        _links_table(inc)
        if inc.get("severity_factors"):
            ui.label("Why this severity")
            st.markdown('<div class="fnote">' + "<br>".join(ui.E(f) for f in inc["severity_factors"]) + '</div>', unsafe_allow_html=True)
    with t1:
        steps = []
        for s in b["sequence"]:
            steps.append(f'<div class="st"><div class="lk">{ui.E(s["link"])}</div><div class="tt">{ui.E(s["title"])} '
                         f'{sev_html(s["severity"])}</div><div class="tm">{when(s["first_seen"], True)} to {when(s["last_seen"], True)}</div></div>')
        st.markdown('<div class="seq">' + "".join(steps) + '</div>', unsafe_allow_html=True)
        ui.note("Steps in the order their first events happened. A step <b>follows</b> another only when it started after the other "
                "ended; otherwise they overlap. This is a candidate sequence for investigation, not a confirmed attack.")
    with t2:
        ui.table(_events_frame(b["timeline"]), height=fit(len(b["timeline"]), rows_cap(8)), row_height=row_h())
        json_view("Timeline as JSON", b["timeline"])
        ev = b.get("evidence") or {}
        if ev.get("archived"):
            ui.note(f"{ev['archived']} of these events were moved to the evidence archive by the retention clean-up (marked "
                    "archived). They are kept there, so this incident and its report read the same as before.")
        if ev.get("cited", 0) > ev.get("shown", 0):
            ui.note(f"{ev['cited'] - ev['shown']} cited events could not be found, in the live table or the archive.")
    with t3:
        ui.table(frame(b["alerts"], {"Alert": lambda a: a["alert_id"], "Severity": lambda a: sev_text(a["severity"]),
                                      "Rule": lambda a: f"{a['rule_id']} v{a.get('rule_version', 1)}", "Reason": lambda a: a["reason"],
                                      "Events": lambda a: a["event_count"], "Status": lambda a: a["status"]}))
    with t4:
        ui.table(frame(b["actions"], {"Time": lambda a: when(a["at"], True), "By": lambda a: a["actor"], "What": lambda a: a["type"],
                                       "Details": lambda a: a["text"]}))
        if inc.get("status_history"):
            ui.label("Status history")
            ui.table(frame(inc["status_history"], {"Time": lambda h: when(h["at"], True), "By": lambda h: h["by"],
                                                   "From": lambda h: STATUS.get(h.get("from"), "–"),
                                                   "To": lambda h: STATUS.get(h["status"], h["status"]),
                                                   "Reason": lambda h: h.get("reason") or "–"}))
    copy_block([("Incident", inc["incident_id"]), ("Accounts", ", ".join(inc.get("accounts") or [])),
                ("Computers", ", ".join(inc.get("hosts") or [])), ("Alerts", ", ".join(inc.get("alert_ids") or [])),
                ("First activity (UTC)", inc["first_seen"]), ("Last activity (UTC)", inc["last_seen"])])
    if can("incidents:write"):
        _incident_actions(inc)
    if can("reports:read"):
        if st.button("Prepare PDF report", key=f"pdf_{incident_id}"):
            try:
                st.session_state["live_pdf"] = (incident_id, api("GET", f"/incidents/{incident_id}/report.pdf", raw=True))
            except L.Refused as e:
                st.error(str(e))
        pdf = st.session_state.get("live_pdf")
        if pdf and pdf[0] == incident_id:
            st.download_button("Download the PDF", pdf[1], file_name=f"{incident_id}.pdf", mime="application/pdf", type="primary")


def _decided_actions(inc: dict, col):
    """A decided incident: its decision can be amended or moved to another decision; reopening is for administrators."""
    with col:
        st.markdown(f'<div class="fnote">{ui.E(inc["incident_id"])} is <b>{ui.E(STATUS[inc["status"]])}</b>. New activity does not '
                    'change it: it opens a new, related incident. The decision can be changed below, with a reason; every earlier '
                    'decision is kept.</div>', unsafe_allow_html=True)
        with st.form(f"dec_{inc['incident_id']}", border=True):
            opts = [k for k in STATUS if k in DECISIONS]
            status = st.selectbox("Decision", opts, index=opts.index(inc["status"]), format_func=STATUS.get)
            why = st.text_area("Reason", max_chars=1000, height=80)
            save = st.form_submit_button("Save the decision")
        if save:
            body = {"decision": why.strip()} | ({"status": status} if status != inc["status"] else {})
            if not why.strip():
                st.error("Write the reason first.")
            elif act("PATCH", f"/incidents/{inc['incident_id']}", "Decision saved.", json=body):
                st.session_state["live_incident"] = inc["incident_id"]
                st.rerun()
        if not can("incidents:reopen"):
            ui.note("Only an administrator can reopen a decided incident.")
            return
        with st.form(f"reopen_{inc['incident_id']}", border=True):
            why = st.text_area("Reason for reopening", max_chars=1000, height=80,
                               placeholder="Example: the account owner now says it was not them.")
            go = st.form_submit_button("Reopen for investigation")
        if go:
            if len(why.strip()) < 5:
                st.error("Write the reason for reopening (at least a few words).")
            elif act("POST", f"/incidents/{inc['incident_id']}/reopen", "Incident reopened.", json={"reason": why.strip()}):
                st.session_state["live_incident"] = inc["incident_id"]
                st.rerun()


def _incident_actions(inc: dict):
    me = auth()["user"]["username"]
    ui.label("Work on this incident")
    c1, c2 = st.columns(2, gap="large")
    if inc["status"] in DECISIONS:
        _decided_actions(inc, c1)
        _note_form(inc, c2)
        return
    with c1, st.form(f"upd_{inc['incident_id']}", border=True):
        status = st.selectbox("Status", list(STATUS), index=list(STATUS).index(inc["status"]), format_func=STATUS.get)
        owners = ["", me] + ([inc["assigned_to"]] if inc.get("assigned_to") not in ("", None, me) else [])
        who = st.selectbox("Assigned to", owners, index=owners.index(inc.get("assigned_to") or ""), format_func=lambda u: u or "nobody")
        sev = st.selectbox("Severity", SEV, index=SEV.index(inc["severity"]), help="Change it only with a reason in the decision box.")
        decision = st.text_area("Decision or reason", max_chars=1000, height=120,
                                placeholder="Needed when confirming, dismissing, resolving or closing. Example: Asha confirmed she mistyped her password.")
        save = st.form_submit_button("Save changes", type="primary")
    if save:
        body = {}
        if status != inc["status"]:
            body["status"] = status
        if who != (inc.get("assigned_to") or ""):
            body["assigned_to"] = who
        if sev != inc["severity"]:
            body["severity"] = sev
        if decision.strip():
            body["decision"] = decision.strip()
        if not body:
            c1.info("Nothing changed.")
        elif status in DECISIONS and status != inc["status"] and not decision.strip():
            c1.error(f"Write the reason before setting the status to “{STATUS[status]}”.")
        elif act("PATCH", f"/incidents/{inc['incident_id']}", "Incident updated.", json=body):
            st.session_state["live_incident"] = inc["incident_id"]
            st.rerun()
    _note_form(inc, c2)


def _note_form(inc: dict, col):
    with col, st.form(f"note_{inc['incident_id']}", border=True, clear_on_submit=True):
        text = st.text_area("Add a note", max_chars=2000, height=170, placeholder="What you checked, whom you called, what you found.")
        add = st.form_submit_button("Add note")
    if add:
        if not text.strip():
            col.error("The note is empty.")
        elif act("POST", f"/incidents/{inc['incident_id']}/notes", "Note added.", json={"text": text.strip()}):
            st.session_state["live_incident"] = inc["incident_id"]
            st.rerun()


# ------------------------------------------------------------------ notifications
def notifications_page():
    if not gate("notifications:read", "Notifications", "Notifications for new and escalated alerts, at or above the severity an "
                "administrator chose. Read and unread are kept per person."):
        return
    only_unread = st.toggle("Unread only", value=False)
    rows, meta = api("GET", "/notifications", params={"page_size": 100, "unread_only": only_unread})
    if meta.get("unread") and st.button(f"Mark all {meta['unread']} as read", width="content"):
        if act("POST", "/notifications/read_all", "All marked as read."):
            st.rerun()
    if not rows:
        empty("No notifications." if not only_unread else "Nothing unread.",
              "Warnings appear here for new and escalated alerts at or above the level set in Settings.")
        return
    for n in rows:
        cols = st.columns([0.72, 0.14, 0.14])
        grouped = f" · {len(n.get('grouped_alert_ids') or [])} alerts grouped" if n.get("kind") == "digest" else ""
        cols[0].markdown(f'<div class="nitem{"" if n.get("read") else " unread"}">{sev_html(n["severity"])} '
                         f'<span class="nt">&nbsp;{ui.E(n["title"])}</span><div class="nm">{when(n["created_at"], True)} · '
                         f'{ui.E(n["body"])}{" · repeated " + str(n["repeats"]) + "×" if n.get("repeats") else ""}{ui.E(grouped)}'
                         f'{" · urgent" if n.get("urgent") else ""}</div></div>', unsafe_allow_html=True)
        if n.get("incident_id") and cols[1].button("Open incident", key=f"ni_{n['notification_id']}", width="stretch"):
            api("POST", f"/notifications/{n['notification_id']}/read")
            st.session_state["live_incident"] = n["incident_id"]
            st.switch_page(pages["incidents"])
        if not n.get("read") and cols[2].button("Mark read", key=f"nr_{n['notification_id']}", width="stretch"):
            api("POST", f"/notifications/{n['notification_id']}/read")
            st.rerun()


# ------------------------------------------------------------------ event explorer
def events_page():
    if not gate("events:read", "Event explorer", "Every event LATERAL received, as it was stored. Passwords and tokens never "
                "reach this table: the API blanks anything that looks like one."):
        return
    P = "events"
    chart = st.session_state.get("ev_chart")
    if chart:                                      # came from a click on the dashboard chart
        c1, c2 = st.columns([0.8, 0.2], vertical_alignment="center")
        span = "in the minute before" if not chart["ago"] else f'{chart["ago"]} to {chart["ago"] + 1} minutes before'
        c1.markdown(f'<div class="chip">From the dashboard chart: <b>{ui.E(chart["kind"])}</b> received {span} '
                    f'{ui.E(chart["at"])}</div>', unsafe_allow_html=True)
        if c2.button("Clear", icon=":material/close:", width="stretch"):
            st.session_state.pop("ev_chart", None)
            st.rerun()
    with ui.filter_bar("live_ev"):
        c1, c2, c3, c4 = st.columns([1, 1, 1.2, 1])
        c1.text_input("Account", max_chars=64, key=keep(P, "acc", ""))
        c2.text_input("Computer", max_chars=128, key=keep(P, "host", ""))
        c3.selectbox("Event", ["", *EVENT_NAMES], format_func=lambda e: EVENT_NAMES.get(e, "Any"), key=keep(P, "etype", ""))
        c4.selectbox("Origin", ["", *PROV], format_func=lambda p: PROV.get(p, "Any"), key=keep(P, "prov", ""))
    f_ = remember(P, ("acc", "host", "etype", "prov"))
    params = {"page_size": 200, "page": st.session_state.get("ev_page", 1)}
    if chart:
        params |= {"types": ",".join(chart["types"]), "received_from": chart["from"], "received_to": chart["to"]}
    else:
        params |= since()
    for k, v in (("account", (f_["acc"] or "").strip().lower()), ("host", (f_["host"] or "").strip()), ("event_type", f_["etype"]),
                 ("provenance", f_["prov"])):
        if v:
            params[k] = v
    rows, meta = api("GET", "/events", params=params)
    pages_n = max(1, math.ceil(meta.get("total", 0) / 200))
    if params["page"] > pages_n:                     # the filters changed and this page no longer exists
        st.session_state["ev_page"] = 1
        st.rerun()
    bar = st.columns([0.62, 0.19, 0.19], vertical_alignment="center")
    saved_views(P, f_, bar[2])
    if not rows:
        empty("No events match.", ("Nothing in that minute of the chart with these filters." if chart else
                                   f"Nothing in the {ui.E(range_note())}. Widen the time range in the sidebar, or clear a filter."))
        return
    df = _events_frame(rows).drop(columns=["Evidence"])
    df.insert(7, "Origin", [PROV.get(r["provenance"], r["provenance"]) for r in rows])
    df["Event id"] = [r["event_id"] for r in rows]
    by_id = {r["event_id"]: r for r in rows}
    df, ids = table_view(P, df, [r["event_id"] for r in rows], bar[1], hidden=("Device", "Event id"),
                         raw={"Time": [r.get("ts") for r in rows]})
    bar[0].markdown(f'<div class="fnote">{meta.get("total", 0):,} events' + (f" · page {params['page']} of {pages_n}" if pages_n > 1 else "")
                    + '. Select a row to see the whole event.</div>', unsafe_allow_html=True)
    top, bottom = split()
    with top:
        chosen = pick(P, df, ids, fit(len(df), rows_cap(14) if prefs().get("layout") == "stacked" else 18))
        if pages_n > 1:
            st.number_input("Page", 1, pages_n, key="ev_page")
    with bottom:
        e = by_id[chosen]
        st.markdown(f'<div class="lcard"><span class="meta">{ui.E(EVENT_NAMES.get(e["event_type"], e["event_type"]))} · '
                    f'{ui.E(PROV.get(e["provenance"], e["provenance"]))}</span><h3>{ui.E(e.get("account") or e.get("host") or "–")}</h3>'
                    f'<div class="lgrid"><div><span>Happened</span>{when(e.get("ts"), True)}</div>'
                    f'<div><span>Received</span>{when(e.get("received_at"), True)}</div>'
                    f'<div><span>Outcome</span>{ui.E(e.get("outcome") or "–")}</div>'
                    f'<div><span>Computer / address</span>{ui.E(e.get("host") or e.get("src_ip") or "–")}</div></div></div>',
                    unsafe_allow_html=True)
        copy_block([("Event id", e.get("event_id")), ("Source's own id", e.get("source_event_id")), ("Account", e.get("account")),
                    ("Computer", e.get("host")), ("Address", e.get("src_ip")), ("Happened (UTC)", e.get("ts")),
                    ("Received (UTC)", e.get("received_at"))])
        json_view("The whole event (JSON)", e)


# ------------------------------------------------------------------ devices and sources
GAP_KIND = {"not running": "Collector not running", "unreadable": "Log unreadable", "failing": "Reading failed",
            "overwritten": "Records overwritten", "log cleared": "Log cleared", "checkpoint damaged": "Checkpoint damaged"}


def _source_says(s: dict) -> str:
    """The source's own last heartbeat: a reading problem, its last delivery problem, then the state of each log."""
    c = s.get("collector") or {}
    parts = [f"reading: {(c.get('collection') or {})['error']}"] if (c.get("collection") or {}).get("error") else []
    parts += [c["last_error"]] if c.get("last_error") else []
    parts += [f"{k}: {v}" for k, v in (c.get("channels") or {}).items()]
    return " · ".join(parts) or "–"


def _gap_rows(rows: list[dict]) -> list[dict]:
    """Every collection gap the sources reported, newest first."""
    out = [{"source_id": s["source_id"], **g} for s in rows for g in ((s.get("collector") or {}).get("collection") or {}).get("gaps", [])]
    return sorted(out, key=lambda g: g.get("end") or "9999", reverse=True)[:20]


def sources_page():
    if not gate("sources:read", "Devices and sources", "Everything allowed to send events: the intranet, Windows collectors, test "
                "feeds. Each has its own key; LATERAL keeps only a hash of it."):
        return
    rows, _ = api("GET", "/sources")
    if rows:
        ui.table(frame(rows, {"Source": lambda s: s["source_id"], "Kind": lambda s: s["kind"], "Name": lambda s: s["name"],
                              "Computer": lambda s: s.get("host") or (s.get("collector") or {}).get("host") or "–",
                              "State": lambda s: ("● online" if s.get("online") else "○ offline") + ("" if s["enabled"] else " · disabled, key refused"),
                              "Computer check": lambda s: ("pinned " + when(s["host_pinned_at"], True)) if s.get("host_pinned_at") else
                              ("registered" if s.get("host") else "–"),
                              "Last heard": lambda s: when(s.get("last_heartbeat") or s.get("last_seen"), True)}))
        ui.note("Online means LATERAL heard from the source in the last 2 minutes (an event or a heartbeat). A Windows source "
                "only sends events about its own computer: the one it was registered for, or, if none was given, the first one it "
                "reported (pinned). Events naming another computer are refused.")
        ui.label("Delivery")
        ui.table(frame(rows, {"Source": lambda s: s["source_id"],
                              "Stored": lambda s: s.get("events_total", 0),
                              "Refused": lambda s: s.get("rejected_total", 0),
                              "Waiting at source": lambda s: "–" if (n := (s.get("collector") or {}).get("pending")) is None
                              else str(n),                                       # text only: one type per column for Arrow
                              "Last read": lambda s: when(((s.get("collector") or {}).get("collection") or {}).get("last_collected")),
                              "Last delivery": lambda s: when((s.get("collector") or {}).get("last_success")),
                              "Source says": _source_says}))
        ui.note("Stored and Refused are counted by LATERAL. Waiting at source is what the source still holds in its outbox, "
                "from its last heartbeat. A refused event is kept, with the reason, in that source's own dead-letter list. "
                "Last read is the Windows collector's last successful read of its logs.")
        gap_rows = _gap_rows(rows)
        if gap_rows:
            ui.label("Collection gaps")
            ui.table(frame(gap_rows, {"Source": lambda g: g["source_id"], "Log": lambda g: "All logs" if g["channel"] == "all" else g["channel"],
                                      "What happened": lambda g: GAP_KIND.get(g["kind"], g["kind"]),
                                      "From": lambda g: when(g.get("start"), True),
                                      "To": lambda g: when(g["end"], True) if g.get("end") else "still going",
                                      "Records": lambda g: "–" if g.get("records") is None else str(g["records"]),
                                      "Detail": lambda g: g.get("detail") or "–"}))
            ui.note("Stretches the collector could not read, as it reported them. Records overwritten or lost in a cleared "
                    "log cannot be recovered; the other gaps are read afterwards from the log, unless the log overwrote them.")
    else:
        ui.note("No sources yet.")
    if not can("sources:manage"):
        return
    ui.label("Add a source")
    with st.form("add_src", border=True, clear_on_submit=True):
        c1, c2, c3, c4 = st.columns([1, 0.8, 1.3, 1])
        sid = c1.text_input("Source id", max_chars=48, placeholder="corvane-intranet")
        kind = c2.selectbox("Kind", ["portal", "windows", "replay", "test", "external"],
                            help="replay: scripts\\replay_lanl.py sends recorded LANL sign-ins; they are shown as 'LANL replay', never as live.")
        name = c3.text_input("Name", max_chars=80, placeholder="Corvane intranet on the demo laptop")
        host = c4.text_input("Computer (optional)", max_chars=128)
        go = st.form_submit_button("Create and show the key", type="primary")
    if go:
        try:
            data, _ = api("POST", "/sources", json={"source_id": sid.strip(), "kind": kind, "name": name.strip() or sid.strip(),
                                                     **({"host": host.strip()} if host.strip() else {})})
            st.session_state["live_newkey"] = (data["source_id"], data["key"])
        except L.Refused as e:
            st.error(str(e))
    if rows:
        c1, c2, c3 = st.columns([1.2, 0.6, 0.6])
        pick = c1.selectbox("Source", [s["source_id"] for s in rows], key="src_pick")
        cur = next(s for s in rows if s["source_id"] == pick)
        c2.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
        c3.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
        if c2.button("Disable" if cur["enabled"] else "Enable", width="stretch",
                     help="A disabled source's events are refused until it is enabled again."):
            if act("PATCH", f"/sources/{pick}", f"{pick} {'disabled' if cur['enabled'] else 'enabled'}.", json={"enabled": not cur["enabled"]}):
                st.rerun()
        if c3.button("New key", width="stretch", help="The old key stops working at once."):
            try:
                data, _ = api("POST", f"/sources/{pick}/rotate")
                st.session_state["live_newkey"] = (pick, data["key"])
            except L.Refused as e:
                st.error(str(e))
    nk = st.session_state.pop("live_newkey", None)
    if nk:
        st.warning(f"Key for **{nk[0]}**. Copy it now: it is shown only this once. Put it in `operational\\.env` "
                   f"(`LATERAL_PORTAL_SOURCE_KEY` for the intranet, `LATERAL_COLLECTOR_SOURCE_KEY` for a collector).")
        st.code(nk[1], language=None)


# ------------------------------------------------------------------ detection rules
def rules_page():
    if not gate("rules:read", "Detection rules", "The rules the detection worker applies to every live event. Changes take effect "
                "within 10 seconds; each alert keeps the version of the rule that raised it."):
        return
    _model_card()
    rows, _ = api("GET", "/rules")
    ui.table(frame(rows, {"Rule": lambda r: r["rule_id"], "What it looks for": lambda r: r["title"], "Severity": lambda r: sev_text(r["severity"]),
                          "On": lambda r: "yes" if r["enabled"] else "no", "Version": lambda r: r.get("version", 1),
                          "Settings": lambda r: ", ".join(f"{k} {v if not isinstance(v, list) else len(v)}" for k, v in r["params"].items()),
                          "Left out": lambda r: (f"{r['excluded']} (last {r['last_excluded']})" if r.get("excluded") else "–")}))
    ui.note("Left out: events a rule skipped because of its exclusion list. The events are stored and searchable as usual.")
    if not can("rules:manage"):
        ui.note("Only administrators change rules.")
        return
    ui.label("Change a rule")
    pick = st.selectbox("Rule", [r["rule_id"] for r in rows], format_func=lambda i: f"{i} · " + next(r["title"] for r in rows if r["rule_id"] == i))
    r = next(x for x in rows if x["rule_id"] == pick)
    with st.form(f"rule_{pick}", border=True):
        st.markdown(f'<div class="fnote">{ui.E(r["description"])}</div>', unsafe_allow_html=True)
        c1, c2 = st.columns([0.3, 0.7])
        on = c1.toggle("Rule is on", value=r["enabled"])
        sev = c2.selectbox("Severity", SEV, index=SEV.index(r["severity"]))
        new = {}
        cols = st.columns(3)
        for i, (k, v) in enumerate(r["params"].items()):
            box = cols[i % 3]
            lo, hi = (r.get("limits") or {}).get(k, (0, 100_000))
            tip = (r.get("help") or {}).get(k, "")
            if isinstance(v, list):
                txt = box.text_area(k.replace("_", " "), "\n".join(v), height=120, help=f"{tip} {lo} to {hi} entries.".strip())
                new[k] = [x.strip() for x in txt.splitlines() if x.strip()]
            else:                                       # the box allows the rule's own range; LATERAL checks the rest
                new[k] = int(box.number_input(k.replace("_", " "), min_value=lo, max_value=hi, value=min(max(int(v), lo), hi),
                                              step=15 if k == "utc_offset_minutes" else 1, help=f"{tip} Allowed: {lo} to {hi}.".strip()))
        save = st.form_submit_button("Save rule", type="primary")
    if save:
        body = {}
        if on != r["enabled"]:
            body["enabled"] = on
        if sev != r["severity"]:
            body["severity"] = sev
        changed = {k: v for k, v in new.items() if v != r["params"][k]}
        if changed:
            body["params"] = changed
        if not body:
            st.info("Nothing changed.")
        elif act("PATCH", f"/rules/{pick}", f"{pick} saved.", json=body):
            st.rerun()


def _model_card():
    """The behaviour model: how it was trained, what it scores, and the most unusual hours it has seen."""
    try:
        m, _ = api("GET", "/model")
    except L.Refused:
        return
    ui.label("Behaviour model (AI)")
    if not m.get("available"):
        st.warning("The behaviour model is not available: " + (m.get("error") or "scikit-learn or app_data/features.parquet is missing")
                   + ". The rules still run.")
        return
    md, rule = m["model"], m.get("rule") or {}
    p = rule.get("params") or {}
    envs = m.get("environments") or {}
    st.markdown(f'<div class="lcard"><span class="meta">{ui.E(md.get("version", ""))} · {ui.E(md.get("kind", ""))} · rule AI-BEHAVIOUR '
                f'{"on" if rule.get("enabled") else "off"}</span><h3>Scores every hour of each person\'s activity on '
                f'{len(m["features"])} behaviour features</h3><p>Trained on {ui.E(md.get("trained_on", ""))} '
                f'({md.get("rows", 0):,} hours). Medium alert when an hour is rarer than 1 in {p.get("rarer_than", "–"):,} normal hours, '
                f'high from 1 in {p.get("high_rarer_than", "–"):,}. Learning from this environment: '
                f'<b>{"on" if m.get("learn_locally") else "off"}</b> (Settings).</p><div class="lgrid">'
                + "".join(f'<div><span>{ui.E({"live": "Live network", "historical": "LANL replay", "test": "Tests"}.get(k, k))}</span>'
                          f'{v["scored_hours"]:,} hours scored · {v["accounts"]} accounts · {v["active_hours"]:,} active hours</div>'
                          for k, v in envs.items())
                + f'<div><span>Waiting to be scored</span>{m.get("pending_hours", 0):,} hours</div></div></div>', unsafe_allow_html=True)
    with st.expander("The most unusual hours the model has scored"):
        env = st.radio("Origin", ["live", "historical"], horizontal=True, key="model_env",
                       format_func={"live": "Live network", "historical": "LANL replay"}.get)
        try:
            top, _ = api("GET", "/model/scores", params={"environment": env, "limit": 25})
        except L.Refused as e:
            st.error(str(e))
            top = []
        if top:
            ui.table(frame(top, {"Account": lambda r: r["account"], "Hour": lambda r: when(r["hour_start"], True),
                                 "Score": lambda r: r["score"], "Events": lambda r: r["events"],
                                 "Furthest from normal": lambda r: "; ".join(t["words"] for t in r.get("top") or []) or "–",
                                 "History ready": lambda r: "yes" if r.get("warm") else "warming up"}))
        else:
            ui.note("Nothing scored yet for this origin.")


# ------------------------------------------------------------------ users
def users_page():
    if not gate("users:manage", "Users", "Console accounts. Administrators manage users, sources, rules and settings; analysts work "
                "on alerts and incidents; viewers can look but not change anything."):
        return
    rows, _ = api("GET", "/users")
    ui.table(frame(rows, {"Username": lambda u: u["username"], "Name": lambda u: u.get("display_name") or "–", "Role": lambda u: u["role"],
                          "State": lambda u: "disabled" if u["disabled"] else "active",
                          "Last sign-in": lambda u: when(u.get("last_login"), True), "Created": lambda u: when(u.get("created_at"), True)}))
    c1, c2 = st.columns(2, gap="large")
    with c1:
        ui.label("Add a user")
        with st.form("add_user", border=True, clear_on_submit=True):
            un = st.text_input("Username", max_chars=32, help="Letters, digits, dot, dash, underscore.")
            dn = st.text_input("Name shown", max_chars=64)
            role = st.selectbox("Role", ["analyst", "viewer", "admin"])
            p1 = st.text_input("Password", type="password", max_chars=256, help="At least 10 characters, not containing the username.")
            p2 = st.text_input("Password again", type="password", max_chars=256)
            go = st.form_submit_button("Add user", type="primary")
        if go:
            if p1 != p2:
                st.error("The two passwords differ.")
            elif act("POST", "/users", f"{un.strip().lower()} added.", json={"username": un.strip(), "password": p1, "role": role,
                                                                             **({"display_name": dn.strip()} if dn.strip() else {})}):
                st.rerun()
    with c2:
        ui.label("Change a user")
        pick = st.selectbox("User", [u["username"] for u in rows], key="usr_pick")
        u = next(x for x in rows if x["username"] == pick)
        with st.form(f"chg_{pick}", border=True, clear_on_submit=True):
            role = st.selectbox("Role", ["admin", "analyst", "viewer"], index=["admin", "analyst", "viewer"].index(u["role"]))
            off = st.toggle("Disabled", value=u["disabled"])
            pw = st.text_input("New password (leave empty to keep)", type="password", max_chars=256)
            go2 = st.form_submit_button("Save", type="primary")
        if go2:
            body = {k: v for k, v in (("role", role), ("disabled", off)) if v != u[k]}
            if pw:
                body["password"] = pw
            if not body:
                st.info("Nothing changed.")
            elif act("PATCH", f"/users/{pick}", f"{pick} updated; their open sessions were ended.", json=body):
                st.rerun()
        ui.note("Changing a role, disabling an account or setting a password ends that person's sessions at once. The last active "
                "administrator cannot be removed.")


# ------------------------------------------------------------------ people and devices
KIND_NAME = {("account", "live-portal"): "intranet account", ("account", "live-windows"): "Windows account",
             "computer": "computer", "browser": "intranet browser"}


def _identity_links(rows: list[dict]) -> list[dict]:
    out = []
    for p in rows:
        for a in p["accounts"]:
            out.append({**a, "person": p, "kind": KIND_NAME[("account", a["source"])], "value": a["account"], "key": ("account", a["source"], a["account"])})
        for d in p["devices"]:
            out.append({**d, "person": p, "kind": KIND_NAME[d["kind"]], "key": (d["kind"], None, d["value"])})
    return out


def people_page():
    if not gate("identities:read", "People and devices", "Which accounts, computers and intranet browsers belong to one person. Only "
                "these verified links let LATERAL put intranet and Windows activity into one incident; a shared network address "
                "or two events close in time never do."):
        return
    rows, _ = api("GET", "/identities")
    links = _identity_links(rows)
    if links:
        ui.table(frame(links, {"Person": lambda l: f'{l["person"]["name"]} ({l["person"]["identity_id"]})', "Kind": lambda l: l["kind"],
                               "Account or device": lambda l: l["value"] + (f' · {l["label"]}' if l.get("label") else ""),
                               "How it was verified": lambda l: l["evidence"],
                               "Verified": lambda l: f'{l["verified_by"]}, {when(l["verified_at"], True)}',
                               "State": lambda l: "active" if l["active"] else f'removed by {l.get("removed_by")}: {l.get("removed_reason")}'}))
    else:
        ui.note("No people yet. Until an administrator adds them, every source's alerts stay in their own incidents.")
    empty = [p for p in rows if not p["accounts"] and not p["devices"]]
    if empty:
        ui.note("Added, with no links yet: " + ", ".join(ui.E(f'{p["name"]} ({p["identity_id"]})') for p in empty) + ".")
    if not can("identities:manage"):
        ui.note("Only administrators can add or remove links.")
        return
    people = {f'{p["name"]} ({p["identity_id"]})': p["identity_id"] for p in rows}
    c1, c2 = st.columns(2, gap="large")
    with c1:
        ui.label("Add a person")
        with st.form("idn_add", border=True, clear_on_submit=True):
            name = st.text_input("Name", max_chars=80)
            notes = st.text_input("Notes (optional)", max_chars=500)
            go = st.form_submit_button("Add person", type="primary")
        if go and act("POST", "/identities", "Person added.", json={"name": name.strip(), "notes": notes.strip()}):
            st.rerun()
        if people:
            ui.label("Link an account")
            with st.form("idn_acc", border=True, clear_on_submit=True):
                who = st.selectbox("Person", list(people), key="idn_acc_who")
                src = st.selectbox("Where the account is", ["live-portal", "live-windows"], format_func=SOURCE_NAME.get)
                acc = st.text_input("Account name", max_chars=100, help="As it appears in LATERAL's events (Event explorer).")
                why = st.text_input("How you verified it", max_chars=300, placeholder="Example: IT asset register; confirmed with the person")
                go = st.form_submit_button("Link account", type="primary")
            if go and act("POST", f"/identities/{people[who]}/accounts", "Account linked.",
                          json={"source": src, "account": acc.strip(), "evidence": why.strip()}):
                st.rerun()
    with c2:
        if people:
            ui.label("Register a device")
            with st.form("idn_dev", border=True, clear_on_submit=True):
                who = st.selectbox("Person", list(people), key="idn_dev_who")
                kind = st.selectbox("Device", ["computer", "browser"], format_func=lambda k: KIND_NAME[k])
                val = st.text_input("Computer name or browser reference", max_chars=100,
                                    help="A computer's name is under Settings, System, About. A browser's reference is the 16-character "
                                         "code on that browser's Profile page in the intranet.")
                label = st.text_input("Label (optional)", max_chars=80, placeholder="Example: work laptop")
                why = st.text_input("How you verified it", max_chars=300, key="idn_dev_why")
                go = st.form_submit_button("Register device", type="primary")
            if go and act("POST", f"/identities/{people[who]}/devices", "Device registered.",
                          json={"kind": kind, "value": val.strip(), "label": label.strip(), "evidence": why.strip()}):
                st.rerun()
        active = [l for l in links if l["active"]]
        if active:
            ui.label("Remove a link")
            with st.form("idn_rm", border=True, clear_on_submit=True):
                pick = st.selectbox("Link", range(len(active)), format_func=lambda i: f'{active[i]["person"]["name"]}: '
                                    f'{active[i]["kind"]} {active[i]["value"]}')
                why = st.text_input("Reason", max_chars=300, key="idn_rm_why")
                go = st.form_submit_button("Remove link")
            if go:
                l = active[pick]
                kind, source, value = l["key"]
                q = f"kind={kind}&value={value}" + (f"&source={source}" if source else "")
                if act("POST", f'/identities/{l["person"]["identity_id"]}/unlink?{q}', "Link removed; it stays on record.",
                       json={"reason": why.strip()}):
                    st.rerun()
        ui.note("A removed link is kept, marked removed, so incidents joined through it still show why. New activity is no "
                "longer joined through it.")


# ------------------------------------------------------------------ settings
def settings_page():
    if not gate("dashboard:read", "Settings", "Your own preferences are saved to your account and follow you to any browser. "
                "System settings apply to everyone and only administrators change them."):
        return
    p = prefs()
    left, right = st.columns(2, gap="large")
    with left:
        ui.label("Your preferences")
        with st.form("prefs", border=True):
            sound = st.toggle("Play a sound for new alerts", value=p["sound"],
                              help="A short two-tone sound. Browsers play it only after you have clicked somewhere on the page.")
            frm = st.selectbox("Sound for", list(SOUND_FROM), index=list(SOUND_FROM).index(p["sound_from"]), format_func=SOUND_FROM.get)
            pops = st.toggle("Show pop-up notifications", value=p["popups"], help="Small notes in the corner when a new alert arrives.")
            ref = st.select_slider("Refresh the live pages every", [5, 10, 30, 60], value=p["refresh_seconds"],
                                   format_func=lambda v: f"{v} s")
            go = st.form_submit_button("Save my preferences", type="primary")
        if go:
            body = {k: v for k, v in (("sound", sound), ("sound_from", frm), ("popups", pops), ("refresh_seconds", ref)) if v != p[k]}
            if not body:
                st.info("Nothing changed.")
            else:
                try:
                    st.session_state["live_prefs"], _ = api("PATCH", "/me/preferences", json=body)
                    st.session_state["live_flash"] = "Your preferences are saved."
                    st.rerun()
                except L.Refused as e:
                    st.error(str(e))
        if st.button("Play the alert sound now", help="To check the volume, and that this browser allows sound."):
            _play_beep()
        ui.label("How the console looks and works")
        with st.form("display", border=True):
            lay = st.selectbox("Lists and their details", list(LAYOUTS), index=list(LAYOUTS).index(p.get("layout", "stacked")),
                               format_func=LAYOUTS.get, help="Side by side suits a wide screen; one above the other suits a laptop.")
            rows_n = st.select_slider("Rows shown in evidence and list panels", list(PANEL_ROWS), value=p.get("panel_rows", 8),
                                      format_func=PANEL_ROWS.get, help="More rows make the panels taller; tables scroll beyond this.")
            dens = st.radio("Table density", ["comfortable", "compact"], index=0 if p.get("density") != "compact" else 1,
                            horizontal=True, format_func=str.capitalize)
            rng = st.selectbox("Default time range", list(TIME_RANGES), index=list(TIME_RANGES).index(p.get("time_range", 1440)),
                               format_func=TIME_RANGES.get)
            go2 = st.form_submit_button("Save display settings", type="primary")
        if go2:
            ch = {k: v for k, v in (("layout", lay), ("panel_rows", int(rows_n)), ("density", dens), ("time_range", int(rng))) if v != p.get(k)}
            if ch and save_prefs(**ch):
                st.session_state.pop("g_range", None)
                st.session_state["live_flash"] = "Saved."
                st.rerun()
            elif not ch:
                st.info("Nothing changed.")
        ui.label("Keyboard shortcuts")
        st.markdown('<div class="keys">' + "".join(f'<div><kbd>{ui.E(k)}</kbd><span>{ui.E(v)}</span></div>' for k, v in SHORTCUTS)
                    + '</div>', unsafe_allow_html=True)
    with right:
        ui.label("System settings")
        s, _ = api("GET", "/settings")
        with st.container(border=True):
            if can("settings:manage"):
                lvl = st.selectbox("Notify everyone from severity", SEV, index=SEV.index(s["notify_min_severity"]),
                                   help="Alerts below this level still appear in the alert centre but raise no notification, "
                                        "pop-up or sound.")
                if lvl != s["notify_min_severity"] and act("PATCH", "/settings", "Notification level saved.",
                                                           json={"notify_min_severity": lvl}):
                    st.rerun()
            else:
                st.markdown(f"Notifications from **{s['notify_min_severity']}** upward (an administrator sets this).")
            if can("settings:manage"):
                with st.form("budget", border=False):
                    per_hour = st.number_input("Routine warnings an hour (low and medium)", 1, 500, value=int(s.get("notify_routine_per_hour", 20)),
                                               help="Past this, low and medium warnings are grouped into one notification an hour. "
                                                    "High and critical ones are always shown, and every alert stays in the alert centre.")
                    accs = st.text_area("Important accounts, one per line", "\n".join(s.get("important_accounts") or []), height=80,
                                        help="Independent evidence about these accounts raises an incident one level.")
                    hosts = st.text_area("Important computers, one per line", "\n".join(s.get("important_hosts") or []), height=80)
                    save = st.form_submit_button("Save")
                if save:
                    body = {"notify_routine_per_hour": int(per_hour),
                            "important_accounts": [x.strip() for x in accs.splitlines() if x.strip()],
                            "important_hosts": [x.strip() for x in hosts.splitlines() if x.strip()]}
                    if act("PATCH", "/settings", "Saved.", json=body):
                        st.rerun()
            else:
                st.markdown(f"Routine warnings: at most **{s.get('notify_routine_per_hour', 20)}** an hour; more are grouped.")
            st.markdown(f'<div class="fnote">Set when LATERAL starts (in <code>operational\\.env</code>): events are kept '
                        f'{s["retention_days"]} days · console sessions last {s["session_hours"]} hours · '
                        f'{s["login_max_fails"]} wrong passwords lock that console account for {s.get("lock_minutes", 15)} minutes '
                        f'(the intranet: {s.get("portal_login_max_fails", 5)}); other accounts can still sign in.</div>', unsafe_allow_html=True)
            run = s.get("retention_last_run")
            st.markdown('<div class="fnote">Retention clean-up: ' + (
                f'last run {when(run["at"], True)}: {run["deleted"]:,} old events removed, {run["archived"]:,} evidence events '
                f'archived, {run["kept_for_open_incidents"]:,} kept for incidents still under investigation'
                if run else "not run yet (the worker runs it once an hour)") +
                f'. The evidence archive holds {s.get("evidence_archived", 0):,} events and is never cleaned up automatically.</div>'
                '<div style="height:10px"></div>', unsafe_allow_html=True)       # room above the box's bottom edge
        with st.container(border=True):
            on = bool(s.get("behaviour_learn_locally"))
            if can("settings:manage"):
                want = st.toggle("Let the behaviour model learn from this network", value=on,
                                 help="Off: the model uses only what it learned from LANL. On: once this network has 500 scored hours "
                                      "older than a day, a second model is trained on them every day and used here instead. The "
                                      "activity it learns from stays on this computer.")
                if want != on and act("PATCH", "/settings", "Saved.", json={"behaviour_learn_locally": want}):
                    st.rerun()
            else:
                st.markdown(f"The behaviour model learns from this network: **{'yes' if on else 'no'}** (an administrator sets this).")
        ui.note("Detection rules have their own page, and so do users and sources.")


# ------------------------------------------------------------------ system health
def health_page():
    if not gate("dashboard:read", "System health", "Is every part of LATERAL running, and what changed recently."):
        return
    h, _ = api("GET", "/health/details")
    m, _ = api("GET", "/metrics")
    workers = h.get("workers", [])
    alive = [w for w in workers if w.get("alive")]
    ui.kpis([{"label": "Database", "value": "up" if h["database"]["ok"] else "DOWN", "tone": None if h["database"]["ok"] else "amber"},
             {"label": "Detection workers running", "value": f"{len(alive)}<small> / {len(workers)}</small>",
              "tone": None if alive else "amber", "sub": "a worker counts as running if it reported in the last 30 s"},
             {"label": "Events waiting", "value": f"{h['database']['pending_events']}", "sub": "received, not yet checked"},
             {"label": "Events set aside", "value": f"{h['database']['failed_events']}", "sub": "failed 3 times; kept for a look",
              "tone": "amber" if h["database"]["failed_events"] else None},
             {"label": "Service version", "value": f"<small>{ui.E(h.get('api_version', '-'))}</small>", "sub": "operational beta"}])
    for x in live_problems(m):
        st.warning(x)

    def ms(v):
        return f"{v['median_ms'] / 1000:.1f} s (95% within {v['p95_ms'] / 1000:.1f} s, {v['count']} measured)" if v else "not measured yet"
    api_r = h.get("api_resources") or {}
    st.markdown('<div class="fnote">' + "<br>".join([
        f"<b>Delays</b>: event received to checked {ms(m.get('processing_latency'))}; to alert {ms(m.get('detection_latency') and {**m['detection_latency'], 'count': m['detection_latency']['alerts']})}; "
        f"to warning {ms(m.get('warning_latency'))}.",
        f"<b>Queue</b>: {h['queue']['pending']} waiting, {h['queue']['processing']} being checked, {h['queue']['failed']} set aside.",
        f"<b>Refused</b>: {m.get('events_rejected_total', 0)} events refused since the sources were added; "
        f"{m.get('refused_source_keys_24h', 0)} requests with a wrong or disabled source key in the last 24 hours.",
        f"<b>This API</b>: CPU {api_r.get('cpu_percent', '–')}%, memory {api_r.get('memory_mb', '–')} MB. "
        f"<b>Computer</b>: CPU {api_r.get('system_cpu_percent', '–')}%, memory {api_r.get('system_memory_percent', '–')}% in use."]) +
        '</div>', unsafe_allow_html=True)
    if workers:
        ui.label("Detection workers")
        ui.table(frame(workers, {"Worker": lambda w: w["worker_id"], "Computer": lambda w: w.get("host"), "Running": lambda w: "yes" if w.get("alive") else "NO",
                                 "Last report": lambda w: when(w.get("last_beat"), True), "Started": lambda w: when(w.get("started_at"), True),
                                 "Events processed": lambda w: w.get("processed_total", 0),
                                 "CPU": lambda w: "–" if w.get("cpu_percent") is None else f"{w['cpu_percent']:.0f}%",
                                 "Memory": lambda w: "–" if w.get("memory_mb") is None else f"{w['memory_mb']:.0f} MB"}))
    a, _ = api("GET", "/stats/alerting")
    t = a["totals"]
    ui.label("Warnings in the last 24 hours")
    st.markdown(f'<div class="fnote">{t["shown_urgent"]} urgent shown · {t["shown_routine"]} routine shown · {t["grouped_budget"]} grouped '
                f'by the budget ({a["routine_budget_per_hour"]} an hour; {a["routine_used_last_hour"]} used in the last hour) · '
                f'{t["repeated"]} repeats folded in · {t["below_minimum"]} below the notification level. {a["alerts_created"]} alerts '
                f'were raised in the same time; every one is in the alert centre.</div>', unsafe_allow_html=True)
    if can("incidents:read"):
        w, _ = api("GET", "/stats/workload")
        ui.label("Workload")
        st.markdown(f'<div class="fnote">{w["open_incidents"]} open incidents (' +
                    ", ".join(f"{k}: {v}" for k, v in sorted(w["open_by_person"].items())) + f") · {w['alerts_waiting']} alerts not yet "
                    f"acknowledged · median time to acknowledge (7 days): "
                    f"{'–' if w['median_minutes_to_acknowledge_7d'] is None else str(w['median_minutes_to_acknowledge_7d']) + ' min'}"
                    f" · oldest unassigned incident: {'none' if w['oldest_unassigned_hours'] is None else str(w['oldest_unassigned_hours']) + ' h'}"
                    f" · decisions this week: " + (", ".join(f"{k} {v}" for k, v in w["decisions_7d_by_person"].items()) or "none") +
                    "</div>", unsafe_allow_html=True)
    else:
        st.warning("No detection worker has ever reported. Start it with start.bat; until then events wait in the queue.")
    if can("audit:read"):
        ui.label("Audit log (newest 100)")
        rows, _ = api("GET", "/audit", params={"page_size": 100})
        ui.table(frame(rows, {"Time": lambda a: when(a["at"], True), "Who": lambda a: a["actor"], "Action": lambda a: a["action"],
                              "Target": lambda a: a.get("target") or "", "From": lambda a: a.get("ip") or "",
                              "Details": lambda a: ", ".join(f"{k}={v}" for k, v in (a.get("details") or {}).items())}), height=fit(len(rows), 10))


# ================================================================== 9 Dec 2026: the console's working tools
# Global search, time range, pause, saved views, columns and sorting, selection that survives live updates, copyable
# identifiers, a sanitised JSON viewer, breadcrumbs, keyboard shortcuts, consistent empty and disconnected states.
TIME_RANGES = {15: "Last 15 minutes", 60: "Last hour", 240: "Last 4 hours", 1440: "Last 24 hours", 10080: "Last 7 days",
               43200: "Last 30 days", 0: "Everything kept"}
LAYOUTS = {"stacked": "List above the details", "side-40": "Side by side, list 40%", "side-50": "Side by side, 50 / 50",
           "side-60": "Side by side, list 60%"}
PANEL_ROWS = {8: "8 rows", 15: "15 rows", 30: "30 rows"}
SECRETISH = re.compile(r"pass|secret|token|cookie|credential|api_?key|private|auth", re.I)


def save_prefs(**changes) -> bool:
    """Save some of the person's preferences to their account; the console keeps the answer."""
    a = auth()
    try:
        st.session_state["live_prefs"], _ = L.call("PATCH", "/me/preferences", a["token"], json=changes)
        return True
    except L.Refused as e:
        st.session_state["live_flash_error"] = str(e)
    except (L.Down, L.SignedOut):
        st.session_state["live_flash_error"] = "The live service did not answer; the change was not saved."
    st.session_state.setdefault("live_prefs", {}).update(changes)        # still used in this tab
    return False


def since() -> dict:
    """The global time range as API parameters."""
    m = prefs().get("time_range", 1440)
    return {"since_minutes": m} if m else {}


def range_note() -> str:
    return TIME_RANGES.get(prefs().get("time_range", 1440), "Last 24 hours").lower()


def paused() -> bool:
    """Paused for this sign-in only. It is deliberately not saved with the account: a console left paused and opened
    again the next day would sit frozen while new alerts arrived (9 Dec 2026)."""
    return not st.session_state.get("g_pause", True)


# ---- filters that survive a page change and a live redraw
def keep(page: str, field: str, default):
    """The key of a filter widget, seeded from what this person last chose on this page."""
    k = f"w_{page}_{field}"
    store = st.session_state.setdefault(f"f_{page}", {})
    if k not in st.session_state:
        st.session_state[k] = store.get(field, default)
    return k


def remember(page: str, fields) -> dict:
    vals = {f: st.session_state.get(f"w_{page}_{f}") for f in fields}
    st.session_state[f"f_{page}"] = vals
    return vals


def _apply_view(page: str, filters: dict):
    st.session_state[f"f_{page}"] = dict(filters)
    for k in [k for k in st.session_state if str(k).startswith(f"w_{page}_")]:
        del st.session_state[k]


def saved_views(page: str, current: dict, col):
    """Name and keep a set of filters; open it again later, from any browser (it is saved to the account)."""
    views = [v for v in prefs().get("saved_views", []) if v.get("page") == page]
    with col.popover("Saved views", icon=":material/bookmarks:", width="stretch"):
        if views:
            for v in views:
                c1, c2 = st.columns([0.78, 0.22])
                if c1.button(v["name"], key=f"sv_{page}_{v['name']}", width="stretch",
                             help=", ".join(f"{k}: {x}" for k, x in v["filters"].items() if x not in ("", None)) or "no filters"):
                    _apply_view(page, v["filters"])
                    st.rerun()
                if c2.button("", icon=":material/delete:", key=f"svd_{page}_{v['name']}", help=f"Forget the view {v['name']}"):
                    save_prefs(saved_views=[x for x in prefs().get("saved_views", []) if not (x["page"] == page and x["name"] == v["name"])])
                    st.rerun()
        else:
            st.caption("No saved views on this page yet.")
        name = st.text_input("Save the current filters as", max_chars=40, key=f"svn_{page}", placeholder="e.g. asha, high and up")
        if st.button("Save view", key=f"svs_{page}", type="primary", disabled=not name.strip()):
            others = [x for x in prefs().get("saved_views", []) if not (x["page"] == page and x["name"].lower() == name.strip().lower())]
            clean_f = {k: v for k, v in current.items() if isinstance(v, (str, int, bool)) and v is not None}
            if save_prefs(saved_views=others + [{"name": name.strip(), "page": page, "filters": clean_f}]):
                st.session_state["live_flash"] = f"Saved the view “{name.strip()}”."
            st.rerun()


# ---- tables: chosen columns, chosen order, selection that follows the item, not the row number
def table_view(page: str, df: pd.DataFrame, ids: list, col, hidden=(), raw=None):
    """Columns and sorting chosen by the person (kept for the session). Returns the table and its ids in the shown order.
    raw gives the true values behind columns whose text does not sort correctly: times shown as "09 Dec 12:48" (no year)
    and severities, which must sort by rank, not alphabetically."""
    raw = raw or {}
    allc = list(df.columns)
    # Each widget gets its value passed in directly. Seeding a widget through session state does not survive inside a
    # closed popover: Streamlit 1.67 then shows it empty after the next rerun while still using the old value.
    tv = st.session_state.setdefault(f"tv_{page}", {"cols": [c for c in allc if c not in hidden], "sort": "", "desc": True})

    def note(field):
        return lambda: tv.__setitem__(field, st.session_state[f"tv_{page}_{field}"])
    with col.popover("Columns", icon=":material/view_column:", width="stretch"):
        st.multiselect("Show these columns", allc, default=[c for c in tv["cols"] if c in allc], key=f"tv_{page}_cols",
                       on_change=note("cols"))
        st.selectbox("Sort by", ["", *allc], index=([""] + allc).index(tv["sort"]) if tv["sort"] in allc else 0,
                     key=f"tv_{page}_sort", on_change=note("sort"), format_func=lambda c: c or "LATERAL's order (newest first)")
        st.toggle("Descending", value=tv["desc"], key=f"tv_{page}_desc", on_change=note("desc"))
        st.caption("You can also click a column heading in the table to sort it for a moment.")
    cols = [c for c in tv["cols"] if c in allc] or allc
    order = list(range(len(df)))
    sc = tv["sort"]
    if sc in allc:
        vals = raw.get(sc) or list(df[sc])

        def k(i):                                  # numbers before text, nothing last; never compares a number with text
            v = vals[i]
            if v is None or v == "–":
                return (2, "")
            return (0, v, "") if isinstance(v, (int, float)) else (1, str(v).lower())
        order = sorted(order, key=k, reverse=bool(tv["desc"]))
    return df.iloc[order][cols].reset_index(drop=True), [ids[i] for i in order]


def pick(page: str, df: pd.DataFrame, ids: list, height: int) -> str:
    """Show the table and return the chosen item's id. The choice is remembered by id, so a new alert arriving at the top
    (and moving every row down) never swaps the details under the person's eyes."""
    sig = abs(hash(tuple(ids))) % 10**9
    ev = st.dataframe(df, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                      key=f"tbl_{page}_{sig}", height=height, row_height=row_h())
    if ev.selection.rows:
        st.session_state[f"sel_{page}"] = ids[ev.selection.rows[0]]
    chosen = st.session_state.get(f"sel_{page}")
    return chosen if chosen in ids else ids[0]


def row_h() -> int:
    return 28 if prefs().get("density") == "compact" else 35


def rows_cap(default: int) -> int:
    return int(prefs().get("panel_rows", default) or default)


def split():
    """The list and its details: one above the other, or side by side, as the person chose in Settings."""
    lay = prefs().get("layout", "stacked")
    if lay == "stacked":
        return st.container(), st.container()
    left = {"side-40": 0.4, "side-50": 0.5, "side-60": 0.6}.get(lay, 0.5)
    a, b = st.container(key="lsplit").columns([left, 1 - left], gap="medium")   # stacks on narrow screens (styles)
    return a, b


# ---- identifiers to copy, and the evidence as JSON with anything secret-looking blanked
def copy_block(pairs: list[tuple[str, str]]):
    """Each identifier on its own line, with the copy button Streamlit gives code blocks."""
    with st.expander("Copy identifiers", icon=":material/content_copy:"):
        for name, value in pairs:
            if value:
                st.caption(name)
                st.code(str(value), language=None)


def sanitize(obj, depth: int = 0):
    """For display only: blank fields whose names look secret, shorten very long text, drop database ids."""
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        return {k: ("•••• (hidden)" if SECRETISH.search(str(k)) and k not in ("auth_package",) else sanitize(v, depth + 1))
                for k, v in obj.items() if k != "_id"}
    if isinstance(obj, list):
        return [sanitize(v, depth + 1) for v in obj[:200]] + ([f"… {len(obj) - 200} more"] if len(obj) > 200 else [])
    if isinstance(obj, str) and len(obj) > 400:
        return obj[:400] + f"… ({len(obj) - 400} more characters)"
    return obj


def json_view(title: str, obj):
    with st.expander(title, icon=":material/data_object:"):
        st.json(sanitize(obj), expanded=1)
        st.caption("Fields whose names look like passwords, tokens, cookies or keys are hidden here; the API blanks them on arrival too.")


# ---- states
def empty(title: str, hint: str = ""):
    st.markdown(f'<div class="empty"><div class="ico">{EMPTY_SVG}</div><div><b>{ui.E(title)}</b>'
                + (f'<span>{hint}</span>' if hint else "") + '</div></div>', unsafe_allow_html=True)


EMPTY_SVG = ('<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
             'aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/><path d="M8 11h6"/></svg>')


def crumbs(title: str, extra: str = ""):
    """Where you are: Live › page › item. The links move without reloading, so the session is kept."""
    with st.container(key="crumbrow", horizontal=True, gap="small", vertical_alignment="center"):
        if title != "Live dashboard" and "live" in PAGEREF:
            st.page_link(PAGEREF["live"], label="Live", icon=":material/sensors:", width="content")
        else:
            st.markdown('<span class="crumbtxt">LIVE</span>', unsafe_allow_html=True, width="content")
        st.markdown(f'<span class="crumbtxt">›&nbsp; <b>{ui.E(title)}</b>' + (f' &nbsp;›&nbsp; {ui.E(extra)}' if extra else "")
                    + '</span>', unsafe_allow_html=True, width="content")


PAGEREF = {}       # set by streamlit_app: "live" → the dashboard's st.Page


SHORTCUTS = [("/", "Search"), ("g then d", "Live dashboard"), ("g then a", "Alert centre"), ("g then i", "Live incidents"),
             ("g then e", "Event explorer"), ("g then n", "Notifications"), ("g then s", "Search page"),
             ("g then r", "Getting started"), ("g then t", "Settings"), ("g then h", "System health"),
             ("p", "Pause or resume live updates"),
             ("[", "Hide or show the sidebar"), ("Esc", "Leave a text box")]

_KEYS_JS = """<script>
(function(){
 const d = window.parent.document;
 if (d.__lateralKeys) return; d.__lateralKeys = true;
 const go = {d:'Live dashboard', a:'Alert centre', i:'Live incidents', e:'Event explorer', n:'Notifications', s:'Search',
             r:'Getting started', t:'Settings', h:'System health'};
 let g = false, gt = null;
 function link(text){ return [...d.querySelectorAll('section[data-testid="stSidebar"] a')]
   .find(a => a.innerText.trim().split('\\n').pop().trim() === text || a.innerText.trim().endsWith(text)); }
 d.addEventListener('keydown', function(e){
  const t = e.target, typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
  if (e.key === 'Escape' && typing) { t.blur(); return; }
  if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === '/') { const s = d.querySelector('input[aria-label="Search LATERAL"]'); if (s) { e.preventDefault(); s.focus(); } return; }
  if (e.key === '[') { const b = d.querySelector('[data-testid="stSidebarCollapseButton"] button, [data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"] button');
                       if (b) { e.preventDefault(); b.click(); } return; }
  if (e.key === 'p') { const p = d.querySelector('[class*="st-key-g_pause"] input'); if (p) { e.preventDefault(); p.click(); } return; }
  if (e.key === 'g') { g = true; clearTimeout(gt); gt = setTimeout(() => g = false, 1500); return; }
  if (g && go[e.key]) { g = false; const a = link(go[e.key]); if (a) { e.preventDefault(); a.click(); } }
 }, true);
})();
</script>"""


def shortcuts():
    with st.container(key="kbdjs"):                    # hidden by CSS; the script inside only listens for the keys
        st.iframe(_KEYS_JS, height=1, alt="Keyboard shortcuts")


# ---- the sidebar's tools: search, time range, pause
def _search_go():
    q = (st.session_state.get("g_search") or "").strip()
    if len(q) >= 2:
        st.session_state["g_query"] = q
        st.session_state["g_search_go"] = True
    # Empty the box once the query is handed to the search page. The page switch that follows ends Streamlit's run
    # before it records the box's value, so a box still holding the text looked changed again at the next click and
    # sent the person back to Search, swallowing that click (found 9 Dec 2026: result buttons needed two clicks).
    st.session_state["g_search"] = ""


def _range_changed():
    save_prefs(time_range=int(st.session_state["g_range"]))


def sidebar_tools():
    st.text_input("Search LATERAL", key="g_search", placeholder="Search accounts, incidents, alerts…   /",
                  label_visibility="collapsed", on_change=_search_go, max_chars=64)
    if st.session_state.pop("g_search_go", False) and "search" in pages:
        st.switch_page(pages["search"])
    c1, c2 = st.container(), st.container()
    if "g_range" not in st.session_state:
        st.session_state["g_range"] = prefs().get("time_range", 1440)
    c1.selectbox("Time range", list(TIME_RANGES), key="g_range", format_func=TIME_RANGES.get, label_visibility="collapsed",
                 on_change=_range_changed, help="Applies to the alert centre, incidents, the event explorer and search.")
    if "g_pause" not in st.session_state:
        st.session_state["g_pause"] = True             # every sign-in starts live
    c2.toggle("Live updates", key="g_pause",
              help="On: pages redraw as soon as something new happens. Off: everything stays still until you turn it back on (key: p).")
    shortcuts()


# ---- search page
def search_page():
    if not gate("dashboard:read", "Search", "One box for accounts, computers, incidents, alerts and sources. Press / anywhere to "
                "start typing; the time range in the sidebar does not limit search."):
        return
    q = st.text_input("Search for", value=st.session_state.get("g_query", ""), max_chars=64, key="search_box",
                      placeholder="an account (asha), a computer (LAPTOP-…), an incident (INC-0024), a rule (AUTH-FAIL-BURST)")
    q = q.strip()
    if len(q) < 2:
        empty("Type at least two characters.", "Search matches the text anywhere in names, titles and identifiers, ignoring case.")
        return
    st.session_state["g_query"] = q
    with st.spinner("Searching…"):
        r, _ = api("GET", "/search", params={"q": q})
    total = sum(len(v) for v in r.values())
    if not total:
        empty(f"Nothing matches “{q}”.", "Check the spelling, or search part of the name. Accounts and computers are found in the "
              "last 30 days of events.")
        return
    ui.note(f"{total} match{'es' if total != 1 else ''} for <b>{ui.E(q)}</b>.")
    if r.get("incidents"):
        ui.label(f"Incidents ({len(r['incidents'])})")
        for i in r["incidents"]:
            c1, c2 = st.columns([0.82, 0.18], vertical_alignment="center")
            c1.markdown(f'<div class="srow">{sev_html(i["severity"])} <b>{ui.E(i["incident_id"])}</b> {ui.E(i["title"])} '
                        f'<em>{ui.E(STATUS.get(i["status"], i["status"]))} · {when(i.get("last_seen"), True)}</em></div>', unsafe_allow_html=True)
            if c2.button("Open", key=f"so_i_{i['incident_id']}", width="stretch"):
                st.session_state["live_incident"] = i["incident_id"]
                st.session_state["sel_incidents"] = i["incident_id"]
                st.session_state["f_incidents"] = {"scope": "all", "minsev": "informational"}
                st.switch_page(pages["incidents"])
    if r.get("alerts"):
        ui.label(f"Alerts ({len(r['alerts'])})")
        for a in r["alerts"]:
            c1, c2 = st.columns([0.82, 0.18], vertical_alignment="center")
            c1.markdown(f'<div class="srow">{sev_html(a["severity"])} <b>{ui.E(a["title"])}</b>: {ui.E(a["entity"])} '
                        f'<em>{ui.E(a["rule_id"])} · {ui.E(a["alert_id"])} · {when(a.get("last_seen"), True)}</em></div>', unsafe_allow_html=True)
            if c2.button("Open", key=f"so_a_{a['alert_id']}", width="stretch"):
                st.session_state["sel_alerts"] = a["alert_id"]
                st.session_state["f_alerts"] = {"status": "all", "minsev": "informational", "entity": a["entity"], "prov": ""}
                st.switch_page(pages["alerts"])
    for kind, field, label in (("accounts", "acc", "Accounts"), ("computers", "host", "Computers")):
        if r.get(kind):
            ui.label(f"{label} ({len(r[kind])})")
            cols = st.columns(4)
            for n, name in enumerate(r[kind]):
                if cols[n % 4].button(name, key=f"so_{kind}_{name}", icon=":material/person:" if kind == "accounts" else ":material/computer:",
                                      width="stretch", help=f"Open the event explorer for {name}"):
                    st.session_state["f_events"] = {"acc": name if kind == "accounts" else "", "host": name if kind == "computers" else "",
                                                    "etype": "", "prov": ""}
                    st.session_state.pop("ev_chart", None)
                    st.switch_page(pages["events"])
    if r.get("sources"):
        ui.label(f"Sources ({len(r['sources'])})")
        ui.table(frame(r["sources"], {"Source": lambda s: s["source_id"], "Name": lambda s: s.get("name") or "–",
                                      "Kind": lambda s: s.get("kind"), "Computer": lambda s: s.get("host") or "–"}))


# ---- getting started: the set-up checklist and the guided demonstration
DEMO_STEPS = [
    ("Normal visit", "On the intranet, sign in as an employee (asha), open two documents, download one, sign out.", "visit"),
    ("Password guessing", "Sign in as vikram with a wrong password 5 times. The account locks; a warning appears.", "AUTH-FAIL-BURST"),
    ("Refused document", "As asha, open a document of another department (Salary bands).", "ACCESS-DENIED"),
    ("Guessing that succeeds", "As asha: 3 wrong passwords, then the right one; download 8 documents quickly.", "critical"),
    ("Investigate", "Open the incident: Candidate sequence, Relationships, Why together, Timeline.", None),
    ("Decide", "As an analyst: acknowledge, assign, add a note, set a decision with a reason, prepare the PDF.", "decided"),
    ("Viewer", "Sign in as a viewer: everything can be read, nothing can be changed.", None),
    ("Console closed", "Close the console, repeat step 2, open it again: the alert was raised without it.", None),
    ("Windows", "With the collector running, type the Windows password wrong a few times, then right.", "windows"),
    ("One person", "On People and devices, link a person's intranet and Windows accounts; repeat steps 2 and 9.", "cross"),
]


def start_page():
    if not gate("dashboard:read", "Getting started", "What LATERAL needs before a demonstration, checked live, and the demonstration "
                "itself, step by step. Each step ticks itself when LATERAL sees it happen."):
        return
    first = not prefs().get("onboarded")
    if first:                                       # shown by itself once; after that it waits under Help in the menu
        save_prefs(onboarded=True)
        st.session_state.pop("live_flash_error", None)
    note_col, act_col = st.columns([0.6, 0.4], vertical_alignment="center")
    with note_col:
        if first:
            ui.note("This page opens by itself only the first time you sign in. Close it when you are ready; it stays in the "
                    "menu under <b>Help</b>.")
    with act_col, st.container(key="start_actions", horizontal=True, horizontal_alignment="right", gap="small"):
        if st.button("Take the dashboard tour", icon=":material/tour:", key="start_tour",
                     help="A short walk through each part of the live dashboard."):
            st.session_state["live_tour_again"] = True
            st.switch_page(PAGEREF["live"])
        if st.button("Close", icon=":material/close:", key="start_close", type="primary",
                     help="Go to the live dashboard. This page stays in the menu under Help."):
            st.switch_page(PAGEREF["live"])
    with st.spinner("Checking LATERAL…"):
        m, _ = api("GET", "/metrics")
    ui.label("Set-up")
    srcs = {s["kind"]: s for s in m.get("sources_state", [])}
    checks = [("The live service answers", True, "Started with start.bat."),
              ("The detection worker runs", m["worker_alive"], "start.bat starts it; System health shows its last beat."),
              ("The Corvane intranet is connected", bool(srcs.get("portal", {}).get("online")),
               "start.bat starts it on port 5000; LAN_GUIDE.md explains the phone set-up."),
              ("The Windows collector is connected", bool(srcs.get("windows", {}).get("online")),
               "Right-click operational\\start_collector.bat, Run as administrator (optional for steps 1 to 8)."),
              ("Sound for new alerts is on", bool(prefs().get("sound")), "Settings, then press “Play the alert sound now” once.")]
    if can("users:manage"):
        users, _ = api("GET", "/users")
        roles = {u["role"] for u in users if not u.get("disabled")}
        checks.append(("An analyst and a viewer account exist", {"analyst", "viewer"} <= roles, "Users page (administrators)."))
    done = sum(1 for _, ok_, _ in checks if ok_)
    st.markdown('<div class="checks">' + "".join(
        f'<div class="ck{" ok" if ok_ else ""}"><i>{"✓" if ok_ else "!"}</i><div><b>{ui.E(t)}</b><span>{ui.E(h)}</span></div></div>'
        for t, ok_, h in checks) + '</div>', unsafe_allow_html=True)
    ui.note(f"{done} of {len(checks)} ready.")
    ui.label("Guided demonstration")
    start = st.session_state.get("demo_start")
    c1 = c2 = st.container(horizontal=True)
    if c1.button("Start a demonstration now" if not start else "Start again", type="primary", width="content",
                 help="From now on, the steps below tick themselves when LATERAL sees them happen."):
        st.session_state["demo_start"] = dt.datetime.now(dt.timezone.utc).isoformat()
        st.session_state["demo_manual"] = set()
        st.rerun()
    if start and c2.button("Stop", width="content"):
        st.session_state.pop("demo_start", None)
        st.rerun()
    if not start:
        empty("No demonstration running.", "Press Start: the ten steps below then tick themselves as you go. The full script, "
              "with what to say, is in LIVE_DEMO_GUIDE.md.")
    seen = _demo_seen(start) if start else {}
    manual = st.session_state.setdefault("demo_manual", set())
    ticks = 0
    for n, (name, what, probe) in enumerate(DEMO_STEPS, 1):
        auto = bool(probe and seen.get(probe))
        c1, c2 = st.columns([0.86, 0.14], vertical_alignment="center") if start else (st.container(), None)
        ok_ = auto or n in manual
        ticks += ok_
        c1.markdown(f'<div class="ck step{" ok" if ok_ else ""}"><i>{"✓" if ok_ else n}</i><div><b>{ui.E(name)}</b>'
                    f'<span>{ui.E(what)}{" · seen by LATERAL" if auto else (" · ticked by hand" if n in manual else "")}</span></div></div>',
                    unsafe_allow_html=True)
        if start and not auto and probe is None:
            if c2.button("Done" if n not in manual else "Undo", key=f"demo_{n}", width="stretch"):
                (manual.discard if n in manual else manual.add)(n)
                st.rerun()
    if start:
        st.progress(ticks / len(DEMO_STEPS), text=f"{ticks} of {len(DEMO_STEPS)} steps")


def _demo_seen(start_iso: str) -> dict:
    mins = max(1, math.ceil((dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(start_iso)).total_seconds() / 60))
    alerts, _ = api("GET", "/alerts", params={"page_size": 200, "since_minutes": mins, "min_severity": "informational"})
    incs, _ = api("GET", "/incidents", params={"page_size": 200, "since_minutes": mins})
    start = pd.Timestamp(start_iso)

    def utc(x):                                    # the API writes UTC with or without a trailing Z
        t = pd.Timestamp(x)
        return t.tz_localize("UTC") if t.tzinfo is None else t.tz_convert("UTC")
    # activity since the start, not creation: a rehearsal's alert that is still open is extended by the demonstration's
    # events rather than replaced, and that must tick the step too
    fresh_a = [a for a in alerts if utc(a["last_seen"]) >= start] if alerts else []
    rules = {a["rule_id"] for a in fresh_a}
    seen = {r: True for r in rules}
    try:
        evs, meta = api("GET", "/events", params={"provenance": "live-portal", "since_minutes": mins, "page_size": 1})
        seen["visit"] = meta.get("total", 0) > 0
    except L.Refused:
        seen["visit"] = False
    # step 4 is exactly its two activities seen after the start; an older critical incident for the same account,
    # extended by step 3, must not tick it early
    seen["critical"] = {"AUTH-SUCCESS-AFTER-FAIL", "DOWNLOAD-BURST"} <= rules
    seen["decided"] = any(i["status"] in DECISIONS for i in incs)
    seen["windows"] = any(a["provenance"] == "live-windows" and a["rule_id"].startswith("AUTH") for a in fresh_a)
    seen["cross"] = any(i.get("cross_source") for i in incs)
    return seen
