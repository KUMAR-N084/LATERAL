"""Web application: multisource anomaly ranking and candidate attack path reconstruction on LANL Cyber1 (research prototype).

Run locally:   streamlit run streamlit_app.py
Light version for printed screenshots: see the comment at the top of .streamlit/config.toml.
"""
import datetime as _dt
import html
import io
import math
import os
import re
import time as _time

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from types import SimpleNamespace

from app import core

try:
    from app import live          # the live part (Operational edition); the Academic edition has no live pages
except ImportError:
    live = None

st.set_page_config(page_title="Lateral · Attack Console", page_icon="◆", layout="wide")

HAVE_DATA = (core.DATA / "features.parquet").exists()   # the code zip carries no data tables; the live pages work without them


def no_data():
    st.error(f"No feature table in {core.DATA}. This copy of the code has no data: unpack "
             "MCA_Project_Demo_with_app_data.zip instead, or build app_data from the raw logs with "
             "python scripts/export_app_data.py --data-dir <folder with the raw files>.")

PRINT = os.environ.get("CONSOLE_THEME") == "print"

# ------------------------------------------------------------------ palette (dark console; light variant for print)
C = (dict(bg="#F4F6F9", panel="#FFFFFF", panel2="#EEF2F7", line="#D3DAE3", line2="#C3CCD8", text="#13202F", text2="#3D4C5E",
          muted="#5A6878", amber="#B86E0B", amber_bg="#FDF1DE", teal="#1D7F74", teal_bg="#E2F3F0", blue="#2F5E9E", blue_soft="#9DB4D6",
          attack_row="#FFF6E8", nav="#0D1626", chart_base="#D9E0E8")
     if PRINT else
     dict(bg="#101318", panel="#1B2028", panel2="#232A34", line="#2A313C", line2="#353E4B", text="#E6EAF0", text2="#C5CDD8",
          muted="#939DAB", amber="#E3A33F", amber_bg="#3A2A10", teal="#4CB782", teal_bg="#16291F", blue="#5B91D8", blue_soft="#3D5A80",
          attack_row="#241C10", nav="#151920", chart_base="#353E4B"))
MONO = "'IBM Plex Mono', ui-monospace, monospace"


# ------------------------------------------------------------------ cached loaders
@st.cache_resource(show_spinner="Loading the feature table ...")
def data():
    return core.load_features()


@st.cache_resource(show_spinner="Training the Isolation Forests on days 0 to 7 ...", max_entries=2)
def model(seed: int):
    return core.train(data(), seed)


@st.cache_resource(show_spinner="Building a behaviour profile for every user ...")
def profiles():
    return core.profiles(data())


@st.cache_resource(show_spinner="Loading the logins between computers ...")
def edges():
    return core.load_edges()


# ------------------------------------------------------------------ small building blocks
E = html.escape
METHODS = {"forest": "Isolation Forest", "rule": "New-host rule"}
SHORT = {"share of connections to unseen destinations": "Unseen destinations", "share of connections to rare destinations": "Rare destinations",
         "rare names looked up": "Rare DNS names", "distinct names looked up": "DNS names", "lookups from the busiest computer": "DNS from one host",
         "DNS lookups": "DNS lookups", "failed logins": "Failed logins", "share of failed logins": "Failed-login share", "rare programs": "Rare programs",
         "programs new to the user": "New programs", "programs started": "Programs started", "distinct programs": "Distinct programs",
         "destination computers new to the user": "New destinations", "destination computers": "Destinations", "source computers": "Source computers",
         "logins": "Logins", "logins at unusual hours": "Off-hours logins", "share of network logons": "Network logons",
         "variety of logon types": "Logon types", "computers with program starts": "Program hosts", "network connections": "Connections",
         "connection destinations": "Connection targets", "destination ports": "Ports", "bytes sent": "Bytes", "packets sent": "Packets",
         "bytes per connection": "Bytes per connection"}
_REASON = re.compile(r"^(.*?)\s+(-?[\d.,e+-]+)\s+\(([+-][\d,.]+)\s*sd\)$")


def reason_parts(text: str):
    """'failed logins 89 (+11 sd); ...' -> [(label, value, sd), ...]"""
    out = []
    for piece in str(text).split("; "):
        m = _REASON.match(piece.strip())
        if m:
            out.append((m.group(1), m.group(2), m.group(3)))
        elif piece.strip():
            out.append((piece.strip(), "", ""))
    return out


def reason_chips(text: str) -> list:
    return [f"{SHORT.get(l, l[:1].upper() + l[1:])} {sd}σ".strip() if sd else SHORT.get(l, l) for l, _, sd in reason_parts(text)]


def top_of(method):
    return core.ceiling(model(SEED)[1]) if method == "forest" else None


def tip(text: str) -> str:
    return f'<span class="tip" tabindex="0" aria-label="{E(text)}" data-tip="{E(text)}">i</span>'


def head(section: str, title: str, sub: str = ""):
    st.markdown(f'<div class="crumb">{E(section)} <span>/</span> <b>{E(title)}</b></div><h1 class="ptitle">{E(title)}</h1>'
                + (f'<p class="psub">{sub}</p>' if sub else ""), unsafe_allow_html=True)


def kpis(items):
    """items: dicts with label, value, and optional sub, tip, tone (amber/teal), bar (0..1)."""
    cells = []
    for it in items:
        tone = {"amber": f"color:{C['amber']}", "teal": f"color:{C['teal']}"}.get(it.get("tone"), "")
        bar = (f'<div class="kbar"><div style="width:{max(1.5, 100 * it["bar"]):.1f}%"></div></div>' if it.get("bar") is not None else "")
        cells.append(f'<div class="kpi"><div class="klab"><span>{E(it["label"])}</span>{tip(it["tip"]) if it.get("tip") else ""}</div>'
                     f'<div class="kval" style="{tone}">{it["value"]}</div>{bar}'
                     f'{"<div class=ksub>" + E(it["sub"]) + "</div>" if it.get("sub") else ""}</div>')
    st.markdown(f'<div class="kgrid" style="grid-template-columns:repeat({len(items)},minmax(0,1fr))">{"".join(cells)}</div>', unsafe_allow_html=True)


def label(text: str, extra: str = ""):
    st.markdown(f'<div class="slabel">{E(text)}{extra}</div>', unsafe_allow_html=True)


def table(df, **kw):
    return st.dataframe(df, hide_index=True, width="stretch", **kw)


def badges(df):
    """Colour the BOTH / ATTACK / Attack markers like badges; the values stay plain text for export and tests."""
    cols = [c for c in df.columns if not pd.api.types.is_numeric_dtype(df[c]) and df[c].astype(str).isin(["BOTH", "ATTACK", "Attack"]).any()]
    if not cols:
        return df
    def f(v):
        if v == "BOTH":
            return f"color:{C['teal']};font-weight:600"
        if v in ("ATTACK", "Attack"):
            return f"color:{C['amber']};font-weight:600"
        return ""
    return df.style.map(f, subset=cols)


def download(df, name, label_="Export CSV", **kw):
    st.download_button(label_, core.csv_bytes(df), file_name=name, mime="text/csv", **kw)


def note(text: str):
    st.markdown(f'<div class="fnote">{text}</div>', unsafe_allow_html=True)


def filter_bar(key: str):
    return st.container(key=f"fb_{key}")


# ------------------------------------------------------------------ look
MARK = """<svg viewBox="0 0 34 34" width="34" height="34" aria-hidden="true"><g stroke="#3A4350" stroke-width="1.4"><line x1="5" y1="8" x2="15" y2="5"/>
<line x1="15" y1="5" x2="28" y2="9"/><line x1="5" y1="8" x2="9" y2="19"/><line x1="9" y1="19" x2="20" y2="17"/><line x1="20" y1="17" x2="29" y2="25"/>
<line x1="9" y1="19" x2="7" y2="29"/></g><polyline points="5,8 9,19 20,17 17,28 29,25" fill="none" stroke="#E3A33F" stroke-width="2.2" stroke-linecap="round"
stroke-linejoin="round"/><g fill="#7F8998"><circle cx="15" cy="5" r="1.8"/><circle cx="28" cy="9" r="1.8"/><circle cx="7" cy="29" r="1.8"/></g>
<g fill="#E3A33F"><circle cx="5" cy="8" r="2.4"/><circle cx="20" cy="17" r="2"/><circle cx="29" cy="25" r="2.4"/></g></svg>"""

CSS = """<style>
:root { --bg:%(bg)s; --panel:%(panel)s; --panel2:%(panel2)s; --line:%(line)s; --line2:%(line2)s; --text:%(text)s; --text2:%(text2)s;
  --muted:%(muted)s; --amber:%(amber)s; --amber-bg:%(amber_bg)s; --teal:%(teal)s; --teal-bg:%(teal_bg)s; --blue:%(blue)s; --mono:%(mono)s; }
[data-testid="stMainBlockContainer"] { max-width: 1400px; padding-top: 1.6rem; padding-bottom: 3rem; }
header[data-testid="stHeader"] { background: transparent; }
/* page head */
.crumb { font-size: 0.8rem; color: var(--muted); letter-spacing: 0.02em; }
.crumb span { margin: 0 6px; opacity: .6; } .crumb b { color: var(--text2); font-weight: 600; }
h1.ptitle { font-size: 1.9rem; font-weight: 600; margin: 4px 0 2px 0; padding: 0; letter-spacing: -0.01em; color: var(--text); }
.psub { color: var(--muted); font-size: 0.95rem; margin: 0 0 14px 0; }
.slabel { font-family: var(--mono); font-size: 0.72rem; letter-spacing: 0.12em; color: var(--muted); text-transform: uppercase; margin: 18px 0 8px 0;
  display: flex; align-items: center; gap: 8px; }
.slabel .tip { text-transform: none; letter-spacing: 0; }
.fnote { color: var(--muted); font-size: 0.82rem; margin: 6px 0 0 0; line-height: 1.5; }
.fnote.keyline { margin: 0 0 8px 0; } .fnote.keyline .badge { margin-right: 4px; }
/* filter bars */
[class*="st-key-fb_"] { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 14px 4px 14px; margin-bottom: 14px; }
[class*="st-key-fb_"] [data-testid="stWidgetLabel"] p { font-family: var(--mono); font-size: 0.7rem !important; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
[class*="st-key-fb_"] .stCheckbox label p, [class*="st-key-fb_"] [data-testid="stCheckbox"] label p { font-family: 'IBM Plex Sans', sans-serif !important;
  font-size: 0.86rem !important; letter-spacing: 0; text-transform: none; color: var(--text2); }
/* KPI cards */
.kgrid { display: grid; gap: 12px; margin: 2px 0 14px 0; }
.kpi { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 13px 16px 12px; display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.klab { display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 0.78rem; color: var(--text2); opacity: .9; }
.kval { font-family: var(--mono); font-size: 1.75rem; font-weight: 600; color: var(--text); line-height: 1.15; font-variant-numeric: tabular-nums; }
.kval small { font-size: 1.05rem; color: var(--muted); font-weight: 500; }
.ksub { font-size: 0.76rem; color: var(--muted); }
.kbar { height: 4px; background: var(--line); border-radius: 2px; } .kbar div { height: 4px; background: var(--amber); border-radius: 2px; }
@media (max-width: 900px) { .kgrid { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; } }
/* tooltips */
.tip { position: relative; display: inline-flex; align-items: center; justify-content: center; width: 17px; height: 17px; border-radius: 50%;
  border: 1px solid var(--line2); color: var(--muted); font-size: 10.5px; font-family: var(--mono); cursor: help; flex-shrink: 0; font-style: normal; }
.tip:hover, .tip:focus { color: var(--amber); border-color: var(--amber); outline: none; }
.tip::after { content: attr(data-tip); position: absolute; right: -6px; top: 24px; width: 250px; background: var(--panel2); color: var(--text);
  border: 1px solid var(--line2); border-radius: 8px; padding: 9px 11px; font: 400 12.5px/1.45 'IBM Plex Sans', sans-serif; letter-spacing: 0; text-transform: none;
  box-shadow: 0 10px 28px rgba(0,0,0,.35); opacity: 0; pointer-events: none; transform: translateY(-4px); transition: opacity .15s, transform .15s; z-index: 50; text-align: left; }
.tip:hover::after, .tip:focus::after { opacity: 1; transform: translateY(0); }
/* panels */
.panel { background: var(--panel); border: 1px solid var(--line2); border-radius: 10px; padding: 16px 18px; }
.eyebrow { font-family: var(--mono); font-size: 0.7rem; letter-spacing: 0.12em; color: var(--muted); text-transform: uppercase; }
.big { font-family: var(--mono); font-weight: 600; }
.chip { display: inline-block; background: var(--panel2); border: 1px solid var(--line2); color: var(--text2); border-radius: 4px; padding: 1px 7px; font-size: 0.75rem; margin: 0 4px 4px 0; }
.chip b { font-family: var(--mono); color: var(--amber); font-weight: 500; }
.badge { font-family: var(--mono); font-size: 0.68rem; font-weight: 600; border-radius: 4px; padding: 2px 7px; letter-spacing: .05em; }
.b-both { background: var(--teal-bg); color: var(--teal); } .b-att { background: var(--amber); color: #1A1206; } .b-no { background: var(--panel2); color: var(--muted); }
.rbar { display: flex; flex-direction: column; gap: 4px; margin-bottom: 9px; }
.rbar .row { display: flex; justify-content: space-between; font-size: 0.82rem; color: var(--text2); }
.rbar .row b { font-family: var(--mono); color: var(--amber); font-weight: 500; }
.rbar .trk { height: 6px; background: var(--line); border-radius: 3px; } .rbar .trk div { height: 6px; border-radius: 3px; background: var(--amber); }
.tiles { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin: 12px 0; }
.tile { border-radius: 8px; padding: 9px 11px; border: 1px solid var(--line2); background: var(--panel2); font-size: 0.85rem; }
.tile span { display: block; font-size: 0.72rem; color: var(--muted); } .tile.good { background: var(--teal-bg); border-color: transparent; } .tile.good span { color: var(--teal); }
.tile.att { background: var(--amber-bg); border-color: transparent; } .tile.att span { color: var(--amber); }
.same { display: flex; justify-content: space-between; font-size: 0.82rem; color: var(--text2); padding: 5px 0; border-bottom: 1px solid var(--line); }
.same span:first-child { font-family: var(--mono); }
.story { background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--amber); border-radius: 8px; padding: 14px 18px; line-height: 1.6; color: var(--text2); }
.callout { background: var(--panel); border: 1px solid var(--line2); border-radius: 10px; padding: 14px 18px; color: var(--text2); line-height: 1.55; font-size: 0.92rem; }
.callout b { color: var(--text); }
/* pipeline */
.flow { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0; }
.flow .step { position: relative; background: var(--panel); border: 1px solid var(--line); border-left: none; padding: 12px 18px 12px 14px; }
.flow .step:first-child { border-left: 1px solid var(--line); border-radius: 10px 0 0 0; } .flow .step:last-child { border-radius: 0 10px 0 0; }
.flow .step::after { content: ""; position: absolute; right: -7px; top: 50%%; width: 12px; height: 12px; background: inherit;
  border-top: 1px solid var(--line); border-right: 1px solid var(--line); transform: translateY(-50%%) rotate(45deg); z-index: 1; }
.flow .step:last-child::after { display: none; }
.flow .step i { font-family: var(--mono); font-style: normal; font-size: 0.7rem; color: var(--muted); }
.flow .step b { display: block; font-weight: 600; color: var(--text); margin: 2px 0; }
.flow .step span { font-size: 0.8rem; color: var(--muted); line-height: 1.35; display: block; }
.flow .step.key { background: var(--amber-bg); } .flow .step.key i { color: var(--amber); }
.grade { border: 1px dashed var(--line2); border-top: none; border-radius: 0 0 10px 10px; padding: 8px 14px; font-size: 0.8rem; color: var(--muted); }
@media (max-width: 900px) { .flow { grid-template-columns: repeat(2, minmax(0, 1fr)); } .flow .step { border-left: 1px solid var(--line); border-radius: 0 !important; } .flow .step::after { display: none; } }
/* guide */
.gloss { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 6px; }
.gcard { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 13px 16px; color: var(--text2); font-size: 0.9rem; line-height: 1.55; }
.gcard b { color: var(--text); font-weight: 600; }
.gterm, .mterm { font-family: var(--mono); font-size: 0.74rem; letter-spacing: 0.1em; text-transform: uppercase; color: var(--amber); margin-bottom: 5px; }
.mcard { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; margin-top: 6px; }
.mrow { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: 18px; padding: 13px 18px; border-bottom: 1px solid var(--line); color: var(--text2); font-size: 0.9rem; line-height: 1.55; }
.mrow:last-child { border-bottom: none; } .mrow .mterm { margin: 2px 0 0 0; }
@media (max-width: 900px) { .gloss { grid-template-columns: 1fr; } .mrow { grid-template-columns: 1fr; gap: 4px; } }
/* sidebar */
section[data-testid="stSidebar"] { background: %(nav)s; }
.brand { display: flex; align-items: center; gap: 10px; margin: -8px 0 16px 2px; }
.brand b { display: block; font-weight: 700; font-size: 15px; letter-spacing: .04em; color: #F3F6FA; }
.brand span { font-family: var(--mono); font-size: 10.5px; letter-spacing: .16em; color: #939DAB; }
.navsec { font-family: var(--mono); font-size: 10.5px; letter-spacing: .15em; color: #8A94A2; margin: 14px 0 2px 8px; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a { border-radius: 7px; padding: 3px 8px; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a p { color: #B4BDC9; font-size: 14px; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a span { color: #8A94A2; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a[aria-current="page"],
section[data-testid="stSidebar"] [data-testid="stPageLink-NavLink"][aria-current="page"] { background: #232A34; box-shadow: inset 3px 0 0 #E3A33F; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a[aria-current="page"] p { color: #FFFFFF; font-weight: 600; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a[aria-current="page"] span { color: #E3A33F; }
section[data-testid="stSidebar"] .stSelectbox label p, section[data-testid="stSidebar"] .stToggle label p { color: #B4BDC9; }
section[data-testid="stSidebar"] [data-testid="stExpander"] details { border: 1px solid #2A313C; border-radius: 9px; background: #1B2028; margin-top: 16px; }
section[data-testid="stSidebar"] [data-testid="stExpander"] summary p { font-family: var(--mono); font-size: 11px; letter-spacing: .12em; text-transform: uppercase; color: #939DAB; }
.foot { font-family: var(--mono); font-size: 10.5px; color: #7F8998; line-height: 1.6; margin-top: 6px; }
/* tabs, buttons */
button[role="tab"] p { font-size: 0.9rem; } button[role="tab"][aria-selected="true"] p { font-weight: 600; }
[data-testid="stDataFrame"] { border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
</style>"""
st.markdown(re.sub(r"%\((\w+)\)s", lambda m: dict(C, mono=MONO)[m.group(1)], CSS).replace("%%", "%"), unsafe_allow_html=True)

# The finishing layer (10 Dec 2026, replaces the 9 Dec "drafting table" layer). Following the redesign brief: a flat graphite
# background with no grid, glow or gradient; one sans-serif family (IBM Plex Sans, IBM Plex Mono for identifiers and times);
# thin dividers, 6 px corners and almost no shadow; blue for anything you can click, amber kept for the LATERAL mark only,
# and the severity colours used for severity alone. Dark mode only; the light print theme stays plain.
FINISH = """<style>
[data-testid="stApp"] { background: #101318; }
[data-testid="stMainBlockContainer"] { padding-top: 1.5rem; }
/* page head: a small breadcrumb, a plain title, one line of explanation */
.crumb { font-size: .78rem; letter-spacing: .02em; color: #8A94A2; } .crumb span { color: #5F6875; } .crumb b { color: #C5CDD8; font-weight: 500; }
h1.ptitle { font-family: 'IBM Plex Sans', sans-serif; font-weight: 600; font-size: 1.55rem; letter-spacing: -.01em; line-height: 1.2;
  margin: 4px 0 4px 0; color: #E6EAF0; }
.psub { font-size: .92rem; line-height: 1.55; max-width: 92ch; color: #A3ADBA; margin-bottom: 16px; }
h2, h3, [data-testid="stHeading"] h2, [data-testid="stHeading"] h3, .lcard h3, .ihead h3 { font-family: 'IBM Plex Sans', sans-serif !important; letter-spacing: -.005em; }
.slabel { font-family: 'IBM Plex Sans', sans-serif; font-size: .74rem; font-weight: 600; letter-spacing: .06em; color: #A3ADBA; margin: 20px 0 8px 0; }
.slabel::after { content: ""; flex: 1; height: 1px; background: #262D37; }
/* surfaces: flat, one hairline border, 6 px corners, no lift */
.kpi, .panel, .lcard, .bcard, .tband, .gcard, .mcard, .callout, .story, .tile, .flow .step, .stale, .empty, .ck,
[class*="st-key-fb_"], [data-testid="stExpander"] details, [data-testid="stForm"] { background-image: none !important; box-shadow: none !important; border-radius: 6px; }
.kpi { border-color: #2A313C; padding: 11px 14px 10px; } .kpi::before { display: none; }
.kval { font-size: clamp(1.15rem, 1.6vw, 1.45rem); white-space: nowrap; letter-spacing: -.01em; }
.tnums b { font-size: clamp(1.0rem, 1.4vw, 1.2rem); white-space: nowrap; }
.tnums { grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)) !important; row-gap: 10px; column-gap: 14px; }
.flow .step b { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
@media (max-width: 1250px) { .flow { grid-template-columns: repeat(3, minmax(0, 1fr)); row-gap: 8px; }
  .flow .step { border-left: 1px solid var(--line); border-radius: 6px !important; margin-right: 8px; } .flow .step::after { display: none; } }
@media (max-width: 1250px) { .kgrid { grid-template-columns: repeat(2, minmax(0, 1fr)) !important; } }
.tw { font-family: 'IBM Plex Sans', sans-serif; font-size: 1.3rem; }
.step { background-image: none; } .step .tt { overflow-wrap: break-word; hyphens: manual; word-break: normal; }
/* spacing fixes from the 10 Dec night audit at 1366 px */
.st-key-dash_open_inc { margin: 4px 0 12px 0; }
.bcard .chain + .fnote { margin-top: 12px; }
@media (max-width: 640px) { [data-testid="stMainBlockContainer"] { padding-top: 3.4rem !important; } }   /* clear of the sidebar button */
.st-key-dash_board { margin-bottom: 12px; }
.method { display: inline-block; margin-top: 6px; line-height: 1.5; }
.st-key-crumbrow [data-testid="stPageLink"] a span { color: #8DB5EA !important; }
[data-testid="stExpander"] { margin-top: 6px; }
[data-testid="stVerticalBlockBorderWrapper"] .fnote { margin-bottom: 4px; }
.st-key-tourjs { display: none; }

/* sidebar: one flat column, a quiet wordmark, a thin blue marker on the open page */
section[data-testid="stSidebar"] { background: #151920; }
section[data-testid="stSidebar"] > div:first-child { box-shadow: inset -1px 0 0 #262D37; }
.brand { padding-bottom: 12px; margin-bottom: 12px; border-bottom: 1px solid #262D37; }
.brand b { font-family: 'IBM Plex Sans', sans-serif; font-size: 15px; font-weight: 700; letter-spacing: .16em; color: #E6EAF0; }
.navsec { font-family: 'IBM Plex Sans', sans-serif; font-size: 10.5px; font-weight: 600; letter-spacing: .1em; color: #7F8998; margin: 18px 0 6px 8px; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a { border-radius: 5px; transition: background .1s; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a:hover { background: #1F252E; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a[aria-current="page"],
section[data-testid="stSidebar"] [data-testid="stPageLink-NavLink"][aria-current="page"] { background: #232A34; box-shadow: inset 2px 0 0 #5B91D8; }
section[data-testid="stSidebar"] [data-testid="stPageLink"] a[aria-current="page"] span { color: #8DB5EA; }
section[data-testid="stSidebar"] [data-testid="stExpander"] summary p { font-family: 'IBM Plex Sans', sans-serif; font-weight: 600; letter-spacing: .08em; }
.bell { background: #1B2028; border-color: #2A313C; border-radius: 6px; }
/* buttons and inputs: solid blue for the one main action, quiet outlines for the rest */
[data-testid="stBaseButton-primary"] { background: #5B91D8 !important; color: #0E1420 !important; border: 1px solid #5B91D8 !important; font-weight: 600; box-shadow: none; }
[data-testid="stBaseButton-primary"]:hover { background: #6E9FE0 !important; border-color: #6E9FE0 !important; }
[data-testid="stBaseButton-primary"]:disabled { background: #2A313C !important; border-color: #2A313C !important; color: #7F8998 !important; }
[data-testid="stBaseButton-secondary"] { border-radius: 6px; transition: border-color .1s, color .1s; }
[data-testid="stBaseButton-secondary"]:hover { border-color: #5B91D8 !important; color: #8DB5EA !important; }
[data-baseweb="input"], [data-baseweb="select"] > div, [data-baseweb="textarea"] { border-radius: 6px !important; }
:focus-visible { outline: 2px solid #5B91D8 !important; outline-offset: 2px; }
/* tabs: a ruled row, the open tab underlined in blue */
[data-baseweb="tab-list"] { gap: 2px; border-bottom: 1px solid #262D37; }
button[role="tab"] { padding: 7px 12px !important; border-radius: 0; }
[data-baseweb="tab-highlight"] { background: #5B91D8 !important; height: 2px !important; }
[data-testid="stDataFrame"] { border-radius: 6px; box-shadow: none; }
[data-testid="stForm"] { background-color: #1B2028; border: 1px solid #2A313C !important; padding: 18px 20px !important; }
::selection { background: rgba(91,145,216,.35); }
.st-key-crumbrow [data-testid="stPageLink"] p { color: #8DB5EA !important; font-family: 'IBM Plex Sans', sans-serif !important; letter-spacing: .02em !important; text-transform: none !important; }
.crumbtxt { font-family: 'IBM Plex Sans', sans-serif !important; letter-spacing: .02em !important; text-transform: none !important; font-size: .78rem !important; }
.empty .ico { color: #8DB5EA; background: rgba(91,145,216,.12); }
/* labels in the sans face: monospace is kept for identifiers, times and measured values */
.bhead .t, .tk, .eyebrow, .step .n, .lgrid span, .seq .lk, .link span, .gterm, .mterm, .brand span, .klab,
[class*="st-key-fb_"] [data-testid="stWidgetLabel"] p { font-family: 'IBM Plex Sans', sans-serif !important; letter-spacing: .05em !important; font-weight: 600; }
.bhead .t, .tk { font-size: .72rem; color: #A3ADBA; }
.brand span { font-weight: 500; font-size: 10.5px; color: #8A94A2; }
/* people who asked their system for less motion get none */
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation:none !important; transition:none !important; } }
/* narrow screens and projectors: the dashboard board and the incident chain stack instead of crushing their text */
@media (max-width: 1400px) {
  .st-key-dash_board [data-testid="stHorizontalBlock"] { flex-wrap: wrap; row-gap: 1rem; }
  .st-key-dash_board [data-testid="stColumn"] { flex: 1 1 calc(50% - 1rem) !important; min-width: calc(50% - 1rem) !important; }
  .st-key-dash_board [data-testid="stColumn"]:last-child { flex-basis: 100% !important; min-width: 100% !important; margin-top: .75rem; }
  .chain { grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)) !important; gap: 10px; }
  .chain .link { display: none; }
}
@media (max-width: 1000px) { .st-key-dash_board [data-testid="stColumn"] { flex-basis: 100% !important; min-width: 100% !important; } }
</style>"""
if not PRINT:
    st.markdown(FINISH, unsafe_allow_html=True)


def truth_col(df, col="label_relaxed"):
    return df[col].map({1: "ATTACK", 0: ""})


def chart_cfg(ch):
    """Transparent chart that blends into the panels."""
    return (ch.configure(background="transparent", autosize=alt.AutoSizeParams(type="fit-x", contains="padding")).configure_view(strokeWidth=0)
            .configure_axis(gridColor=C["line"], domainColor=C["line2"], tickColor=C["line2"], labelColor=C["muted"], titleColor=C["muted"],
                            labelFont="IBM Plex Mono", titleFont="IBM Plex Sans", labelFontSize=11, titleFontSize=11, titleFontWeight=400)
            .configure_legend(labelColor=C["text2"], titleColor=C["muted"], labelFont="IBM Plex Sans", orient="top", labelLimit=320))


# ------------------------------------------------------------------ pages
def overview():
    head("Monitor", "Overview", "LANL Cyber1 enterprise logs · days 0–15 · four sources scored hour by hour, without attack labels")
    df = data()
    kpis([{"label": "User-hours analysed", "value": f"{len(df):,}", "sub": "one record per user and hour",
           "tip": "Every hour in which one of the 2,598 sampled accounts did anything, days 0 to 15."},
          {"label": "Accounts followed", "value": f"{df['user'].nunique():,}", "sub": "98 red team · 2,000 human · 500 machine"},
          {"label": "Attack hours (test)", "value": f"{int(df[df['split'] == 'test']['label_relaxed'].sum())}", "tone": "amber",
           "sub": "days 12–15, kept for grading", "tip": "Hours with a red team event. The model never takes them as input, but the label file shaped the sample: every red team user was included (see the Guide)."},
          {"label": "Features per hour", "value": "26", "sub": "logins · programs · DNS · flows"}])
    label("Test results · mean of five seeds · main experiment (setup A, label-informed sample)")
    kpis([{"label": "ROC-AUC, forest", "value": "0.718", "sub": "± 0.031 · rule 0.820",
           "tip": "Chance that a random attack hour scores above a random normal hour. 0.5 is guessing."},
          {"label": "Attack hours found", "value": "31.7%", "sub": "1,000 alerts a day · 18.2% at real-network scale", "bar": 0.317,
           "tip": "Share of test attack hours among the 1,000 highest hours of each day. Scaled to the full network it is 18.2%, the same as the rule."},
          {"label": "Fewer items after linking", "value": "62%", "sub": "seed 42 · 4,000 flagged hours → 1,518 incidents", "tone": "teal"},
          {"label": "Attack logins recovered", "value": "49.8%", "sub": "of 268, inside incidents · 136 with seed 42", "bar": 0.498,
           "tip": "Red team logins from one computer to another that appear inside the flagged incidents (forest, 1,000 alerts a day)."}])
    label("How the data flows")
    steps = [("Read", "auth, proc, flow and DNS logs, in chunks"), ("Sample", "98 red team users + 2,500 others"),
             ("Window", "one record per user-hour, 26 features"), ("Score", "Isolation Forest per account type"),
             ("Alert", "top hours of each day, with what is unusual about them"), ("Link", "incidents, then campaigns across computers")]
    st.markdown('<div class="flow">' + "".join(f'<div class="step{" key" if i == 3 else ""}"><i>0{i + 1}</i><b>{t}</b><span>{d}</span></div>'
                                                for i, (t, d) in enumerate(steps))
                + '</div><div class="grade">Graded afterwards: red team labels (never a model input, but they put all 98 red team users into the sample) · '
                  'five seeds · weights for the full network · a one-line rule (new destination computers) as the yardstick</div>', unsafe_allow_html=True)
    label("Start here")
    cards = [(P_ALERTS, "Alert queue", "Today's most unusual hours and what is unusual about them"), (P_INCIDENTS, "Incidents", "Story, ATT&CK tags, PDF and decision"),
             (P_PATHS, "Attack paths", "Follow logins from computer to computer"), (P_REPLAY, "Score replay", "Research: recorded days' scores replayed hour by hour, within a daily budget"),
             (P_WORKLOAD, "Analyst workload", "What a team of your size would catch"), (P_EVAL, "Evaluation", "Forest against a one-line rule")]
    cols = st.columns(3)
    for i, (pg, title, desc) in enumerate(cards):
        with cols[i % 3].container(border=True):
            st.page_link(pg, label=title, icon=pg.icon)
            st.caption(desc)
    st.markdown('<div class="callout"><b>Honest finding.</b> Scaled to the full network, a one-line rule that counts destination computers new to a user '
                'finds as many attack hours as the forest in the main experiment, and more (17.6% against 11.3%) when the sample is drawn without the '
                'red team file. The forest adds one score from four sources with readable deviation indicators; the Guide and the Evaluation page show both.</div>',
                unsafe_allow_html=True)


def alert_queue():
    head("Monitor", "Alert queue", "The highest-scoring user-hours of each day, ready for review")
    sc, bundles = model(SEED)
    with filter_bar("aq"):
        c = st.columns([1.3, 1.25, 1, 1.25, 1.4])
        split = c[0].selectbox("Period", list(core.SPLITS), format_func=core.SPLITS.get, index=1)
        method = c[1].selectbox("Method", list(METHODS), format_func=METHODS.get)
        account = c[2].selectbox("Accounts", ["all", "human", "machine"], format_func=str.capitalize)
        k = c[3].select_slider("Alerts per day", [10, 25, 50, 100, 250, 500, 1000], value=100)
        find = c[4].text_input("Find a user", placeholder="e.g. U1653", key="aq_find")
        c2 = st.columns([1.5, 1.9, 3.9])
        only = c2[0].toggle("Attack hours only", value=False, disabled=not SHOW_TRUTH)
        own = c2[1].toggle("Compare with own past", value=False, help="Adds a column comparing each alert with the user's own training hours.")
    a = core.alerts(sc, split, method, k, account)
    top = top_of(method)
    total = int(sc[(sc["split"] == split) & ((sc["account_type"] == account) if account != "all" else True)]["label_relaxed"].sum())
    hits = int(a["label_relaxed"].sum())
    both = core.agreement(sc, a, split, method, k, account)
    first = a[a["label_relaxed"] == 1]["rank"].min()
    other = "rule" if method == "forest" else "forest"
    items = [{"label": "Alerts in period", "value": f"{len(a):,}", "sub": f"{a['day'].nunique()} days × {k}",
              "tip": f"The {k} highest-scoring user-hours of each day in the period."}]
    if SHOW_TRUTH:
        items += [{"label": "Attack hours caught", "value": f"{hits}<small> / {total}</small>", "tone": "amber", "bar": hits / total if total else 0,
                   "tip": "Red team hours among the alerts, out of all red team hours in the period. Labels grade the list; they never train the model."},
                  {"label": "Alerts per attack hour", "value": f"{len(a) / hits:.0f}" if hits else "–", "sub": "on the sample",
                   "tip": "How many alerts an analyst reviews for each real attack hour found."},
                  {"label": "Best rank of an attack", "value": f"#{int(first)}" if pd.notna(first) else "–", "sub": "in its day"}]
    items.append({"label": "Flagged by both", "value": f"{int(both.sum()):,}", "tone": "teal",
                  "sub": f"{int(a.loc[both, 'label_relaxed'].sum())} of them attacks" if SHOW_TRUTH else f"of {len(a):,}",
                  "tip": f"Alerts that the {METHODS[other].lower()} also puts in its own top {k} of the day."})
    kpis(items)

    days = sorted(a["day"].unique())
    per_day = a.groupby("day")["label_relaxed"].sum()
    opts = ["all"] + [int(d) for d in days]
    fmt = (lambda d: "All days" if d == "all" else (f"Day {d} · {int(per_day.get(d, 0))} attack{'' if int(per_day.get(d, 0)) == 1 else 's'}" if SHOW_TRUTH else f"Day {d}"))
    t = st.columns([5, 1], vertical_alignment="center")
    day = t[0].segmented_control("Day", opts, format_func=fmt, default=opts[1] if len(opts) > 1 else "all", key="aq_day", label_visibility="collapsed") or "all"
    view = a if day == "all" else a[a["day"] == day]
    if only and SHOW_TRUTH:
        view = view[view["label_relaxed"] == 1]
    if find.strip():
        view = view[view["user"].str.upper().str.contains(re.escape(find.strip().upper()))]
    shown = view.head(1500).copy()
    reasons = core.reasons_model(shown, data(), bundles) if method == "forest" else core.reasons_rule(shown)
    shown["_why"] = reasons.to_numpy()
    out = pd.DataFrame({"Rank": shown["rank"].to_numpy(), "Time": shown["window"].map(core.when).to_numpy(), "User": shown["user"].to_numpy(),
                        "Score": [core.score_txt(x, top) for x in shown["score"]]})
    if method == "forest":
        shown["_rar"] = core.rarity(shown, bundles)
        out["Score"] = [f"{x} · " + r.replace("beyond every training hour", "beyond all").replace(" normal hours", "") for x, r in zip(out["Score"], shown["_rar"])]
    out["Both"] = both.loc[shown.index].map({True: "BOTH", False: ""}).to_numpy()
    if SHOW_TRUTH:
        out["Label"] = truth_col(shown).to_numpy()
    out["Behavioural deviation"] = [reason_chips(r) for r in shown["_why"]]
    if own:
        prof, tprof, _ = profiles()
        out["Unusual for this user"] = core.reasons_user(shown, data(), prof, tprof).to_numpy()
    with t[1]:
        exp = out.copy(); exp.insert(3, "Type", shown["account_type"].to_numpy()); exp["Behavioural deviation"] = shown["_why"].to_numpy()
        exp["Score"] = shown["score"].astype("float64").round(4).to_numpy()
        if method == "forest":
            exp.insert(5, "How rare", shown["_rar"].to_numpy())
        download(exp, f"alerts_{split}_{method}_{k}.csv", width="stretch")

    left, right = st.columns([2.6, 1], gap="medium")
    with left:
        if out.empty:
            st.info("No alert matches these filters.")
            sel = None
        else:
            who = {"forest": "the Isolation Forest", "rule": "the new-host rule"}
            st.markdown(f'<div class="fnote keyline"><span class="badge b-both">BOTH</span> in the {"Rule" if method == "forest" else "Forest"} column: '
                        f'{who[other]} also puts this hour in its own top {k:,} of the day, so both methods flag it. '
                        f'An empty cell means only {who[method]} flags it.</div>', unsafe_allow_html=True)
            ev = table(badges(out), height=560, on_select="rerun", selection_mode="single-row", key=f"aq_tbl_{split}_{method}_{k}_{day}",
                       column_config={"Rank": st.column_config.NumberColumn("#", width=40),
                                      "Time": st.column_config.TextColumn(width=104),
                                      "User": st.column_config.TextColumn(width=64),
                                      "Score": st.column_config.TextColumn("Score · how rare", width=150,
                                                                           help=("How rare the hour is among the normal training hours of its own account type. "
                                                                                 "4.90+ is the top of the shared scale (fewer than 1 in about 79,000 look as unusual); "
                                                                                 "ranks still order these hours by how far past the top they fall.") if method == "forest" else None),
                                      "Behavioural deviation": st.column_config.ListColumn("Behavioural deviation", width="large", help="What is unusual about the hour: the three features furthest from normal, in σ. Not a measure of how much each feature moved the forest's score."),
                                      "Both": st.column_config.TextColumn("Rule" if method == "forest" else "Forest", width=62,
                                                                          help=(f"BOTH: {who[other]} also puts this hour in its own top {k:,} of the day. "
                                                                                f"Empty: only {who[method]} flags it. "
                                                                                + ("The rule counts the computers the user logged in to that hour and never used in training."
                                                                                   if other == "rule" else "The forest scores how unusual the whole hour is."))),
                                      "Label": st.column_config.TextColumn(width=66)})
            rows = ev.selection.rows if ev is not None and hasattr(ev, "selection") else []
            sel = rows[0] if rows else 0
            n_top = int((shown["score"] >= top).sum()) if top is not None else 0
            n_all = sum(r.startswith("beyond") for r in shown.get("_rar", []))
            note(f"Showing {len(out):,} alert{'s' if len(out) != 1 else ''}" + (" (first 1,500)" if len(view) > 1500 else "")
                 + (f". {n_top:,} of them sit at the top of the scale (4.90+): fewer than 1 in about 79,000 normal hours of their type look as "
                    f"unusual, and {n_all:,} are rarer than every one. Their order comes from small differences past the top" if n_top else "")
                 + ". Click a row to inspect it.")
    with right:
        if sel is not None:
            alert_detail(shown.iloc[sel], out.iloc[sel], a, method, both.loc[shown.index[sel]], other)

    label(f"Alerts by hour · {'all days' if day == 'all' else f'day {day}'}")
    v = a if day == "all" else a[a["day"] == day]
    h = (v.assign(hour=v["window"] % 24).groupby("hour").agg(alerts=("user", "size"), attacks=("label_relaxed", "sum"))
         .reindex(range(24), fill_value=0).reset_index())
    h["other"] = h["alerts"] - (h["attacks"] if SHOW_TRUTH else 0)
    long = h.melt(id_vars=["hour", "alerts"], value_vars=["other"] + (["attacks"] if SHOW_TRUTH else []), var_name="kind", value_name="n")
    long["kind"] = long["kind"].map({"other": "alerts", "attacks": "attack hours among them"})
    ch = alt.Chart(long).mark_bar(cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X("hour:O", title="hour of day", axis=alt.Axis(labelAngle=0)), y=alt.Y("n:Q", title="alerts", stack=True),
        color=alt.Color("kind:N", title=None, scale=alt.Scale(domain=["alerts", "attack hours among them"], range=[C["blue_soft"], C["amber"]])),
        order=alt.Order("kind:N", sort="descending"),
        tooltip=[alt.Tooltip("hour:O"), alt.Tooltip("alerts:Q", title="alerts in the hour")]).properties(height=200)
    st.altair_chart(chart_cfg(ch), width="stretch", height=260)


def alert_detail(r, o, a, method, agree, other):
    user, when = str(r["user"]), core.when(r["window"])
    parts = reason_parts(r["_why"])
    sds = [abs(float(sd.replace(",", ""))) for _, _, sd in parts if sd]
    top = max([math.log10(1 + x) for x in sds] + [1e-9])
    bars = "".join(f'<div class="rbar"><div class="row"><span>{E(SHORT.get(l, l))} <span style="color:var(--muted)">· {E(val)}</span></span>'
                   f'<b>{E(sd)}</b></div><div class="trk"><div style="width:{100 * math.log10(1 + abs(float(sd.replace(",", "")))) / top:.0f}%"></div></div></div>'
                   for l, val, sd in parts if sd) or f'<p style="color:var(--text2);font-size:.86rem">{E(r["_why"])}</p>'
    if method == "forest":
        rar = str(r.get("_rar", ""))
        sentence = ("Rarer than <b>every</b> training hour of " if rar.startswith("beyond") else f"As rare as <b>{E(rar.replace(' normal hours', ''))}</b> training hours of ") + f"{E(str(r['account_type']))} accounts."
    else:
        sentence = f"Logged in to <b>{int(r['score'])}</b> computer{'s' if int(r['score']) != 1 else ''} it never used in training."
    rule_tile = (f'<div class="tile good"><span>{METHODS[other]}</span>Also flags it</div>' if agree else
                 f'<div class="tile"><span>{METHODS[other]}</span>Does not flag it</div>')
    lab_tile = ""
    if SHOW_TRUTH:
        lab_tile = ('<div class="tile att"><span>Red team label</span>Attack hour</div>' if int(r["label_relaxed"]) == 1 else
                    '<div class="tile"><span>Red team label</span>None recorded</div>')
    sn = core.shared_note(user, int(r["window"])) if any(l in core.HOST_LABELS for l, _, _ in parts) else ""
    shared_html = f'<p style="margin:2px 0 10px;font-size:.78rem;color:var(--muted)">{E(sn)}</p>' if sn else ""
    same = a[(a["user"] == user) & (a["window"] != r["window"])].sort_values("window").head(4)
    top = top_of(method)
    same_html = "".join(f'<div class="same"><span>{core.when(w)}</span><span>rank {int(k)} · {core.score_txt(s, top)}</span></div>'
                        for w, k, s in zip(same["window"], same["rank"], same["score"])) or '<div class="same"><span>–</span><span>no other alert</span></div>'
    st.markdown(f'''<div class="panel">
<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px">
<div><div class="eyebrow">#{int(r["rank"])} · {E(when)}</div><div class="big" style="font-size:1.45rem;margin-top:3px">{E(user)}</div>
<div style="font-size:.8rem;color:var(--muted)">{E(str(r["account_type"]))} account</div></div>
<div style="text-align:right"><div class="big" style="font-size:2rem;color:var(--amber);line-height:1">{core.score_txt(r["score"], top)}</div>
<div style="font-size:.72rem;color:var(--muted)">{("top of scale" if top is not None and r["score"] >= top else "score") if method == "forest" else "new computers"}</div></div></div>
<p style="margin:12px 0;font-size:.86rem;line-height:1.5;color:var(--text2);background:var(--panel2);border-radius:8px;padding:9px 11px">{sentence}</p>
<div class="eyebrow" style="margin-bottom:8px">Behavioural deviation · <span style="text-transform:none">σ</span> from normal</div>{bars}
{shared_html}<div class="tiles">{rule_tile}{lab_tile}</div>
<div class="eyebrow" style="margin:4px 0 2px">Same user in this list</div>{same_html}
</div>''', unsafe_allow_html=True)
    b = st.columns(2)
    if b[0].button("Open incident", type="primary", width="stretch", key=f"oi_{user}_{r['window']}"):
        st.session_state["open_user"] = user
        st.switch_page(P_INCIDENTS)
    if b[1].button("User profile", width="stretch", key=f"up_{user}_{r['window']}"):
        st.session_state["profile_user"] = user
        st.switch_page(P_PROFILES)


@st.cache_resource(show_spinner="Scoring the training days for the replay threshold ...", max_entries=2)
def training_scores(seed_: int):
    return core.score_training_days(data(), model(seed_)[1], seed=seed_)


@st.cache_data(show_spinner="Preparing the replay ...")
def replay_data(seed_: int, split: str, method: str, k: int, budget: bool = True):
    sc, _ = model(seed_)
    thr = core.replay_threshold(sc, training_scores(seed_) if split == "val" else None, split, method, k)
    q = core.live_queue(sc, split, method, k, thr) if budget else None
    return thr, core.replay_frame(sc, split, method, thr, queue=q), q


REF_DAYS = {"val": "training", "test": "validation"}   # the days each replayed period takes its threshold from


def live_replay():
    head("Monitor", "Score replay", "Research mode: the model's scores for recorded days played back hour by hour, as if the logs were "
         "arriving now. A replay of history, not live data; the event replay through the live pipeline is scripts\\replay_lanl.py")
    sc, bundles = model(SEED)
    with filter_bar("rp"):
        c = st.columns([1.1, 1.1, 1.2, 1.5, 0.9])
        split = c[0].selectbox("Period", list(core.REPLAY_SPLITS), format_func=core.SPLITS.get, key="rp_split",
                               help="Each period uses a threshold set on the days before it: the validation days one set on the "
                                    "training days, the test days one set on the validation days. No replayed day helps to set its own threshold.")
        method = c[1].selectbox("Method", list(METHODS), format_func=METHODS.get, key="rp_m")
        k = c[2].select_slider("Alerts a day", [25, 50, 100, 250, 500, 1000], value=100, key="rp_k")
        mode = c[3].segmented_control("Alerting", ["Daily budget", "Fixed threshold"], default="Daily budget", key="rp_mode",
                                      help="Daily budget: a queue that never raises more than the chosen number a day. "
                                           "Fixed threshold: the earlier version, which raised about twice the aim on the test days.")
        speed = c[4].select_slider("Speed", ["slow", "normal", "fast"], value="normal")
    budget = mode != "Fixed threshold"
    thr, fr, queue = replay_data(SEED, split, method, k, budget)
    hours = fr["window"].astype(int).tolist()
    start, end = hours[0], hours[-1]
    if st.session_state.get("rp_hour") not in hours:
        st.session_state["rp_hour"] = start + 11
    b = st.columns([1, 1, 5], vertical_alignment="bottom")
    play = b[0].button("▶ Play from here", type="primary", width="stretch")
    if b[1].button("↺ Back to start", width="stretch"):
        st.session_state["rp_hour"] = start
    with b[2]:
        hour = st.select_slider("Replay clock", options=hours, key="rp_hour", format_func=core.when)
    if budget:
        note(f"Every hour, user-hours scoring <b>{thr:.2f}</b> or higher join a queue. The team takes at most <b>{k}</b> a day "
             f"({k / 24:.1f} an hour, unused room carries over until midnight), always the highest score waiting, and nothing waits "
             "more than 24 hours, so a day never goes over its budget. "
             + tip(f"The threshold is the median of each {REF_DAYS[split]} day's k-th highest score, fixed before the replayed days. "
                   "Only hours that have already happened are used."))
    else:
        note(f"An hour raises an alert when its score is <b>{thr:.2f}</b> or higher: the median of each {REF_DAYS[split]} day's {k}th-highest score. "
             "On the test days this raised about twice the aim (Table 8.18 of the report), which is why the daily budget is the default. "
             + tip("Fixed before the replayed days are seen, as a live system would have to work."))
    clock, boards, chart_box, table_box = st.empty(), st.empty(), st.empty(), st.empty()

    def draw(hh):
        row = fr[fr["window"] == hh].iloc[0]
        clock.markdown(f'<div class="slabel" style="font-size:.85rem;color:var(--text)">● {E(core.when(hh))}</div>', unsafe_allow_html=True)
        rate = row["alerts_so_far"] / max(1, (hh - start + 1) / 24)
        items = [{"label": "Alerts this hour", "value": f"{int(row['alerts'])}"},
                 {"label": "Alerts so far", "value": f"{int(row['alerts_so_far']):,}", "sub": f"{rate:,.0f} a day at this rate (budget {k})"},
                 {"label": "Open incidents", "value": f"{int(row['open_incidents'])}", "tone": "teal"}]
        if budget:
            items.insert(2, {"label": "Waiting in the queue", "value": f"{int(row['waiting']):,}",
                             "sub": f"{int(row['dropped_so_far']):,} dropped after 24 h"})
        if SHOW_TRUTH:
            items.append({"label": "Attack hours caught", "value": f"{int(row['attacks_so_far'])}<small> / {int(row['total_attacks'])}</small>",
                          "tone": "amber", "bar": row["attacks_so_far"] / max(1, row["total_attacks"])})
        with boards.container():
            kpis(items)
        seen = fr[fr["window"] <= hh]
        x = alt.X("window:Q", title=None, scale=alt.Scale(domain=[start, end], nice=False),
                  axis=alt.Axis(values=list(range(start, end + 1, 12)), labelExpr="'Day ' + floor(datum.value / 24) + ' ' + (datum.value % 24 < 10 ? '0' : '') + datum.value % 24 + ':00'"))
        base = alt.Chart(fr).mark_bar(color=C["chart_base"]).encode(x=x, y=alt.Y("alerts:Q", title="alerts in the hour"))
        now = alt.Chart(seen).mark_bar(color=C["blue"]).encode(x=x, y="alerts:Q")
        layers = [base, now]
        if SHOW_TRUTH:
            layers.append(alt.Chart(seen[seen["attacks"] > 0]).mark_point(color=C["amber"], filled=True, size=55, shape="triangle-up").encode(x=x, y="alerts:Q"))
        chart_box.altair_chart(chart_cfg(alt.layer(*layers).properties(height=220)), width="stretch")
        if budget:
            r = queue[queue["raised_at"] == hh][["user", "window", "raised_at"]]
            d = r.merge(sc[sc["split"] == split], on=["user", "window"]).sort_values(method, ascending=False).head(12)
        else:
            d = sc[(sc["split"] == split) & (sc["window"] == hh) & (sc[method] >= thr)].sort_values(method, ascending=False).head(12)
        with table_box.container():
            label("Alerts raised in this hour")
            if len(d):
                why = core.reasons_model(d, data(), bundles) if method == "forest" else core.reasons_rule(d)
                out = pd.DataFrame({"User": d["user"].to_numpy(), "Type": d["account_type"].to_numpy(), "Score": [core.score_txt(x, top_of(method)) for x in d[method]],
                                    "Behavioural deviation": [reason_chips(x) for x in why]})
                if budget:
                    out.insert(1, "Hour of activity", d["window"].map(core.when).to_numpy())
                    out.insert(2, "Waited", [f"{int(x)} h" for x in (d["raised_at"] - d["window"])])
                if SHOW_TRUTH:
                    out.insert(3, "Label", truth_col(d).to_numpy())
                table(badges(out), column_config={"Score": st.column_config.TextColumn(width=80),
                                                  "Behavioural deviation": st.column_config.ListColumn(width="large")})
            else:
                note("No alert in this hour.")

    if play:
        pause = {"slow": 0.9, "normal": 0.45, "fast": 0.15}[speed]
        for hh in [x for x in hours if x >= hour]:
            draw(hh)
            _time.sleep(pause)
        st.caption("Replay finished. Move the clock to look at any hour again.")
    else:
        draw(hour)


def incidents_page():
    head("Monitor", "Incidents", "Alerts of the same user, close in time, joined into one item to review")
    sc, bundles = model(SEED)
    with filter_bar("in"):
        c = st.columns(4)
        split = c[0].selectbox("Period", list(core.SPLITS), format_func=core.SPLITS.get, index=1)
        method = c[1].selectbox("Method", list(METHODS), format_func=METHODS.get)
        k = c[2].select_slider("Alerts per day", [10, 25, 50, 100, 250, 500, 1000], value=1000)
        gap = c[3].slider("Join gap (hours)", 1, 24, 6, help="Two flagged hours of one user at most this far apart go into the same incident.")
    a = core.alerts(sc, split, method, k)
    linked, inc = core.incidents(a, gap)
    items = [{"label": "Flagged hours", "value": f"{len(a):,}"},
             {"label": "Incidents", "value": f"{len(inc):,}", "tone": "teal", "sub": f"{100 * (1 - len(inc) / len(a)):.0f}% fewer items to review"}]
    if SHOW_TRUTH:
        items.append({"label": "Incidents with an attack hour", "value": f"{int(inc['has_attack'].sum())}", "tone": "amber",
                      "tip": "Graded with the red team labels after the incidents were built."})
    kpis(items)
    order = inc.sort_values(["attack_hours", "alerts"] if SHOW_TRUTH else ["alerts"], ascending=False).reset_index(drop=True)
    out = pd.DataFrame({"Incident": order["incident"], "User": order["user"], "From": order["start_txt"], "To": order["end_txt"], "Hours": order["alerts"]})
    if SHOW_TRUTH:
        out["Attack hours"] = order["attack_hours"].to_numpy()
    want = st.session_state.pop("open_user", None)
    default = int(out.index[out["User"] == want][0]) if want is not None and (out["User"] == want).any() else 0
    if want is not None and not (out["User"] == want).any():
        st.warning(f"{want} has no incident with these settings; showing the first incident instead.")
    if want is not None:
        st.session_state["inc_pick"] = int(out.loc[default, "Incident"])
    label("Incident list", tip("Click a row to open it. Sorted by attack hours when labels are shown, else by size."))
    ev_tbl = table(out, height=250, on_select="rerun", selection_mode="single-row", key=f"in_tbl_{split}_{method}_{k}_{gap}",
                   column_config={"Attack hours": st.column_config.ProgressColumn(min_value=0, max_value=int(max(1, out.get("Attack hours", pd.Series([1])).max())), format="%d")} if SHOW_TRUTH else None)
    rows_sel = ev_tbl.selection.rows if ev_tbl is not None and hasattr(ev_tbl, "selection") else []
    if rows_sel:
        st.session_state["inc_pick"] = int(out.loc[rows_sel[0], "Incident"])
    pick = st.session_state.get("inc_pick")
    if pick not in set(out["Incident"]):
        pick = int(out.loc[default, "Incident"])
    rows = linked[linked["incident"] == pick].sort_values("window")
    why = core.reasons_model(rows, data(), bundles) if method == "forest" else core.reasons_rule(rows)
    detail = pd.DataFrame({"Time": rows["window"].map(core.when), "Score": [core.score_txt(x, top_of(method)) for x in rows["score"]],
                           "Behavioural deviation": why.to_numpy(),
                           "DNS and flow from": [core.shared_short(u, int(w)) for u, w in zip(rows["user"], rows["window"])]})
    if SHOW_TRUTH:
        detail.insert(2, "Red team", rows["label_relaxed"].map({1: "Attack", 0: ""}).to_numpy())
    steps, fig, fig_pdf = None, None, None
    if core.has_edges():
        e, pop, red = edges()
        steps = rows[["user", "window"]].assign(incident=pick).merge(e, on=["user", "window"])
        if len(steps):
            rk = ["user", "window", "src_host", "dst_host"]
            steps = steps.merge(red.assign(red=1), on=rk, how="left").fillna({"red": 0})
            steps["red"] = steps["red"].astype(int)
            title = f"Logins between computers in incident {pick}"
            fig = core.draw_graph(steps, title, SHOW_TRUTH, dark=not PRINT)
            fig_pdf = core.draw_graph(steps, title, SHOW_TRUTH, scale=1.3)   # printed at most 16 cm wide, so larger text
        else:
            steps = None
    ev = core.incident_evidence(rows, data(), bundles, steps)
    tags = core.attack_suggestions(ev)
    story = core.incident_story(ev, tags)

    st.markdown(f'<div class="slabel" style="margin-top:22px">Incident {pick} · {E(ev["user"])} · {E(ev["account_type"])} account</div>', unsafe_allow_html=True)
    tab_story, tab_hours, tab_respond = st.tabs(["What happened", "Hours and logins", "Analyst decision"])
    with tab_story:
        kpis([{"label": "Account", "value": E(ev["user"]), "sub": f"{ev['account_type']} account"},
              {"label": "Flagged hours", "value": f"{ev['hours']}", "sub": f"{core.when(ev['start'])} → {core.when(ev['end'])}"},
              {"label": "Peak score", "value": ev["peak_txt"], "tone": "amber", "sub": ev.get("peak_rarity") or core.when(ev["peak_window"])},
              {"label": "New computers", "value": f"{ev['new_dst']}", "sub": "never used before" + (", whole incident" if "edges" in ev else ", busiest hour")}])
        label("Incident story")
        st.markdown(f'<div class="story">{E(story)}</div>', unsafe_allow_html=True)
        label("Suggested MITRE ATT&CK mapping", tip("Investigative hypotheses from simple rules, not detected techniques. Attack association: the share of "
                                                     "incidents given the same suggestion that held a red team hour on the test days (base rate 1.7%); it does not "
                                                     "show that the technique itself was used. Low confidence: under three times the base rate."))
        if len(tags):
            low = tags["Confidence"] == "low"
            show_low = st.toggle(f"Show low-confidence suggestions ({int(low.sum())})", value=False, key=f"lowtags_{pick}") if low.any() else True
            table(tags if show_low else tags[~low], column_config={"Tactic": st.column_config.TextColumn(width=170), "Technique": st.column_config.TextColumn(width=200),
                                                                   "Attack association (test days)": st.column_config.TextColumn("Attack association", width=130),
                                                                   "Confidence": st.column_config.TextColumn(width=90),
                                                                   "Evidence in this incident": st.column_config.TextColumn(width="large")})
        else:
            note("No suggestion: the evidence matches no pattern this application maps.")
    with tab_hours:
        shown_d = detail.assign(**{"Behavioural deviation": [reason_chips(x) for x in detail["Behavioural deviation"]]})
        table(badges(shown_d), column_config={"Score": st.column_config.TextColumn(width=80),
                                              "Time": st.column_config.TextColumn(width=118),
                                              "Behavioural deviation": st.column_config.ListColumn(width="large", help="What is unusual about the hour: the three features furthest from normal, in σ. Not a measure of how much each feature moved the forest's score."),
                                              "DNS and flow from": st.column_config.TextColumn(width=150, help="DNS and flow logs have no user name. 'Shared' means the computers behind this evidence were used by other users in the same hour, so part of it may be theirs.")})
        if fig is not None:
            st.pyplot(fig)
        elif not core.has_edges():
            note("The map of logins between computers appears once app_data contains them (scripts/export_app_data.py).")
    with tab_respond:
        respond(pick, ev, split, method, k, gap)

    png = None
    if fig_pdf is not None:
        b_ = io.BytesIO(); fig_pdf.savefig(b_, format="png", dpi=160, bbox_inches="tight"); png = b_.getvalue()
    last = st.session_state.get("log", pd.DataFrame(columns=core.LOG_COLUMNS))
    mine = last[(last["incident"] == str(pick)) & (last["user"] == ev["user"])]
    note_ = "" if mine.empty else f"{mine.iloc[-1]['decision']} (recorded {mine.iloc[-1]['recorded_at']})" + (f": {mine.iloc[-1]['note']}" if mine.iloc[-1]["note"] else "")
    st.download_button("Download the incident report (PDF)", core.incident_pdf(ev, story, tags, detail.copy(), png, note_),
                       file_name=f"incident_{pick}_{ev['user']}.pdf", mime="application/pdf", type="primary")


def respond(pick, ev, split, method, k, gap):
    """Simulated response: the analyst records a decision; confirmed accounts go on a block list that can be downloaded.
    Nothing is sent to any real system."""
    if "log" not in st.session_state:
        st.session_state["log"] = pd.DataFrame(columns=core.LOG_COLUMNS)
    st.markdown('<div class="callout" style="margin-bottom:12px"><b>Simulation.</b> A decision here changes nothing on any network. It builds a decision '
                'log and a block list that an identity team could act on after its own checks; the application never blocks an account by itself.</div>',
                unsafe_allow_html=True)
    left, right = st.columns([1.1, 1], gap="medium")
    with left:
        with st.form(f"decide_{pick}"):
            choice = st.radio("Decision on this incident", core.DECISIONS, index=0)
            note_ = st.text_input("Note (what you checked, why)", max_chars=300)
            go = st.form_submit_button("Record the decision", type="primary")
        if go:
            if choice == core.DECISIONS[0]:
                st.warning("Choose a decision first.")
            else:
                row = {"recorded_at": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "incident": str(pick), "user": ev["user"],
                       "account_type": ev["account_type"], "from": core.when(ev["start"]), "to": core.when(ev["end"]), "period": split,
                       "method": method, "alerts_per_day": str(k), "gap_hours": str(gap), "seed": str(SEED), "decision": choice, "note": note_}
                st.session_state["log"] = pd.concat([st.session_state["log"], pd.DataFrame([row])], ignore_index=True)
                st.success(f"Recorded: {choice} for {ev['user']}.")
    log = st.session_state["log"]
    bl = core.block_list(log)
    with right:
        kpis([{"label": "Decisions recorded", "value": f"{len(log)}"},
              {"label": "On block list", "value": f"{len(bl)}", "tone": "amber"},
              {"label": "Closed benign", "value": f"{int((log['decision'] == core.DECISIONS[1]).sum()) if len(log) else 0}", "tone": "teal"}])
        if len(bl):
            label("Block list (simulated)")
            table(bl)
            download(bl, "block_list.csv", "Download the block list")
        up = st.file_uploader("Continue from an earlier decision log", type=["csv"], key="log_upload")
        if up is not None and st.button("Load it"):
            try:
                st.session_state["log"] = core.read_log(up)
                st.success(f"Loaded {len(st.session_state['log'])} decisions.")
            except ValueError as err:
                st.error(f"The file could not be loaded: {err}")
    if len(log):
        with st.expander(f"Decision log ({len(log)})", expanded=False):
            table(log.iloc[::-1])
            download(log, "decision_log.csv", "Download the decision log")


def attack_paths():
    head("Investigate", "Attack paths", "Candidate attack paths: logins between computers inside incidents, joined into campaigns for an analyst to check")
    if not core.has_edges():
        st.warning("The interactive view needs the logins between computers in app_data (run scripts/export_app_data.py). The saved results are shown below.")
        t = core.reconstruction_table()
        if t is not None:
            table(t)
        g = core.RESULTS / "step8_graphs"
        for name, cap in (("isolation_campaign_2.png", "User U3005: computer C17693 logs in to many computers through new login pairs (red: red team logins)"),
                          ("isolation_campaign_3.png", "User U218: the same source computer used with a different account"),
                          ("isolation_campaign_1.png", "The campaign with the most red team logins: most of its logins come from users without a red team label, joined through shared computers (the failure case)")):
            if (g / name).exists():
                st.image(str(g / name), caption=cap, width="stretch")
        return
    sc, _ = model(SEED)
    e, pop, red = edges()
    with filter_bar("ap"):
        c = st.columns([1.2, 1.2, 1.1, 1, 1.3])
        split = c[0].selectbox("Period", list(core.SPLITS), format_func=core.SPLITS.get, index=1)
        method = c[1].selectbox("Method", list(METHODS), format_func=METHODS.get)
        k = c[2].select_slider("Alerts per day", [100, 250, 500, 1000], value=1000)
        gap = c[3].slider("Gap (hours)", 1, 24, 6)
        hub = c[4].slider("Busy-computer limit", 5, 500, 50, help="Computers used by more users than this are skipped when joining: very busy computers (servers) would join everyone with everyone.")
        c2 = st.columns(2)
        join = c2[0].segmented_control("Join two incidents when", ["source", "arrive"], default="source",
                                       format_func={"source": "same starting computer (default)", "arrive": "one arrives, the other leaves"}.get,
                                       help="Joining on a shared source computer was chosen on the validation days after Review-2. With exact-second joining it passes that test only together with strong edges (report Section 8.13).") or "source"
        use = c2[1].segmented_control("Join through", ["strong", "new"], default="strong",
                                      format_func={"strong": "strong evidence only (default)", "new": "any new login pair (earlier version)"}.get,
                                      help=f"Strong evidence: a new login pair that succeeded, to a computer that at most {core.RARE_USERS} users reached "
                                           "in the training days. Chosen on the validation days after the external review.") or "strong"
    a = core.alerts(sc, split, method, k)
    linked, _ = core.incidents(a, gap)
    m, ee, ct = core.campaigns(linked, e, pop, red, split, gap, hub, join, use)
    links = ct.attrs.get("links")
    items = []
    if SHOW_TRUTH:
        if m["red_edges"]:
            items.append({"label": "Red team logins recovered", "value": f"{m['red_edges_found']}<small> / {m['red_edges']}</small>", "tone": "amber",
                          "bar": m["edge_recall"], "sub": f"{100 * m['edge_recall']:.0f}% of logins between computers"})
        else:
            items.append({"label": "Red team logins recovered", "value": "–", "sub": "none between computers in this period"})
        items.append({"label": "Red team share of strong edges", "value": f"{100 * m['strong_precision']:.1f}%" if m.get("strong_edges") else "–",
                      "sub": f"{100 * m['precision_new_pair_edges']:.1f}% of all new pairs", "tone": "amber",
                      "tip": "How much of the strongest evidence is attack activity (precision), against all new login pairs."})
    items += [{"label": "Multi-incident campaigns", "value": f"{m['campaigns_multi']}", "tone": "teal"},
              {"label": "Largest campaign", "value": f"{m['largest_campaign_incidents']}<small> incidents</small>"}]
    kpis(items)
    order = ct.sort_values(["red_edges", "incidents"] if SHOW_TRUTH else ["incidents", "edges"], ascending=False).head(200).reset_index(drop=True)
    out = pd.DataFrame({"Campaign": order["campaign"], "Incidents": order["incidents"], "Users": order["users"], "Computers": order["hosts"], "Logins": order["edges"],
                        "Links": order["links"], "Lower-confidence links": order["lower_links"]})
    if SHOW_TRUTH:
        out["Red team logins"] = order["red_edges"].to_numpy()
    label("Campaigns", tip("Click a row to draw it below."))
    nc = {c_: st.column_config.NumberColumn(width=68) for c_ in out.columns}
    nc["Red team logins"] = st.column_config.NumberColumn("Red team", width=78)
    nc["Campaign"] = st.column_config.NumberColumn("#", width=56)
    nc["Lower-confidence links"] = st.column_config.NumberColumn("Lower conf.", width=86,
                                                                help=f"Links whose times are whole hours, that fall in the same second, or that go through a computer "
                                                                     f"more than {core.SHARED_USERS} users used in training: the two incidents may be unrelated.")
    ev_tbl = table(out, height=300, column_config=nc, on_select="rerun", selection_mode="single-row", key=f"ap_tbl_{split}_{method}_{k}_{gap}_{hub}_{join}")
    rs = ev_tbl.selection.rows if ev_tbl is not None and hasattr(ev_tbl, "selection") else []
    pick = int(out.loc[rs[0] if rs else 0, "Campaign"])
    steps = core.campaign_steps(ee, pick)
    # full width: a hop map reads left to right (start computer, computers reached, where they go on to)
    label(f"Campaign {pick} · where its new logins start and what they reach" + (" · red: red team" if SHOW_TRUTH else ""))
    fig = core.draw_graph(steps, "", SHOW_TRUTH, dark=not PRINT)
    if fig is not None:
        st.pyplot(fig)
    exact = "event_time" in steps.columns and steps["event_time"].notna().all()
    tl = pd.DataFrame({"Time": steps["event_time"].map(core.when_exact) if exact else steps["window"].map(core.when),
                       "User": steps["user"], "From computer": steps["src_host"], "To computer": steps["dst_host"],
                       "New pair": steps["new_pair"].map({True: "yes", False: ""})})
    if "success" in steps.columns:
        tl["Logins"] = steps["success"].map({True: "", False: "failed only"}).to_numpy()
    if exact and "first_ok_time" in steps.columns:
        later = steps["success"].astype(bool) & (steps["first_ok_time"] > steps["first_time"])
        tl["First attempt"] = np.where(later, steps["first_time"].map(core.when_exact), "")   # only where it came before the first success
    if "strong" in steps.columns:
        tl["Evidence"] = steps["strong"].map({True: "strong", False: ""}).to_numpy()
    if SHOW_TRUTH:
        tl["Red team"] = steps["red"].map({1: "Attack", 0: ""}).to_numpy()
    with st.expander(f"Timeline of campaign {pick} ({len(tl):,} logins, " + ("by the second of the first successful login; failed-only pairs by their first attempt)" if exact else "by hour; the order inside an hour is not known)")):
        table(badges(tl.head(2000)))
        download(tl, f"campaign_{pick}.csv")
    if links is not None and len(links):
        lk = links[links["campaign"] == pick]
        if len(lk):
            def when_(col):                                 # each link is timed on its own: seconds, or whole hours
                return [core.when_exact(v) if x else core.when(int(v // 3600)) for v, x in zip(lk[col], lk["exact"])]
            lt = pd.DataFrame({"Incident": lk["incident"], "Joined to": lk["incident2"], "Through computer": lk["host"],
                               "How": lk["rule"].map({"arrive": "one arrives, the other leaves", "source": "both leave it"}),
                               "First login": when_("t"), "Second login": when_("t2"),
                               "Confidence": lk["confidence"], "Why lower": lk["reason"]})
            with st.expander(f"Links that join campaign {pick} ({len(lk)}, {int((lk['confidence'] == 'lower').sum())} lower-confidence)"):
                table(lt)
    note("These are candidate paths, not confirmed attack sequences. Even when the attackers are gathered into one campaign, most of its "
         "logins carry no red team label: on the test days about 1 to 3% are red team logins at 1,000 alerts a day, "
         "2 to 6% at 100. Among strong edges the red team share is about 9% on the test days "
         "(results/step8b_report.md), still far from certain. A campaign is a lead to investigate, not a finished attack story.")


def user_profiles():
    head("Investigate", "User profiles", "Each account compared with its own normal behaviour from the training days")
    df = data()
    prof, tprof, act = profiles()
    users = sorted(df["user"].unique())
    want = st.session_state.pop("profile_user", None)
    default = users.index(want) if want in users else (users.index("U3005") if "U3005" in users else 0)
    with filter_bar("up"):
        user = st.selectbox("Account", users, index=default)
    d, z = core.user_hours(df, user, prof, tprof)
    p = prof.loc[user] if user in prof.index else None
    items = [{"label": "Account type", "value": E(str(d["account_type"].iloc[0]))},
             {"label": "Training hours", "value": f"{int(p['n_train_hours'])}" if p is not None else "0",
              "tip": "Hours on days 0 to 7. Accounts with fewer than 10 borrow the profile of their account type."},
             {"label": "Later hours", "value": f"{int(d['split'].isin(['val', 'test']).sum())}", "sub": "validation and test"}]
    if SHOW_TRUTH:
        items.append({"label": "Red team hours", "value": f"{int(d['label_relaxed'].sum())}", "tone": "amber"})
    kpis(items)
    left, right = st.columns(2, gap="medium")
    with left:
        label("Usual hours of activity · training days")
        if user in act.index:
            h = act.loc[user].rename("share").reset_index()
            h.columns = ["hour", "share"]
            st.altair_chart(chart_cfg(alt.Chart(h).mark_bar(color=C["blue"], cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
                x=alt.X("hour:O", title="hour of day", axis=alt.Axis(labelAngle=0)), y=alt.Y("share:Q", title="share of hours", axis=alt.Axis(format="%")))
                .properties(height=230)), width="stretch")
    with right:
        label("Usual values in a training hour · median")
        if p is not None:
            med = pd.DataFrame({"Feature": [core.LABELS[f] for f in core.PROFILE_FEATURES],
                                "Usual value": [core.fmt(round(float(np.expm1(p[f + "_med"])) if f not in core.NO_LOG else float(p[f + "_med"]), 2)) for f in core.PROFILE_FEATURES]})
            table(med, height=250)
    label("How unusual each later hour was for this account", tip("Mean of the three largest upward deviations from the account's own median, in robust spreads."))
    ev = d[d["split"].isin(["val", "test"])].copy()
    ev["Hour"] = ev["window"].map(core.when)
    ev["kind"] = ev["label_relaxed"].map({1: "attack hour", 0: "other hour"}) if SHOW_TRUTH else "hour"
    chart = alt.Chart(ev).mark_circle(size=42, opacity=0.85).encode(
        x=alt.X("window:Q", title=None, scale=alt.Scale(domain=[8 * 24, 16 * 24], nice=False),
                axis=alt.Axis(values=list(range(8 * 24, 16 * 24 + 1, 24)), labelExpr="'Day ' + floor(datum.value / 24)")), y=alt.Y("profile_score:Q", title="profile score"),
        color=alt.Color("kind:N", title=None, scale=alt.Scale(domain=["attack hour", "other hour"], range=[C["amber"], C["blue_soft"]]) if SHOW_TRUTH else alt.Undefined),
        tooltip=[alt.Tooltip("Hour:N"), alt.Tooltip("profile_score:Q", format=".1f", title="profile score")]).properties(height=250)
    st.altair_chart(chart_cfg(chart), width="stretch")
    top = ev.sort_values("profile_score", ascending=False).head(15)
    zt = z.loc[top.index]
    out = pd.DataFrame({"Time": top["window"].map(core.when), "Profile score": top["profile_score"].astype("float64").round(1),
                        "What was unusual": [[f"{SHORT.get(core.LABELS[k_], core.LABELS[k_])} {v:.1f}×" for k_, v in zt.loc[i, core.PROFILE_FEATURES].sort_values(ascending=False).head(3).items() if v > 1]
                                             for i in top.index]})
    if SHOW_TRUTH:
        out.insert(2, "Label", top["label_relaxed"].map({1: "ATTACK", 0: ""}).to_numpy())
    label("Most unusual hours")
    table(badges(out), column_config={"Profile score": st.column_config.NumberColumn(format="%.1f", width=110), "What was unusual": st.column_config.ListColumn("What was unusual (× usual spread)", width="large")})
    note("On its own the profile score is a weak detector on this data (Evaluation page).")


def evaluation():
    head("Model", "Evaluation", "Train days 0–7 · choices on days 8–11 · results on days 12–15 · setup A: labels are not a model input, but they chose the sample")
    tabs = st.tabs(["Forest and rule", "Log sources", "Features", "Attack paths", "Profiles"])
    with tabs[0]:
        kpis([{"label": "ROC-AUC, forest", "value": "0.718", "sub": "± 0.031"}, {"label": "ROC-AUC, rule", "value": "0.820", "sub": "± 0.016", "tone": "teal"},
              {"label": "Found at 1,000/day, real scale", "value": "18.2%", "sub": "both methods", "tone": "amber"},
              {"label": "Alerts per real hit", "value": "≈160", "sub": "both methods"}])
        table(core.five_seed_table())
        note("A bootstrap over users confirms the ROC-AUC difference (0.090, interval 0.007 to 0.191) but finds no clear difference in the true positive rate at 1% false positives.")
    with tabs[1]:
        t = core.ablation_table()
        table(t)
        st.altair_chart(chart_cfg(alt.Chart(t).mark_bar(color=C["blue"], cornerRadiusTopRight=2, cornerRadiusBottomRight=2).encode(
            x=alt.X("Found at 1,000 a day (%):Q"), y=alt.Y("Variant:N", sort="-x", title=None, axis=alt.Axis(labelLimit=320))).properties(height=230)), width="stretch")
        note("Logins alone rank best overall, but all four sources together put the most attack hours into a daily list of 1,000.")
    with tabs[2]:
        f = core.feature_scan().melt(id_vars=["feature", "direction"], value_vars=["auc_val", "auc_test"], var_name="period", value_name="ROC-AUC")
        f["period"] = f["period"].map({"auc_val": "validation", "auc_test": "test"})
        f["feature"] = f["feature"].map(core.LABELS)
        st.altair_chart(chart_cfg(alt.Chart(f).mark_bar(clip=True).encode(y=alt.Y("feature:N", sort="-x", title=None, axis=alt.Axis(labelLimit=320)),
                        x=alt.X("ROC-AUC:Q", scale=alt.Scale(domain=[0.3, 0.95])), color=alt.Color("period:N", title=None, scale=alt.Scale(range=[C["blue"], C["muted"]])),
                        yOffset="period:N").properties(height=620)), width="stretch")
        note("Each feature scored on its own. The login host counts carry most of the signal; the flow ratio features sit at chance (0.5).")
    with tabs[3]:
        t = core.reconstruction_table()
        if t is not None:
            table(t)
        note("Every attack login recovered inside an incident is a login pair never seen in training, but only 1 to 2% of new pairs are attacks.")
    with tabs[4]:
        table(core.profile_table())
        note("Profiles rank hours fairly well overall but find few attacks at the alert budget. A first version without a minimum spread scored higher "
             "because of a numerical artefact; both runs are kept in the results.")


def score_data():
    head("Model", "Score your data", "Upload user-hour records in the 26-feature format and score them with the trained forests")
    df = data()
    _, bundles = model(SEED)
    tpl = core.template(df)
    with filter_bar("sd"):
        c = st.columns([2, 1, 1], vertical_alignment="bottom")
        up = c[0].file_uploader("CSV file with user-hour records", type=["csv"])
        with c[1]:
            download(tpl, "template_user_hours.csv", "Download the template", width="stretch",
                     help="25 real records from the test days, in the exact format the model expects.")
        use_tpl = c[2].button("Score the template instead", width="stretch")
    try:
        src = core.read_csv_upload(up) if up is not None else (tpl if use_tpl else None)
    except ValueError as err:
        st.error(f"The file could not be read: {err}")
        return
    if src is None:
        note("Each row needs a user name, an account type (human or machine) and the 26 feature columns, up to 5,000 rows per file. Uploaded rows are not stored and the model is not retrained on them.")
        return
    try:
        res = core.score_upload(src, df, bundles)
    except ValueError as err:
        st.error(f"The file could not be scored: {err}")
        return
    st.success(f"Scored {len(res):,} records.")
    out = res[[c for c in ("user", "account_type", "day", "hour") if c in res.columns]].copy()
    out["Score"] = [core.score_txt(x, top_of("forest")) for x in res["score"]]
    out["How rare"] = core.rarity(res, bundles)
    out["New destination computers"] = res["new_destinations"].astype(int)
    out["Behavioural deviation"] = [reason_chips(r) for r in res["reasons"]]
    table(out, column_config={"Score": st.column_config.TextColumn(width=80),
                              "Behavioural deviation": st.column_config.ListColumn(width="large")})
    exp = out.copy(); exp["Behavioural deviation"] = res["reasons"].to_numpy(); exp["Score"] = res["score"].astype("float64").round(4).to_numpy()
    download(exp, "scored_user_hours.csv", "Download the scores")


@st.cache_data(show_spinner="Working out the catch rates ...")
def workload_table(seed_: int, split: str, budgets: tuple):
    sc, _ = model(seed_)
    return core.workload(sc, split, budgets)


def workload_page():
    head("Investigate", "Analyst workload", "What a team of a given size would catch each day, at real-network scale")
    with filter_bar("wl"):
        c = st.columns(4)
        analysts = c[0].number_input("Analysts", min_value=1, max_value=50, value=2)
        hours = c[1].number_input("Hours a day on alerts", min_value=1, max_value=12, value=6)
        minutes = c[2].number_input("Minutes per alert", min_value=1, max_value=60, value=5)
        split = c[3].selectbox("Period", list(core.SPLITS), format_func=core.SPLITS.get, index=1)
    k = max(1, int(analysts * hours * 60 // minutes))
    grid = tuple(sorted({10, 25, 50, 100, 250, 500, 1000, 2000, 5000, k}))
    w = workload_table(SEED, split, grid)
    cur = w[w["k"] == k].set_index("method")
    total = int(cur["total"].iloc[0])
    ph = cur.loc["forest", "per_hit"]
    kpis([{"label": "Alerts the team can check", "value": f"{k:,}", "sub": f"{analysts} × {hours} h × 60 ÷ {minutes} min, per day"},
          {"label": "Caught, Isolation Forest", "value": f"{cur.loc['forest', 'found']:.0f}<small> / {total}</small>", "tone": "amber",
           "bar": cur.loc["forest", "recall"], "sub": f"{100 * cur.loc['forest', 'recall']:.1f}% of attack hours"},
          {"label": "Caught, new-host rule", "value": f"{cur.loc['rule', 'found']:.0f}<small> / {total}</small>",
           "bar": cur.loc["rule", "recall"], "sub": f"{100 * cur.loc['rule', 'recall']:.1f}% of attack hours"},
          {"label": "Alerts per real hit, forest", "value": f"{ph:,.0f}" if ph != float("inf") else "–",
           "tip": "Alerts counted at real-network scale: each sampled normal account stands for about 3.9 (human) or 18 (machine) accounts."}])
    label("Attack hours caught by daily budget")
    chart = alt.Chart(w.assign(Method=w["method"].map(METHODS), Share=w["recall"] * 100)).mark_line(point=True, strokeWidth=2.5).encode(
        x=alt.X("k:Q", scale=alt.Scale(type="log"), title="alerts checked per day (log axis)"), y=alt.Y("Share:Q", title="attack hours caught (%)"),
        color=alt.Color("Method:N", title=None, scale=alt.Scale(domain=list(METHODS.values()), range=[C["amber"], C["teal"]])),
        tooltip=["Method", alt.Tooltip("k:Q", title="alerts a day"), alt.Tooltip("Share:Q", format=".1f", title="caught (%)")])
    rule = alt.Chart(pd.DataFrame({"k": [k]})).mark_rule(strokeDash=[4, 4], color=C["muted"]).encode(x="k:Q")
    st.altair_chart(chart_cfg((chart + rule).properties(height=360)), width="stretch")
    note("For the model seed chosen in the sidebar. The report gives the mean of five seeds (at 1,000 alerts a day: 18.2% for both methods).")


def glossary(text: str, rows: bool = False):
    """Render '**Term.** text' paragraphs as a grid of short cards (or label/value rows for the model card)."""
    items = []
    for para in [x.strip() for x in text.strip().split("\n\n") if x.strip()]:
        m = re.match(r"\*\*(.+?)\.\*\*\s*(.*)", para, re.S)
        term, body = (m.group(1), m.group(2)) if m else ("", para)
        body = E(body)
        body = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", body)
        body = re.sub(r"\*(.+?)\*", r"<i>\1</i>", body)
        items.append((E(term), body))
    if rows:
        st.markdown('<div class="mcard">' + "".join(f'<div class="mrow"><div class="mterm">{t}</div><div>{b}</div></div>' for t, b in items) + "</div>",
                    unsafe_allow_html=True)
    else:
        st.markdown('<div class="gloss">' + "".join(f'<div class="gcard"><div class="gterm">{t}</div><div>{b}</div></div>' for t, b in items) + "</div>",
                    unsafe_allow_html=True)


def guide():
    head("Model", "Guide", "What every number in this application means, and the model card")
    t1, t2 = st.tabs(["How to read this application", "Model card"])
    with t1:
        glossary("""
**User-hour.** Everything one account did in one hour: its logins, programs, DNS lookups and network connections. Each user-hour is described by 26 numbers and gets its own score, so one user can appear several times.

**Score.** How rare the hour is compared with the normal training hours (days 0 to 7) of its account type. A score of 2 means only 1 training hour in 100 looked as unusual, 3 means 1 in 1,000, and so on. **How rare** says the same in words. The scale stops at the same value, 4.90, for human and machine accounts: that is the top for the type with fewer training hours (78,782 machine hours; humans have 221,227), so neither type can outrank the other only because it had more training hours. Hours at the top are ordered by how far past it the forest puts them. **How rare** is always measured against the hour's own account type: "beyond every training hour" means not one training hour of that type looked as unusual.

**Rank.** The place of an hour in its own day, sorted by score. Rank 1 is the most unusual hour of that day. Only the top *k* hours of each day become alerts.

**Behavioural deviation.** The three features of the hour furthest from the average training hour of its account type, in standard deviations (σ). +3σ is already rare; +9σ is very far from normal. It says what is unusual about the hour. It is not a feature attribution: the forest uses all 26 features together, and the feature furthest from normal is not always the one that moved the score most. DNS and flow logs carry no user name, so a computer's DNS and flow activity in an hour counts for every user on that computer; the alert panel says when the computers behind that evidence were shared.

**New-host rule.** The baseline: rank each hour by the number of computers the user logged in to that hour and never used during training. A model is only worth using if it does better than this.

**BOTH.** Shown in the Rule column of the forest's alert queue (and in the Forest column of the rule's queue). It means the other method also puts the hour in its own top *k* of the same day, so two different ways of looking at the hour agree. An empty cell means only the chosen method flags it. Agreement is not proof of an attack: the two methods catch partly different attack hours, and most hours that both flag carry no red team label. One queue fed by both methods in turn, at the same number of alerts a day, gives no consistent gain: 19.3% of attack hours against 18.2% on the test days (within the spread of the seeds), but fewer than the rule alone on the validation days and in the label-free check.

**Incident.** Alerts of the same user less than the chosen gap apart (6 hours by default), joined into one item to review. Opening one shows a short story in plain words, suggested ATT&CK tags, the hours and logins, a PDF report and the analyst's decision.

**ATT&CK suggestion.** A MITRE ATT&CK tactic or technique that the evidence of an incident resembles, for example many logins to computers new to the account (T1021 Remote Services). It is a hypothesis for the analyst, not a detected technique. Each suggestion shows its attack association rate: the share of incidents given the same suggestion that held a red team hour on the test days. That is an association with attack-containing incidents; the data does not say which technique each red team event used. Only the two lateral movement suggestions are well above the base rate (1.7%); the others are marked low confidence and hidden until asked for.

**Analyst decision and block list.** A simulation of the response step: the analyst closes an incident as benign, marks it to monitor, or confirms it, and confirmed accounts go on a block list that can be downloaded. Nothing is sent to any system, and the application never blocks anyone by itself.

**Score replay.** Recorded days played back hour by hour, as a live system would have seen them; it is a replay of history, not live data. By default the hours that pass a threshold fixed on the validation days join a queue, and the team takes at most the chosen number a day, highest score first, so a day never goes over its budget; an hour waits about three hours on average and is dropped after 24. The earlier version, a fixed threshold alone, is still available: on the test days it raised 2.0 to 2.4 times the aimed number of alerts (1.4 to 2.3 times as many as on the validation days). At 1,000 alerts a day the queue catches 42 of the 135 test attack hours, about as many as the daily top 1,000 picked after each day had ended (43).

**Attack path.** A candidate path for an analyst to check, not a confirmed attack sequence: the logins between computers inside incidents. A login pair the user never used in training is marked as new; red team logins are almost always new pairs. A pair whose logins all failed is an attempt, not a move, and is folded into a dotted box. A **strong** edge is a new pair that succeeded and reaches a computer that at most 10 users used in training; about 9% of strong edges are red team logins on the test days, against about 1% of all new pairs. Incidents whose strong edges leave the same computer within the gap are joined into one campaign (the earlier joining through any new pair can still be chosen). Joining works on exact seconds: a computer counts as reached at the first successful login to it, and a login that leaves it must start at or after that. The map reads left to right: the computer the logins start from, the new computers it reaches (with the time of each pair's first successful login, counted from the first one on the map, to the minute, taken from the raw log), and where a reached computer goes on to. Logins the user already made in training are folded into one grey box. A campaign with more than four starting computers is too big to draw login by login, so it is shown as a summary: the new logins from each starting computer, and the first computers reached from the one with the most red team logins (or the most logins when the labels are hidden).

**ROC-AUC.** The chance that a random attack hour scores higher than a random normal hour. 0.5 is guessing, 1.0 is perfect.

**Real-network scale.** The sample keeps all 98 attackers but only 2,500 of the 16,785 normal accounts active on day 0, so each sampled normal account is counted as the accounts like it that were not sampled. Without this the results look better than they are.

**Seed.** The starting number for the forest's random choices. The same seed always gives the same forest; the reports average seeds 42 to 46.

**Red team labels.** Which hours the attackers were active. The model never sees them as an input, and they can be hidden with the switch in the sidebar. They were used in preparing the main experiment, though: all 98 red team users were put into the sample (label-informed sampling), and the 24 training hours that match red team records were left out of training and of the "usual behaviour" references (training purification). A label-free check repeats the experiment without either (red team users enter only by chance, nothing is left out): the rule stays at about 18% of attack hours found at real-network scale, but the forest falls to about 11%. The check is an emulation inside the existing sample, not a fully independent experiment: it keeps the same 2,500 randomly chosen users and only decides at random which red team users stay in.

**Account type.** Human or machine is decided by the account name: names ending in $ and a few built-in service names count as machine accounts, all others as human. This is a naming convention of this dataset, not something the system learns; a service account with an ordinary name would be counted as human.
""")
    with t2:
        glossary(rows=True, text="""
**What it is for.** Helping a security analyst find, inside the logs of an enterprise network, the hours where an account behaves unusually, see what is unusual about them, and follow a possible attacker from computer to computer. It suggests where to look; a person decides.

**What it is not for.** Blocking accounts or computers on its own: at the size of the real network there are about 160 alerts for every real attack hour. Judging a person without an analyst checking the evidence. Use on another network without training it again on that network's normal behaviour.

**Data.** LANL Cyber1 (Los Alamos National Laboratory): real, anonymised logs of logins, programs, DNS lookups and network flows, with a red team attack. Days 0 to 15 and a sample of 2,598 users: all 98 red team users and 2,500 random normal accounts, 596,498 user-hours.

**Model.** Two Isolation Forests (human and machine accounts), 200 trees each, 1,024 hours per tree, trained without labels on days 0 to 7. Scores are calibrated against the training hours on one scale shared by both account types. This app trains the main experiment's configuration (setup A): the sample holds all 98 red team users (label-informed sampling), and the 24 training hours that match red team records are left out of training and of the usual-behaviour references (training purification). The label-free setups B to D, where the forest does worse, are in the report and in results/labelfree_report.md, not in this app.

**How it was tested.** Main-experiment settings chosen on days 8 to 11 before days 12 to 15 were read; the checks added later reuse the test days, so their test numbers are not blind. Five seeds (42 to 46). Normal accounts weighted to the full network. Compared with the new-host rule. Users resampled 300 times for confidence intervals.

**Results on the test days (mean of five seeds).** ROC-AUC 0.718 for the forest and 0.820 for the rule. At 1,000 alerts a day at real-network scale, both find 18.2% of the attack hours in the main experiment. In the label-free check (no red team file used before grading; an emulation inside the existing sample) the rule finds 17.6% and the forest 11.3% (mean of 20 random draws), so the forest's share depended on how the sample was prepared. Linking cuts the items to review by 62% (seed 42). Inside the forest's incidents, about half of the 268 red team logins between computers are recovered (49.8%; 136 with seed 42); with the rule's, 166 (62%). Keeping only strong edges, 38% are recovered and 9% of those edges are red team logins.

**Limits.** One kind of attack (lateral movement) in one network. 135 attack hours in the test days. Low precision. The forest does not beat a one-feature rule, and without the label-informed sample it falls behind it. Joining incidents gathers the attackers into common campaigns, but most logins in those campaigns carry no red team label. DNS and flow logs have no user name: in 99% of the flagged hours with such evidence, the computers behind it were shared with other users. Per-user profiles rank well but catch few attack hours at real-network scale. A threshold fixed on one period raises more alerts in the next, so live use needs the daily budget queue. A research prototype for analyst-assisted investigation, not a production system.

**Privacy.** The dataset is anonymised. The model does not use the red team labels as input (see Red team labels for how they shaped the sample). When the system is run on new logs, only hourly counts are kept, not names of websites or files.

**Version.** December 2026. Added after Review-2: incident card, simulated response, live replay, source-computer joining and the console interface. Added after a methodology review on 6 Dec 2026: label-free check, daily budget queue, strong edges and failed attempts, exact login times, shared-computer note, stricter upload checks. MCA Project Work 25PRJ312, AMC Engineering College. Pavan Kumar N, guide Dr. G. Kadiravan.
""")


# ------------------------------------------------------------------ navigation and sidebar
if live:
    live.ui = SimpleNamespace(head=head, kpis=kpis, label=label, table=table, note=note, tip=tip, E=E, C=C, filter_bar=filter_bar,
                              chart_cfg=chart_cfg, MARK=MARK)
LIVE_UP = live.service_up() if live else False   # the live dashboard opens first when the live service runs
P_OVERVIEW = st.Page(overview, title="Overview", icon=":material/dashboard:", url_path="overview", default=HAVE_DATA and not LIVE_UP)
P_ALERTS = st.Page(alert_queue, title="Alert queue", icon=":material/warning:", url_path="alert-queue")
P_REPLAY = st.Page(live_replay, title="Score replay", icon=":material/play_circle:", url_path="live-replay")   # address kept for bookmarks
P_INCIDENTS = st.Page(incidents_page, title="Incidents", icon=":material/stacks:", url_path="incidents")
P_PATHS = st.Page(attack_paths, title="Attack paths", icon=":material/share:", url_path="attack-paths")
P_PROFILES = st.Page(user_profiles, title="User profiles", icon=":material/person_search:", url_path="user-profiles")
P_WORKLOAD = st.Page(workload_page, title="Analyst workload", icon=":material/groups:", url_path="analyst-workload")
P_EVAL = st.Page(evaluation, title="Evaluation", icon=":material/monitoring:", url_path="evaluation")
P_SCORE = st.Page(score_data, title="Score your data", icon=":material/upload_file:", url_path="score-your-data")
P_GUIDE = st.Page(guide, title="Guide", icon=":material/help:", url_path="guide")
SECTIONS = {"MONITOR": [P_OVERVIEW, P_ALERTS, P_REPLAY, P_INCIDENTS], "INVESTIGATE": [P_PATHS, P_PROFILES, P_WORKLOAD],
            "MODEL": [P_EVAL, P_SCORE, P_GUIDE]}
if not HAVE_DATA:
    P_NODATA = st.Page(no_data, title="Research data missing", icon=":material/error:", url_path="research-data", default=live is None)
    SECTIONS = {"RESEARCH": [P_NODATA]}

# Live pages (operational beta): the service on your own network. They need a sign-in; the research pages above do not.
LIVE_PAGES = []
if live:
    P_LIVE = st.Page(live.dashboard, title="Live dashboard", icon=":material/sensors:", url_path="live", default=LIVE_UP or not HAVE_DATA)
    live.pages = {"start": st.Page(live.start_page, title="Getting started", icon=":material/rocket_launch:", url_path="live-start"),
                  "search": st.Page(live.search_page, title="Search", icon=":material/search:", url_path="live-search"),
                  "alerts": st.Page(live.alerts_page, title="Alert centre", icon=":material/notifications:", url_path="live-alerts"),
                  "incidents": st.Page(live.incidents_page, title="Live incidents", icon=":material/assignment_late:", url_path="live-incidents"),
                  "paths": st.Page(live.paths_page, title="Live attack paths", icon=":material/route:", url_path="live-paths"),
                  "notes": st.Page(live.notifications_page, title="Notifications", icon=":material/inbox:", url_path="live-notifications"),
                  "events": st.Page(live.events_page, title="Event explorer", icon=":material/manage_search:", url_path="live-events"),
                  "sources": st.Page(live.sources_page, title="Devices and sources", icon=":material/devices:", url_path="live-sources"),
                  "rules": st.Page(live.rules_page, title="Detection rules", icon=":material/rule:", url_path="live-rules"),
                  "people": st.Page(live.people_page, title="People and devices", icon=":material/badge:", url_path="live-people"),
                  "users": st.Page(live.users_page, title="Users", icon=":material/manage_accounts:", url_path="live-users"),
                  "health": st.Page(live.health_page, title="System health", icon=":material/monitor_heart:", url_path="live-health"),
                  "settings": st.Page(live.settings_page, title="Settings", icon=":material/tune:", url_path="live-settings")}
    LIVE_PAGES = [P_LIVE, *live.pages.values()]
    live.PAGEREF["live"] = P_LIVE
current = st.navigation(LIVE_PAGES + [p for ps in SECTIONS.values() for p in ps], position="hidden")
if live:
    live.css()
    # Sign-in first (10 Dec 2026): while the live service runs, someone who is not signed in sees only the sign-in card,
    # whatever address they opened; after signing in they land on that address. When the service is down nobody can sign
    # in, so the research pages stay open as before.
    if live.needs_sign_in():
        live.signin()
        st.stop()
    live.first_visit(current.url_path)

# The menu, grouped by what an analyst is doing (redesign brief, section 9). Getting started opens by itself once,
# after a person's first sign-in, and otherwise waits under Help.
NAV_GROUPS = []
if live:
    lp = live.pages
    NAV_GROUPS = [("OPERATIONS", [P_LIVE, lp["alerts"], lp["incidents"], lp["paths"], lp["events"], lp["notes"], lp["search"]]),
                  ("DETECTION", [lp["rules"], lp["sources"], lp["people"]]),
                  ("ADMINISTRATION", [lp["users"], lp["health"], lp["settings"]]),
                  ("HELP", [lp["start"]])]

with st.sidebar:
    st.markdown(f'<div class="brand">{MARK}<div><b>LATERAL</b><span>ATTACK CONSOLE</span></div></div>', unsafe_allow_html=True)
    if live:
        live.sidebar()
        for n, (sec, pages_) in enumerate(NAV_GROUPS):
            shown = [pg for pg in pages_ if not (pg is live.pages["users"] and not live.can("users:manage"))   # administrators only
                     and not (pg is live.pages["people"] and not live.can("identities:read"))]                  # analysts and admins
            if not shown:
                continue
            st.markdown(f'<div class="navsec">{sec}' + ('<span class="livepill">LIVE · BETA</span>' if n == 0 else "") + '</div>',
                        unsafe_allow_html=True)
            for pg in shown:
                st.page_link(pg, label=pg.title, icon=pg.icon)
    research = [p for ps in SECTIONS.values() for p in ps]
    with st.expander("Research · LANL Cyber1", icon=":material/science:",
                     expanded=live is None or current.url_path in {p.url_path for p in research}):   # opens on a research page
        for sec, pages in SECTIONS.items():
            st.markdown(f'<div class="navsec">{sec}</div>', unsafe_allow_html=True)
            for pg in pages:
                st.page_link(pg, label=pg.title, icon=pg.icon)
        st.divider()
        SEED = st.selectbox("Model seed", [42, 43, 44, 45, 46], key="seed",
                            help="The forests are trained in this session. Each seed gives a slightly different forest; the report averages five seeds.")
        st.caption("Model in this app: the main experiment (setup A). Its sample holds all 98 red team users (label-informed "
                   "sampling), and the 24 red team training hours are left out of training (training purification). The label-free "
                   "results (setups B to D, an emulation inside the same sample) are in the report, Section 8.16.")
        SHOW_TRUTH = st.toggle("Show red team labels", value=True, key="show_truth",
                               help="The model never takes the labels as input; here they only mark the alerts. How the label file shaped the sample is in the Guide, under Red team labels.")
    st.markdown('<div class="foot">MCA Project Work 25PRJ312<br>AMC Engineering College<br>Pavan Kumar N · Guide Dr. G. Kadiravan</div>', unsafe_allow_html=True)

st.session_state["live_page"] = None                # a live page sets its own name; research pages leave it empty
current.run()
