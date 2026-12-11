"""Chunked, memory-safe readers for the LANL files."""
from __future__ import annotations
from collections import Counter
from pathlib import Path
from typing import Iterator, Optional, Sequence, Tuple
import zlib
import pandas as pd
from .schemas import SCHEMAS, NUMERIC, SECONDS_PER_DAY

_SUFFIXES = (".txt.gz", ".txt", ".csv.gz", ".csv")


def resolve_path(data_dir: str | Path, kind: str) -> Path:
    data_dir = Path(data_dir)
    for s in _SUFFIXES:
        p = data_dir / f"{kind}{s}"
        if p.exists():
            return p
    raise FileNotFoundError(
        f"No file for '{kind}' in {data_dir}. Found: {sorted(x.name for x in data_dir.glob('*'))}")


def iter_events(data_dir, kind: str, chunksize: int = 1_000_000,
                day_range: Optional[Tuple[int, int]] = None,
                stats: Optional[Counter] = None,
                assume_sorted: bool = True,
                columns: Optional[Sequence[str]] = None) -> Iterator[pd.DataFrame]:
    """Yield cleaned chunks of one log source.

    day_range: (first_day, last_day) inclusive, 0-based (day = time // 86400).
    assume_sorted: the LANL files are ordered by time, so reading stops once a
        chunk starts after the requested range. Set False to scan everything.
    stats: Counter updated with rows_read / rows_rejected / rows_kept.
    columns: optional subset of columns to load (time and numeric columns are always kept).
    """
    stats = stats if stats is not None else Counter()
    cols, num = SCHEMAS[kind], NUMERIC[kind]
    t_lo = t_hi = None
    if day_range is not None:
        t_lo, t_hi = day_range[0] * SECONDS_PER_DAY, (day_range[1] + 1) * SECONDS_PER_DAY
    usecols = None if columns is None else [c for c in cols if c in set(columns) | set(num)]
    reader = pd.read_csv(resolve_path(data_dir, kind), header=None, names=cols, usecols=usecols,
                         dtype=str, chunksize=chunksize, na_filter=False,
                         on_bad_lines="skip")
    it = iter(reader)
    while True:
        try:
            chunk = next(it)
        except StopIteration:
            break
        except (EOFError, zlib.error):
            # partial download: keep everything readable up to the cut-off
            stats["truncated"] = 1
            break
        stats["rows_read"] += len(chunk)
        for c in num:
            chunk[c] = pd.to_numeric(chunk[c], errors="coerce")
        ok = chunk[num].notna().all(axis=1)
        stats["rows_rejected"] += int((~ok).sum())
        chunk = chunk[ok].copy()
        if chunk.empty:
            continue
        chunk["time"] = chunk["time"].astype("int64")
        stats["max_time"] = max(stats.get("max_time", 0), int(chunk["time"].max()))
        if t_hi is not None:
            if assume_sorted and chunk["time"].min() >= t_hi:
                break
            chunk = chunk[(chunk["time"] >= t_lo) & (chunk["time"] < t_hi)]
        stats["rows_kept"] += len(chunk)
        if len(chunk):
            yield chunk


def read_redteam(data_dir) -> pd.DataFrame:
    """redteam.txt.gz is small, so it is loaded whole."""
    parts = list(iter_events(data_dir, "redteam", assume_sorted=False))
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=SCHEMAS["redteam"])
