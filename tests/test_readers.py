import gzip, subprocess, sys
from collections import Counter
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ifbaseline.ingest.readers import iter_events, read_redteam
from ifbaseline.normalise.accounts import split_user, account_type


def make(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts/make_sample_data.py"), "--out", str(tmp_path)], check=True)


def test_day_range_filters(tmp_path):
    make(tmp_path)
    st = Counter()
    df = pd.concat(iter_events(tmp_path, "auth", 5000, (1, 1), st))
    assert df["time"].between(86400, 2 * 86400 - 1).all() and st["rows_kept"] == len(df)


def test_bad_rows_counted(tmp_path):
    make(tmp_path)
    p = tmp_path / "dns.txt.gz"
    raw = gzip.decompress(p.read_bytes()).decode()
    p.write_bytes(gzip.compress((raw + "notatime,C1,C2\n").encode()))
    st = Counter()
    list(iter_events(tmp_path, "dns", 5000, None, st))
    assert st["rows_rejected"] == 1


def test_redteam_and_accounts(tmp_path):
    make(tmp_path)
    assert len(read_redteam(tmp_path)) == 8
    s = pd.Series(["U1@DOM1", "C5$@DOM1", "ANONYMOUS LOGON@C586", "SYSTEM@C1020"])
    assert account_type(split_user(s)["user"]).tolist() == ["human", "machine", "anonymous", "machine"]


def test_truncated_gzip_is_tolerated(tmp_path):
    make(tmp_path)
    p = tmp_path / "auth.txt.gz"
    p.write_bytes(p.read_bytes()[:-3000])
    st = Counter()
    df = pd.concat(iter_events(tmp_path, "auth", 2000, None, st))
    assert st["truncated"] == 1 and len(df) > 0
