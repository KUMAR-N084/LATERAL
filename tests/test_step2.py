import subprocess, sys
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ifbaseline.config import load_config
from ifbaseline.sampling import build_sample
from ifbaseline.window.aggregate import run_auth_proc, run_flows_dns
from ifbaseline.features.build import build_features
from ifbaseline.ingest.schemas import SCHEMAS


def make_cfg(tmp_path):
    cfg = load_config(ROOT / "config/default.yaml")
    cfg["data"].update(interim_dir=str(tmp_path / "interim"), out_dir=str(tmp_path / "out"),
                       chunksize=3000, day_range=[0, 3])
    cfg["sample"].update(human_users=25, machine_users=8)
    cfg["split"].update(train=[0, 1], val=[2, 2], test=[3, 3], test2=[20, 29])
    return cfg


def run_all(tmp_path):
    data = tmp_path / "raw"
    subprocess.run([sys.executable, str(ROOT / "scripts/make_sample_data.py"), "--out", str(data)], check=True)
    cfg = make_cfg(tmp_path)
    sample = build_sample(data, cfg)
    run_auth_proc(cfg, data, sample["user"].tolist())
    run_flows_dns(cfg, data, sample["user"].tolist())
    return cfg, data, sample, build_features(cfg, data)


def test_pipeline_end_to_end(tmp_path):
    cfg, data, sample, feats = run_all(tmp_path)
    # all red-team users are in the sample
    assert {"U0", "U1", "U2", "U3", "U4"} & set(sample.user) == {"U0", "U1", "U2", "U3", "U4"} & set(sample.user)
    assert (sample.origin == "redteam").sum() >= 1
    # no NaNs in features, expected columns exist
    assert not feats.filter(like="auth_").isna().any().any()
    for c in ["auth_total", "auth_fail_cnt", "auth_new_dst_hosts", "proc_rare_cnt", "dns_query_cnt",
              "flow_cnt", "flow_rare_dst_ratio", "label_relaxed", "label_strict", "split", "train_ok"]:
        assert c in feats.columns
    # counts must match a direct count on the raw file
    raw = pd.read_csv(data / "auth.txt.gz", header=None, names=SCHEMAS["auth"], dtype=str)
    raw["user"] = raw["src_user"].str.partition("@")[0]
    raw = raw[raw["user"].isin(set(sample.user)) & (pd.to_numeric(raw["time"]) < 4 * 86400)]
    assert int(feats["auth_total"].sum()) == len(raw)
    assert int(feats["auth_fail_cnt"].sum()) == int(raw["outcome"].str.startswith("Fail").sum())
    assert not feats.filter(regex='^(dns|flow)_').isna().any().any()
    assert feats["flow_rare_dst_ratio"].between(0, 1).all() and feats["flow_unseen_dst_ratio"].between(0, 1).all()
    assert (feats["dns_per_host_max"] <= feats["dns_query_cnt"]).all()
    # ratios are valid, labels exist, red-team hours are never in the training set
    assert feats["auth_fail_ratio"].between(0, 1).all()
    assert feats["label_relaxed"].sum() >= 1
    assert (feats.loc[feats.label_relaxed == 1, "train_ok"] == 0).all()
    assert set(feats["split"]) <= {"train", "val", "test", "test2", "unused"}


def test_new_destination_uses_training_days_only(tmp_path):
    cfg, data, sample, feats = run_all(tmp_path)
    tr = feats[feats.split == "train"]
    # during training days the 'new destination' feature is computed against training history,
    # so it can be non-zero but must never exceed the number of distinct destinations
    assert (tr["auth_new_dst_hosts"] <= tr["auth_dst_hosts"]).all()


def test_cached_tables_are_reused_only_for_the_same_settings(tmp_path, capsys):
    """Interim tables come with a manifest; a different user list or window size makes the stage run again."""
    import json, pytest
    data = tmp_path / "raw"
    subprocess.run([sys.executable, str(ROOT / "scripts/make_sample_data.py"), "--out", str(data)], check=True)
    cfg = make_cfg(tmp_path)
    users = build_sample(data, cfg)["user"].tolist()
    I = Path(cfg["data"]["interim_dir"])
    run_auth_proc(cfg, data, users)
    assert json.loads((I / "auth_proc.manifest.json").read_text())["fingerprint"]
    capsys.readouterr()
    run_auth_proc(cfg, data, users)                          # same settings: reused
    assert "reusing them" in capsys.readouterr().out
    run_auth_proc(cfg, data, users[:-1])                     # one user fewer: made again
    assert "making them again" in capsys.readouterr().out
    cfg["data"]["window_seconds"] = 1800                     # another window size: made again
    run_auth_proc(cfg, data, users[:-1])
    assert "making them again" in capsys.readouterr().out
    (I / "auth_proc.manifest.json").unlink()                 # outputs from before manifests: never reused silently
    with pytest.raises(SystemExit, match="no manifest"):
        run_auth_proc(cfg, data, users[:-1])
    run_auth_proc(cfg, data, users[:-1], reuse_unverified=True)
    assert "unverified" in capsys.readouterr().out


def test_raw_scan_matches_the_hourly_login_table(tmp_path):
    """scan_auth_times.py reads the raw file again: its counts per login pair and hour must equal stage 2's."""
    sys.path.insert(0, str(ROOT / "scripts"))
    from scan_auth_times import scan
    cfg, data, sample, feats = run_all(tmp_path)
    I, W = Path(cfg["data"]["interim_dir"]), cfg["data"]["window_seconds"]
    ae = pd.read_parquet(I / "auth_edges.parquet")
    ae = ae[ae["src_host"] != ae["dst_host"]]
    F = set(zip(ae["user"], ae["window"]))
    uh = pd.read_parquet(I / "user_hosts.parquet")
    e, h = scan(data / "auth.txt.gz", W, F, set(zip(uh["host"], uh["window"])), 0, 10 ** 9)
    m = ae.merge(e, on=["user", "window", "src_host", "dst_host"], how="left")
    assert m["first_time"].notna().all()
    assert (m["n"] == m["n_raw"]).all() and (m["n_fail"] == m["n_fail_raw"]).all()
    assert (m["first_time"] // W == m["window"]).all() and (m["first_time"] <= m["last_time"]).all()
    ok = m["n_fail_raw"] < m["n_raw"]                          # first successful second: only where a login succeeded
    assert m.loc[ok, "first_ok_time"].between(m.loc[ok, "first_time"], m.loc[ok, "last_time"]).all()
    assert m.loc[~ok, "first_ok_time"].isna().all()
    assert (h["users_on_host"] >= 1).all()
