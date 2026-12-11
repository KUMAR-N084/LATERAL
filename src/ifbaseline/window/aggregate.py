"""Stage 3: stream the logs and aggregate them to (user, hour) level tables.

Tables written to the interim folder (parquet):
  auth_edges   user, window, src_host, dst_host -> n, n_fail, n_net
  auth_logon   user, window, logon_type         -> n
  proc_procs   user, window, process            -> n   (process starts)
  proc_hosts   user, window, host               -> n
  user_hosts   user, window, host               (computers a user was active on)
  flows_pairs  window, src_host, dst_host       -> n, bytes, packets
  flows_ports  window, src_host, dst_port       -> n
  dns_edges    window, src_host, resolved_host  -> n
Flow and DNS records have no user, so only records from computers a sampled
user was active on in that hour are kept (attribution through user_hosts).
"""
import time
from pathlib import Path
import pandas as pd
from .. import cache
from ..ingest.readers import iter_events


class Acc:
    """Collects partial aggregates and merges them so memory stays bounded."""
    def __init__(self, keys, vals, limit=3_000_000):
        self.keys, self.vals, self.base, self.limit = keys, vals, limit, limit
        self.buf, self.rows = [], 0

    def add(self, df):
        if df is None or len(df) == 0:
            return
        self.buf.append(df)
        self.rows += len(df)
        if self.rows > self.limit:
            self._merge()

    def _merge(self):
        if not self.buf:
            return
        d = pd.concat(self.buf, ignore_index=True)
        d = d.groupby(self.keys, sort=False)[self.vals].sum().reset_index()
        self.buf, self.rows = [d], len(d)
        self.limit = max(self.base, 2 * len(d))

    def result(self):
        self._merge()
        return self.buf[0] if self.buf else pd.DataFrame(columns=self.keys + self.vals)


def _scan(cfg, data_dir, kind, columns, fn, label):
    t0, n, last = time.time(), 0, 0
    for ch in iter_events(data_dir, kind, cfg["data"]["chunksize"],
                          tuple(cfg["data"]["day_range"]), columns=columns):
        fn(ch)
        n += 1
        last = int(ch["time"].max() // 86400)
        if n % 10 == 0:
            print(f"  [{label}] chunks={n} day~{last} elapsed={time.time()-t0:.0f}s", flush=True)
    print(f"  [{label}] finished: {n} chunks, {time.time()-t0:.0f}s", flush=True)


def _save(df, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(path, index=False)
    print(f"  wrote {path} ({len(df):,} rows)", flush=True)


AGG_VERSION = 1   # raise when the aggregation code changes what it writes


def auth_proc_fingerprint(cfg, data_dir, users):
    return cache.fingerprint(stage="auth_proc", version=AGG_VERSION, window=cfg["data"]["window_seconds"],
                             days=list(cfg["data"]["day_range"]), users=sorted(map(str, users)),
                             raw=cache.raw_stat(data_dir, ["auth", "proc"]))


def run_auth_proc(cfg, data_dir, users, force=False, reuse_unverified=False):
    W, I = cfg["data"]["window_seconds"], Path(cfg["data"]["interim_dir"])
    fp = auth_proc_fingerprint(cfg, data_dir, users)
    outs = ["auth_edges.parquet", "auth_logon.parquet", "proc_procs.parquet", "proc_hosts.parquet", "user_hosts.parquet"]
    if not force and cache.check(I, "auth_proc", fp, outs, reuse_unverified):
        return
    uset = set(users)
    ae = Acc(["user", "window", "src_host", "dst_host"], ["n", "n_fail", "n_net"])
    al = Acc(["user", "window", "logon_type"], ["n"])

    def do_auth(ch):
        u = ch["src_user"].str.partition("@")[0]
        m = u.isin(uset)
        if not m.any():
            return
        c = ch[m].copy()
        c["user"] = u[m]
        c["window"] = c["time"] // W
        c["n"] = 1
        c["n_fail"] = c["outcome"].str.lower().str.startswith("fail").astype("int64")
        c["n_net"] = (c["logon_type"].str.lower() == "network").astype("int64")
        ae.add(c.groupby(["user", "window", "src_host", "dst_host"], sort=False)[["n", "n_fail", "n_net"]].sum().reset_index())
        al.add(c.groupby(["user", "window", "logon_type"], sort=False)[["n"]].sum().reset_index())

    print("auth pass", flush=True)
    _scan(cfg, data_dir, "auth", ["src_user", "src_host", "dst_host", "logon_type", "outcome"], do_auth, "auth")
    auth_edges, auth_logon = ae.result(), al.result()

    pp = Acc(["user", "window", "process"], ["n"])
    ph = Acc(["user", "window", "host"], ["n"])

    def do_proc(ch):
        c = ch[ch["action"].str.lower().str.startswith("start")]
        u = c["user"].str.partition("@")[0]
        m = u.isin(uset)
        if not m.any():
            return
        c = c[m].copy()
        c["user"] = u[m]
        c["window"] = c["time"] // W
        c["n"] = 1
        pp.add(c.groupby(["user", "window", "process"], sort=False)[["n"]].sum().reset_index())
        ph.add(c.groupby(["user", "window", "host"], sort=False)[["n"]].sum().reset_index())

    print("proc pass", flush=True)
    _scan(cfg, data_dir, "proc", ["user", "host", "process", "action"], do_proc, "proc")
    proc_procs, proc_hosts = pp.result(), ph.result()

    uh = pd.concat([auth_edges[["user", "window", "src_host"]].rename(columns={"src_host": "host"}),
                    proc_hosts[["user", "window", "host"]]]).drop_duplicates().reset_index(drop=True)
    for name, df in [("auth_edges", auth_edges), ("auth_logon", auth_logon),
                     ("proc_procs", proc_procs), ("proc_hosts", proc_hosts), ("user_hosts", uh)]:
        _save(df, I / f"{name}.parquet")
    cache.write(I, "auth_proc", fp, outputs=outs, users=len(uset))


def run_flows_dns(cfg, data_dir, users, force=False, reuse_unverified=False):
    W, I = cfg["data"]["window_seconds"], Path(cfg["data"]["interim_dir"])
    stamp = cache.fingerprint(stage="flows_dns", version=AGG_VERSION, after=auth_proc_fingerprint(cfg, data_dir, users),
                              raw=cache.raw_stat(data_dir, ["flows", "dns"]))
    outs = ["flows_pairs.parquet", "flows_ports.parquet", "dns_edges.parquet"]
    if not force and cache.check(I, "flows_dns", stamp, outs, reuse_unverified):
        return
    uh = pd.read_parquet(I / "user_hosts.parquet")
    hw = uh[["window", "host"]].drop_duplicates().rename(columns={"host": "src_host"})
    hostset = set(hw["src_host"])

    def keep(ch):
        ch = ch[ch["src_host"].isin(hostset)]
        if ch.empty:
            return None
        ch = ch.assign(window=ch["time"] // W)
        ch = ch.merge(hw, on=["window", "src_host"], how="inner")
        ch["n"] = 1
        return ch

    fp = Acc(["window", "src_host", "dst_host"], ["n", "bytes", "packets"])
    fo = Acc(["window", "src_host", "dst_port"], ["n"])

    def do_flows(ch):
        c = keep(ch)
        if c is None or c.empty:
            return
        fp.add(c.groupby(["window", "src_host", "dst_host"], sort=False)[["n", "bytes", "packets"]].sum().reset_index())
        fo.add(c.groupby(["window", "src_host", "dst_port"], sort=False)[["n"]].sum().reset_index())

    print("flows pass", flush=True)
    _scan(cfg, data_dir, "flows", ["src_host", "dst_host", "dst_port"], do_flows, "flows")

    de = Acc(["window", "src_host", "resolved_host"], ["n"])

    def do_dns(ch):
        c = keep(ch)
        if c is None or c.empty:
            return
        de.add(c.groupby(["window", "src_host", "resolved_host"], sort=False)[["n"]].sum().reset_index())

    print("dns pass", flush=True)
    _scan(cfg, data_dir, "dns", ["src_host", "resolved_host"], do_dns, "dns")
    for name, acc in [("flows_pairs", fp), ("flows_ports", fo), ("dns_edges", de)]:
        _save(acc.result(), I / f"{name}.parquet")
    cache.write(I, "flows_dns", stamp, outputs=outs)
