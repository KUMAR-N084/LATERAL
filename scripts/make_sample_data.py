"""Create a SMALL fake dataset in the exact LANL file format, for testing the code."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse
from pathlib import Path
import numpy as np
import pandas as pd

D = 86_400


def main(out, days=4, seed=0):
    rng = np.random.default_rng(seed)
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    users = [f"U{i}@DOM1" for i in range(60)] + [f"C{i}$@DOM1" for i in range(20)]
    hosts = [f"C{i}" for i in range(40)]
    T = lambda n: np.sort(rng.integers(1, days * D, n))

    n = 20000
    auth = pd.DataFrame({"t": T(n), "su": rng.choice(users, n), "du": rng.choice(users, n),
                         "sh": rng.choice(hosts, n), "dh": rng.choice(hosts, n),
                         "at": rng.choice(["Kerberos", "NTLM", "?"], n),
                         "lt": rng.choice(["Network", "Interactive", "Batch"], n),
                         "o": rng.choice(["LogOn", "LogOff", "TGS"], n),
                         "r": rng.choice(["Success"] * 19 + ["Fail"], n)})
    proc = pd.DataFrame({"t": T(n), "u": rng.choice(users, n), "h": rng.choice(hosts, n),
                         "p": rng.choice([f"P{i}" for i in range(30)], n),
                         "a": rng.choice(["Start", "End"], n)})
    flows = pd.DataFrame({"t": T(n), "d": rng.integers(0, 60, n), "sh": rng.choice(hosts, n),
                          "sp": [f"N{x}" for x in rng.integers(1000, 60000, n)],
                          "dh": rng.choice(hosts, n), "dp": rng.choice(["80", "443", "445", "N5001"], n),
                          "pr": rng.choice([6, 17], n), "pk": rng.integers(1, 500, n),
                          "by": rng.integers(40, 90000, n)})
    m = 10000
    dns = pd.DataFrame({"t": T(m), "sh": rng.choice(hosts, m), "rh": rng.choice(hosts, m)})
    red = pd.DataFrame({"t": np.sort(rng.integers(D, 3 * D, 8)),
                        "u": rng.choice(users[:5], 8), "sh": rng.choice(hosts, 8),
                        "dh": rng.choice(hosts, 8)})
    extra = pd.DataFrame({"t": red["t"], "su": red["u"], "du": red["u"], "sh": red["sh"], "dh": red["dh"],
                          "at": "NTLM", "lt": "Network", "o": "LogOn", "r": "Success"})
    auth = pd.concat([auth, extra]).sort_values("t", kind="stable")
    for name, df in [("auth", auth), ("proc", proc), ("flows", flows), ("dns", dns), ("redteam", red)]:
        df.to_csv(out / f"{name}.txt.gz", header=False, index=False, compression="gzip")
    print("wrote sample data to", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--out", default="data/sample")
    main(ap.parse_args().out)
