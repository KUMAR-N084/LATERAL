"""Choose which users to follow (all red-team users + a random sample of others)."""
import pandas as pd
from .ingest.readers import iter_events, read_redteam
from .normalise.accounts import split_user, account_type


def redteam_users(data_dir) -> list:
    red = read_redteam(data_dir)
    return sorted(split_user(red["user"])["user"].unique())


def build_sample(data_dir, cfg) -> pd.DataFrame:
    """Census of users active on `census_day`, then a seeded random sample.

    Anonymous logons are left out. Red-team users are always included, even if
    they were not active on the census day.
    """
    s, d = cfg["sample"], cfg["sample"]["census_day"]
    seen = set()
    for ch in iter_events(data_dir, "auth", cfg["data"]["chunksize"], (d, d), columns=["src_user"]):
        seen.update(ch["src_user"].str.partition("@")[0].unique())
    pool = pd.DataFrame({"user": sorted(seen)})
    pool["account_type"] = account_type(pool["user"])
    red = redteam_users(data_dir)

    def pick(df, n):
        return df.sample(n=min(n, len(df)), random_state=s["seed"])

    human = pool[(pool.account_type == "human") & ~pool.user.isin(red)]
    machine = pool[pool.account_type == "machine"]
    red_df = pd.DataFrame({"user": red})
    red_df["account_type"] = account_type(red_df["user"])
    out = pd.concat([pick(human, s["human_users"]).assign(origin="random"),
                     pick(machine, s["machine_users"]).assign(origin="random"),
                     red_df.assign(origin="redteam")], ignore_index=True)
    return out.drop_duplicates("user").reset_index(drop=True)


def population_counts(data_dir, cfg) -> dict:
    """How many benign users the sample stands for: users active on the census day, by account type
    (red-team users and anonymous logons excluded, as in build_sample)."""
    d = cfg["sample"]["census_day"]
    seen = set()
    for ch in iter_events(data_dir, "auth", cfg["data"]["chunksize"], (d, d), columns=["src_user"]):
        seen.update(ch["src_user"].str.partition("@")[0].unique())
    pool = pd.DataFrame({"user": sorted(seen)})
    pool["account_type"] = account_type(pool["user"])
    pool = pool[~pool.user.isin(set(redteam_users(data_dir)))]
    return {"census_day": d, "human_pool": int((pool.account_type == "human").sum()),
            "machine_pool": int((pool.account_type == "machine").sum()),
            "anonymous_excluded": int((pool.account_type == "anonymous").sum())}
