"""Turn redteam.txt events into (user, window) positive labels."""
import pandas as pd
from ..ingest.readers import read_redteam
from ..normalise.accounts import split_user


def redteam_labels(data_dir, W, user_hosts: pd.DataFrame):
    """Returns (relaxed, strict) DataFrames of positive (user, window).

    relaxed: a red-team event by that user falls in the window.
    strict : additionally, the event's source computer is one the user was active on in that window.
    """
    red = read_redteam(data_dir)
    red["user"] = split_user(red["user"])["user"]
    red["window"] = red["time"] // W
    relaxed = red[["user", "window"]].drop_duplicates().reset_index(drop=True)
    st = red.merge(user_hosts, left_on=["user", "window", "src_host"],
                   right_on=["user", "window", "host"], how="inner")
    strict = st[["user", "window"]].drop_duplicates().reset_index(drop=True)
    return relaxed, strict


def flag(df: pd.DataFrame, positives: pd.DataFrame) -> pd.Series:
    m = df[["user", "window"]].merge(positives.assign(_p=1), on=["user", "window"], how="left")
    return (m["_p"].fillna(0).astype(int) == 1).to_numpy()
