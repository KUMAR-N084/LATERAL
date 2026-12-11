"""Split LANL 'user@domain' strings and type the account."""
import pandas as pd


def split_user(series: pd.Series) -> pd.DataFrame:
    parts = series.str.split("@", n=1, expand=True)
    if parts.shape[1] == 1:
        parts[1] = ""
    return parts.rename(columns={0: "user", 1: "domain"}).fillna("")


def account_type(user: pd.Series) -> pd.Series:
    """machine: name ends with '$' or is a built-in service account; anonymous: ANONYMOUS LOGON; otherwise human."""
    u = user.str.upper()
    out = pd.Series("human", index=user.index)
    out[u.str.endswith("$")] = "machine"
    out[u.isin(["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"])] = "machine"
    out[u.str.startswith("ANONYMOUS")] = "anonymous"
    return out
