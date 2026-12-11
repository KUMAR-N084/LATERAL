import yaml
from pathlib import Path

SECONDS_PER_DAY = 86_400


def load_config(path="config/default.yaml") -> dict:
    return yaml.safe_load(Path(path).read_text())


def day_of_window(window, cfg):
    return (window * cfg["data"]["window_seconds"]) // SECONDS_PER_DAY


def split_of_day(day, cfg) -> str:
    for name in ("train", "val", "test", "test2"):
        lo, hi = cfg["split"][name]
        if lo <= day <= hi:
            return name
    return "unused"
