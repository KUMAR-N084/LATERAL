"""Cache manifest: an intermediate file is reused only if it was made from the same settings and raw files.

Each stage writes <name>.manifest.json next to its outputs, holding a fingerprint of what produced them:
the settings that matter, the user list, the size and modification time of each raw file read, and a
version number of the stage code. A later run compares fingerprints; any difference means "redo".
Outputs without a manifest (made before 6 Dec 2026) are not trusted silently: the run stops and says so.
"""
import hashlib, json
from pathlib import Path

from .ingest.readers import resolve_path


def raw_stat(data_dir, kinds):
    """Size and modification time of each raw file (hashing gigabytes of logs would take as long as reading them)."""
    out = {}
    for k in kinds:
        try:
            p = resolve_path(data_dir, k); st = p.stat()
            out[k] = [p.name, st.st_size, int(st.st_mtime)]
        except (FileNotFoundError, OSError):
            out[k] = None
    return out


def fingerprint(**parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _path(folder, name):
    return Path(folder) / f"{name}.manifest.json"


def check(folder, name, fp, outputs, reuse_unverified=False) -> bool:
    """True: the outputs exist and match fp, so they can be reused. False: they must be made again."""
    if not all((Path(folder) / o).exists() for o in outputs):
        return False
    m = _path(folder, name)
    if not m.exists():
        if reuse_unverified:
            print(f"  {name}: outputs have no manifest; reusing them unverified because --reuse-unverified was given")
            return True
        raise SystemExit(f"{name}: outputs exist in {folder} but have no manifest, so it is unknown which settings made them.\n"
                         f"Use --force to make them again, or --reuse-unverified if you are sure they match these settings.")
    saved = json.loads(m.read_text())
    if saved.get("fingerprint") == fp:
        print(f"  {name}: outputs match the current settings, reusing them (use --force to redo)")
        return True
    print(f"  {name}: settings or raw files changed since these outputs were made, making them again")
    return False


def write(folder, name, fp, **info):
    _path(folder, name).write_text(json.dumps({"fingerprint": fp, **info}, indent=1, sort_keys=True, default=str))
