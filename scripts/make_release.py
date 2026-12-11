"""Build the two LATERAL releases from this folder, leaving out everything private or not needed, then scan them.

  python scripts/make_release.py [--out FOLDER]

  LATERAL_Academic_Edition_v1.0.zip           the research on the public LANL dataset only (no live part)
  LATERAL_Operational_Edition_v1.0_beta.zip   the research plus the live part
  RELEASE_MANIFEST.txt                        every file of both, with its SHA-256

Only listed folders and files are packed (an allow-list), and inside them these are never packed: .env files, logs, run
files, backups, the local outboxes, .venv, caches, nested zips, databases, keys and certificates. Each edition is then
scanned for credentials; a real finding deletes that zip and stops the build. Your own working folder is not touched.
"""
import argparse
import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOP = "lateral"
NEVER_DIRS = {".venv", "venv", "env", "__pycache__", ".pytest_cache", ".git", ".agents", ".claude", ".vscode", ".idea",
              "logs", "run", "backups", "outbox", "spool", "_packages", "releases", "node_modules"}
NEVER_SUFFIX = {".pyc", ".pyo", ".log", ".zip", ".sqlite", ".sqlite3", ".db", ".evtx", ".pem", ".key", ".pfx", ".p12", ".crt"}
NEVER_NAMES = {".env", "secrets.toml", "id_rsa", "id_ed25519", "pids.json", "stop.request"}

RESEARCH = ["README.md", "pyproject.toml", "streamlit_app.py", ".gitignore", "app/__init__.py", "app/core.py", "src", "scripts",
            "static", "config", ".streamlit", "results", "app_data", "RESEARCH_LIMITATIONS.md",
            "CHANGELOG.md", "TEST_REPORT.md"]
RESEARCH_TESTS = "tests"                     # without the live part's tests in the Academic edition
SOURCE_ONLY = {"scripts/make_release.py", "tests/test_release.py"}   # build packages from the full project: not packed in Academic
LIVE = ["app/live.py", "app/live_api.py", "app/tour.js", "operational", "ARCHITECTURE.md", "INSTALLATION.md", "USER_GUIDE.md", "SECURITY.md",
        "API_DOCUMENTATION.md", "LIVE_DEMO_GUIDE.md", "DEVELOPMENT_PROGRESS.md"]

# credentials that must never be shipped
FATAL = [
    (re.compile(r"^[ \t]*(LATERAL_\w*(?:KEY|SECRET|PASSWORD|TOKEN)\w*)[ \t]*=[ \t]*(\S{8,})", re.M), "a filled-in LATERAL secret setting"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "a GitHub token"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "a Google API key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "a Slack token"),
    (re.compile(r"mongodb(?:\+srv)?://[^\s/:@]+:[^\s/@]+@"), "a database address with a password"),
]
# long random-looking strings, like the keys setup writes into .env
TOKEN = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{40,64}(?![A-Za-z0-9_\-])")
TEXT = {".py", ".js", ".md", ".txt", ".toml", ".json", ".bat", ".cmd", ".ps1", ".cfg", ".ini", ".yml", ".yaml", ".html", ".css", ".example", ""}


def wanted(rel: Path) -> bool:
    return not (set(rel.parts) & NEVER_DIRS) and rel.suffix.lower() not in NEVER_SUFFIX and rel.name not in NEVER_NAMES \
        and not (rel.name.startswith(".env.") and rel.name != ".env.example")


def collect(entries: list[str], live_tests: bool) -> list[Path]:
    out = []
    for entry in entries + [RESEARCH_TESTS]:
        p = ROOT / entry
        if not p.exists():
            continue
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())
        for f in files:
            rel = f.relative_to(ROOT)
            if not wanted(rel):
                continue
            if not live_tests and (rel.as_posix() in SOURCE_ONLY or rel.parts[0] == "tests" and
                                   (rel.name.startswith("test_ops_") or rel.name == "ops_helpers.py" or "integration" in rel.parts)):
                continue
            out.append(f)
    return sorted(set(out))


def entropy_like(s: str) -> bool:
    """A key-like string: upper case, lower case and digits mixed, and not a plain hex digest."""
    return bool(re.search(r"[A-Z]", s) and re.search(r"[a-z]", s) and re.search(r"\d", s)) and not re.fullmatch(r"[0-9a-fA-F]+", s)


def scan(zpath: Path) -> tuple[list[str], list[str]]:
    """(fatal findings, notes). Test passwords in tests/ are made-up fixtures and only noted."""
    fatal, notes = [], []
    with zipfile.ZipFile(zpath) as z:
        for n in z.namelist():
            name = n.rsplit("/", 1)[-1]
            if name == ".env" or name in NEVER_NAMES:
                fatal.append(f"{n}: a file that must never be packed")
                continue
            if Path(name).suffix.lower() not in TEXT or z.getinfo(n).file_size > 2_000_000:
                continue
            text = z.read(n).decode("utf-8", errors="ignore")
            for rx, what in FATAL:
                for m in rx.finditer(text):
                    fatal.append(f"{n}: {what} ({m.group(0)[:24]}...)")
            for m in TOKEN.finditer(text):
                if entropy_like(m.group(0)):
                    (notes if "/tests/" in n else fatal).append(f"{n}: a key-like string ({m.group(0)[:6]}...)")
    return fatal, notes


def build(out: Path, name: str, files: list[Path], renames: dict[str, str]) -> Path:
    target = out / name
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            rel = f.relative_to(ROOT).as_posix()
            z.write(f, f"{TOP}/{renames.get(rel, rel)}")
    return target


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "releases"))
    out = Path(ap.parse_args(argv).out)
    out.mkdir(parents=True, exist_ok=True)
    editions = [
        ("LATERAL_Academic_Edition_v1.0.zip", collect(RESEARCH + ["requirements-research.txt", "requirements-research-lock.txt"], False),
         {"requirements-research.txt": "requirements.txt", "requirements-research-lock.txt": "requirements-lock.txt"}),
        ("LATERAL_Operational_Edition_v1.0_beta.zip",
         collect(RESEARCH + LIVE + ["requirements.txt", "requirements-lock.txt", "requirements-research.txt",
                                    "requirements-research-lock.txt"], True), {}),
    ]
    manifest, failed = io.StringIO(), False
    for name, files, renames in editions:
        z = build(out, name, files, renames)
        fatal, notes = scan(z)
        print(f"{name}: {len(files)} files, {z.stat().st_size / 1e6:.1f} MB")
        for n in notes:
            print(f"  note (made-up test value): {n}")
        if fatal:
            failed = True
            print("  STOPPED: credentials found; the zip was deleted:")
            for f in fatal:
                print("   ", f)
            z.unlink()
            continue
        print("  credential scan: nothing found")
        manifest.write(f"# {name}  sha256 {hashlib.sha256(z.read_bytes()).hexdigest()}\n")
        with zipfile.ZipFile(z) as zz:
            for n in sorted(zz.namelist()):
                manifest.write(f"{hashlib.sha256(zz.read(n)).hexdigest()}  {n}\n")
    (out / "RELEASE_MANIFEST.txt").write_text(manifest.getvalue(), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
