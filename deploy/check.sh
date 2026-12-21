#!/bin/sh
# Local pre-flight checks: Python AST/py_compile, POSIX sh -n, optional PowerShell AST,
# Dockerfile/.dockerignore COPY consistency, LF line endings, and full unittest suite.
set -eu
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1
cd "$(dirname "$0")/.."

PYTHON_BIN=""
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -B -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
        PYTHON_BIN="$cand"
        break
    fi
done
if [ -z "$PYTHON_BIN" ]; then
    echo "ERROR: Python 3.10+ not found in PATH" >&2
    exit 1
fi

echo "[1/6] Checking Python AST and py_compile..."
"$PYTHON_BIN" -B - <<'PY'
import ast
import pathlib
import py_compile
import tempfile

files = sorted(p for p in pathlib.Path(".").rglob("*.py")
               if not set(p.parts) & {".git", ".venv", ".test-runtime", "node_modules"})
if not files:
    raise SystemExit("No Python files found")
with tempfile.TemporaryDirectory(prefix="qr-pyc-") as tmp:
    for path in files:
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=str(path), feature_version=(3, 10))
        py_compile.compile(str(path), cfile=str(pathlib.Path(tmp) / (path.stem + ".pyc")), doraise=True)
print(f"OK: {len(files)} Python files parsed as Python 3.10 and compiled")
PY

echo "[2/6] Checking POSIX shell syntax (sh -n)..."
sh_count=0
for f in deploy/*.sh deploy/quota-refresh deploy/jobs/*; do
    if [ -f "$f" ]; then
        sh -n "$f"
        sh_count=$((sh_count + 1))
    fi
done
echo "OK: $sh_count POSIX shell scripts passed sh -n"

echo "[3/6] Checking PowerShell AST..."
if command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -Command '
$errors = $null
$tokens = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "deploy/quota-refresh.ps1").Path, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    foreach ($err in $errors) { [Console]::Error.WriteLine($err.ToString()) }
    exit 1
}
Write-Output "OK: deploy/quota-refresh.ps1 PowerShell AST valid"
'
else
    echo "SKIP: pwsh not installed on this host"
fi

echo "[4/6] Checking Dockerfile COPY vs .dockerignore consistency..."
"$PYTHON_BIN" -B - <<'PY'
import json
import pathlib
import re
import shlex

def _pattern_to_regex(pat):
    pat = pat.strip().lstrip("/")
    i = 0
    out = ["^"]
    n = len(pat)
    while i < n:
        if pat[i:i + 2] == "**":
            if i + 2 < n and pat[i + 2] == "/":
                out.append("(?:.*/)?")
                i += 3
            else:
                out.append(".*")
                i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))

def parse_dockerignore(path):
    rules = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:].strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        clean = line.rstrip("/")
        rules.append((neg, dir_only, _pattern_to_regex(clean)))
    return rules

def is_ignored(rel_posix, rules, *, is_dir=False):
    parts = rel_posix.split("/")
    # Check ancestor directories first (when checking a file or nested dir).
    for k in range(1, len(parts)):
        anc = "/".join(parts[:k])
        anc_ignored = False
        for neg, dir_only, regex in rules:
            if neg:
                if regex.match(anc):
                    anc_ignored = False
            else:
                if regex.match(anc):
                    anc_ignored = True
        if anc_ignored:
            return True
    ignored = False
    for neg, dir_only, regex in rules:
        if neg:
            if dir_only and not is_dir:
                continue
            if regex.match(rel_posix):
                ignored = False
        else:
            if any(regex.match("/".join(parts[:k])) for k in range(1, len(parts) + 1)):
                ignored = True
    return ignored

def extract_copy_sources(dockerfile_path):
    sources = []
    for raw in dockerfile_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not re.match(r"^COPY\s+", line, re.I):
            continue
        rest = re.sub(r"^COPY\s+", "", line, flags=re.I).strip()
        # Strip --flag=value options; skip multi-stage --from= copies.
        skip = False
        while rest.startswith("--"):
            m = re.match(r"^(--[a-zA-Z0-9_-]+=\S+)\s+(.*)$", rest)
            if not m:
                break
            if m.group(1).lower().startswith("--from="):
                skip = True
                break
            rest = m.group(2).strip()
        if skip:
            continue
        if rest.startswith("["):
            arr = json.loads(rest)
            sources.extend(arr[:-1])
        else:
            toks = shlex.split(rest)
            sources.extend(toks[:-1])
    return sources

root = pathlib.Path(".")
rules = parse_dockerignore(root / ".dockerignore")
sources = extract_copy_sources(root / "Dockerfile")
if not sources:
    raise SystemExit("No COPY instructions found in Dockerfile")
checked = 0
for src in sources:
    p = root / src
    if not p.exists():
        raise SystemExit(f"Dockerfile COPY source does not exist: {src}")
    rel = p.as_posix().lstrip("./")
    if p.is_dir():
        if is_ignored(rel, rules, is_dir=True):
            raise SystemExit(f"Directory {rel} is excluded by .dockerignore")
        for child in sorted(p.rglob("*")):
            if "__pycache__" in child.parts or child.suffix == ".pyc":
                continue
            if child.is_file():
                crel = child.as_posix().lstrip("./")
                if is_ignored(crel, rules, is_dir=False):
                    raise SystemExit(f"File {crel} inside COPY {src} is excluded by .dockerignore")
                checked += 1
    else:
        if is_ignored(rel, rules, is_dir=False):
            raise SystemExit(f"File {rel} from Dockerfile COPY is excluded by .dockerignore")
        checked += 1
print(f"OK: {len(sources)} Dockerfile COPY sources ({checked} files) exist and pass .dockerignore")
PY

echo "[5/6] Checking LF line endings..."
"$PYTHON_BIN" -B - <<'PY'
import pathlib

patterns = [
    "quota_refresh/*.py",
    "quota_refresh/schema.sql",
    "tests/*.py",
    "deploy/*.sh",
    "deploy/*.ps1",
    "deploy/*.service",
    "deploy/quota-refresh",
    "deploy/jobs/*",
    "deploy/ACCESS.md",
    "deploy/package.files",
    "deploy/remote.example.json",
    "SECURITY.md", "THIRD_PARTY_NOTICES", "LICENSE",
    ".github/workflows/*.yml", ".gitignore", ".gitattributes",
    "Dockerfile",
    ".dockerignore",
    "compose.yaml",
    "README.md",
    "README.zh-CN.md",
]
bad = []
total = 0
for pat in patterns:
    for p in sorted(pathlib.Path(".").glob(pat)):
        if p.is_file():
            total += 1
            if b"\r\n" in p.read_bytes():
                bad.append(p.as_posix())
if bad:
    raise SystemExit("CRLF detected in: " + ", ".join(bad))
print(f"OK: {total} files use LF line endings")
PY

echo "[6/6] Running unit tests (unittest discovery)..."
"$PYTHON_BIN" -B - <<'PY'
import os, tempfile, unittest
from pathlib import Path

# Even if a host has an installation, tests must not share its profiles or environment.
with tempfile.TemporaryDirectory(prefix="qr-tests-") as tmp:
    for name in list(os.environ):
        if name.startswith("QR_") and name not in {"QR_TEST_POSTGRES", "QR_DSN", "QR_DB_PASSWORD_FILE"}:
            del os.environ[name]
    os.environ.update(QR_STATE=str(Path(tmp) / "state"), QR_BIN=str(Path(tmp) / "bin"))
    if os.environ.get("QR_TEST_POSTGRES") == "1":
        if not os.getenv("QR_DSN"):
            raise SystemExit("Set QR_DSN to an isolated test database")
        from psycopg import connect
        with connect(os.environ["QR_DSN"], connect_timeout=10) as db:
            if not db.info.dbname.startswith("qr_verify_"):
                raise SystemExit("For check.sh use a disposable qr_verify_* database")
    else:
        os.environ.update(QR_DSN="host=127.0.0.1 port=1 dbname=qr_offline")
        os.environ.pop("QR_DB_PASSWORD_FILE", None)
    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.discover("tests"))
    if not result.testsRun or not result.wasSuccessful() or (os.getenv("QR_TEST_POSTGRES") == "1" and result.skipped):
        raise SystemExit(1)
PY
