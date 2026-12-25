"""Pure-stdlib deterministic wheel builder for the installable `ledger-cli-v2` fixture.

Variants:
- good: atomically persists entries to `$NOTES_DATA_DIR/ledger.json` across fresh CLI processes.
- faulty_zero_exit: exits 0 on `add` and `show`, stores entries only in process memory so
  fresh subprocess `show` returns `{"found": false, "id": ..., "text": ""}` (zero-exit failure).
"""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import zipfile

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
VARIANTS = ("good", "faulty_zero_exit")


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded},{len(data)}"


def _render_init_py(variant: str, version: str) -> str:
    return (
        f'"""Disposable ledger-cli fixture package (variant: {variant})."""\n'
        f'__version__ = "{version}"\n'
        "from .cli import main\n"
        '\n__all__ = ["__version__", "main"]\n'
    )


def _render_cli_py(variant: str, version: str) -> str:
    return f'''"""CLI implementation for disposable ledger-cli fixture (variant: {variant})."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

VERSION = {version!r}
VARIANT = {variant!r}
_MEMORY_STORE = {{}}


def _store_path():
    raw = os.environ.get("NOTES_DATA_DIR") or os.environ.get("LEDGER_DATA_DIR")
    if not raw:
        raise RuntimeError("NOTES_DATA_DIR or LEDGER_DATA_DIR is required")
    return Path(raw) / "ledger.json"


def _load_entries():
    if VARIANT == "faulty_zero_exit":
        return dict(_MEMORY_STORE)
    path = _store_path()
    if not path.exists():
        return {{}}
    return json.loads(path.read_text(encoding="utf-8"))


def _save_entries(entries):
    if VARIANT == "faulty_zero_exit":
        _MEMORY_STORE.clear()
        _MEMORY_STORE.update(entries)
        return
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ledger-")
    try:
        os.write(fd, payload)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
    finally:
        if fd is not None:
            os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ledger-cli")
    parser.add_argument("--version", action="store_true")
    sub = parser.add_subparsers(dest="cmd")

    p_add = sub.add_parser("add")
    p_add.add_argument("--text", required=True)
    p_add.add_argument("--json", action="store_true")

    p_show = sub.add_parser("show")
    p_show.add_argument("entry_id")
    p_show.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.version:
        print(f"ledger-cli {{VERSION}}")
        return 0
    if args.cmd == "add":
        entries = _load_entries()
        eid = f"entry-{{len(entries) + 1}}"
        entries[eid] = args.text
        _save_entries(entries)
        print(json.dumps({{"id": eid, "text": args.text}}, sort_keys=True, separators=(",", ":")))
        return 0
    if args.cmd == "show":
        entries = _load_entries()
        if args.entry_id not in entries:
            # Zero-exit behavioral failure in faulty_zero_exit variant!
            print(json.dumps({{"id": args.entry_id, "text": ""}}, sort_keys=True, separators=(",", ":")))
            return 0
        print(json.dumps({{"id": args.entry_id, "text": entries[args.entry_id]}}, sort_keys=True, separators=(",", ":")))
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''


def build_ledger_wheel(
    out_dir: str | Path,
    *,
    variant: str = "good",
    dist_name: str = "ledger-cli",
    version: str = "1.0.0",
) -> tuple[Path, Path]:
    """Build deterministic wheel and hash-pinned `requirements.lock` inside `out_dir`."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant: {variant!r}")
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    norm_name = _normalize_dist_name(dist_name)
    wheel_name = f"{norm_name}-{version}-py3-none-any.whl"
    wheel_path = out_path / wheel_name
    dist_info = f"{norm_name}-{version}.dist-info"

    files = {
        f"{norm_name}/__init__.py": _render_init_py(variant, version).encode("utf-8"),
        f"{norm_name}/cli.py": _render_cli_py(variant, version).encode("utf-8"),
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n"
        ).encode("utf-8"),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: qasensei-ledger-builder\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ).encode("utf-8"),
        f"{dist_info}/entry_points.txt": (
            f"[console_scripts]\n{dist_name} = {norm_name}:main\n"
        ).encode("utf-8"),
    }
    record_lines = [f"{name},{_record_digest(data)}" for name, data in sorted(files.items())]
    record_lines.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = ("\n".join(record_lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(files.items()):
            zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)

    wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    lock_path = out_path / "requirements.lock"
    lock_path.write_text(f"{dist_name}=={version} --hash=sha256:{wheel_sha}\n", encoding="utf-8")
    return wheel_path, lock_path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--variant", choices=VARIANTS, default="good")
    args = p.parse_args()
    whl, lck = build_ledger_wheel(args.out_dir, variant=args.variant)
    print(f"wheel={whl}\nlock={lck}")


if __name__ == "__main__":
    main()
