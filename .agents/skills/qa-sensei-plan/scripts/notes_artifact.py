#!/usr/bin/env python3
"""Build a disposable, offline `notes-cli` wheel and the inputs that name it for installed-package/1.

Writes into a new directory: the wheel, a hash-pinned lock file, subject.json and runtime.json.
Nothing is installed or executed. Variants model the builds a QA check must tell apart.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import zipfile

VARIANTS = {
    "durable": "stores notes on disk; the restart check should pass",
    "volatile": "keeps notes in memory; save exits 0 but a later process cannot find the note",
    "lingering": "like volatile, and each save leaves a detached child behind (unresolved cleanup)",
    "hang": "save never answers within the operation timeout (missing observation)",
}

CLI = '''import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

VARIANT = {variant!r}


def _load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {{}}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="notes")
    parser.add_argument("--version", action="store_true")
    commands = parser.add_subparsers(dest="command")
    add = commands.add_parser("add")
    add.add_argument("--text", required=True)
    add.add_argument("--json", action="store_true")
    show = commands.add_parser("show")
    show.add_argument("note_id")
    show.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.version:
        print("notes-cli 1.0.0")
        return 0
    store = Path(os.environ["NOTES_DATA_DIR"]) / "notes.json"
    durable = VARIANT in ("durable", "hang")
    if args.command == "add":
        if VARIANT == "hang":
            time.sleep(30)
        notes = _load(store) if durable else {{}}
        note = {{"id": "note-%d" % (len(notes) + 1), "text": args.text}}
        if durable:
            notes[note["id"]] = note
            store.write_text(json.dumps(notes), encoding="utf-8")
        if VARIANT == "lingering":
            subprocess.Popen(
                [sys.executable, "-c",
                 "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        print(json.dumps(note, sort_keys=True))
        return 0
    if args.command == "show":
        note = _load(store).get(args.note_id)
        if note is None:
            print(json.dumps({{"found": False, "id": None, "text": None}}, sort_keys=True))
            return 1 if durable else 0
        print(json.dumps(note, sort_keys=True))
        return 0
    parser.error("expected --version, add or show")
'''


def build_wheel(out_dir, variant):
    info = "notes_cli-1.0.0.dist-info"
    files = {
        "notes_cli/__init__.py": b"from .cli import main\n",
        "notes_cli/cli.py": CLI.format(variant=variant).encode("utf-8"),
        f"{info}/METADATA": b"Metadata-Version: 2.1\nName: notes-cli\nVersion: 1.0.0\n",
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": b"[console_scripts]\nnotes = notes_cli:main\n",
    }
    record = [
        f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}"
        for name, data in sorted(files.items())
    ]
    files[f"{info}/RECORD"] = ("\n".join([*record, f"{info}/RECORD,,"]) + "\n").encode("utf-8")
    wheel = out_dir / "notes_cli-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "x", compression=zipfile.ZIP_STORED) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, data)
    return wheel


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="; ".join(f"{k}: {v}" for k, v in VARIANTS.items()))
    parser.add_argument("--variant", choices=sorted(VARIANTS), required=True)
    parser.add_argument("--out", required=True, help="new directory (refused if it exists)")
    args = parser.parse_args(argv)
    out = Path(args.out).resolve()
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        print(f"refused: {out} already exists; choose a new directory", file=sys.stderr)
        return 2
    wheel = build_wheel(out, args.variant)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    lock = out / "requirements.lock"
    lock.write_text(f"notes-cli==1.0.0 --hash=sha256:{digest}\n", encoding="utf-8")
    subject = {
        "kind": "package", "label": "notes-cli", "source_qualified": False, "candidate_ref": None,
        "artifact": {"kind": "python_wheel", "platform": "py3-none-any", "algorithm": "sha256",
                     "digest_scope": "wheel_archive", "expected_sha256": digest},
    }
    runtime = {
        "wheel_path": str(wheel), "lock_path": str(lock), "dist_name": "notes-cli", "version": "1.0.0",
        "module_name": "notes_cli", "entry_point": "notes", "expected_wheel_sha256": digest,
        "op_timeout_seconds": 5,
    }
    for name, value in (("subject", subject), ("runtime", runtime)):
        (out / f"{name}.json").write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"variant": args.variant, "wheel": str(wheel), "wheel_sha256": digest}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
