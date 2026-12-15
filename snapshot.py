"""Stream an online SQLite backup or restore it to a new, private directory."""
import argparse
from contextlib import closing
from pathlib import Path
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import zipfile

DB_NAME = 'fieldforge.db'
DEFAULT = Path(os.getenv("DATABASE_PATH", "/data/fieldforge.db"))
ATTACHMENTS = 'SELECT name FROM companies WHERE 0'


def inspect_db(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Database integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Missing referenced record")
        names = set()
        for (name,) in db.execute(ATTACHMENTS):
            if not name or Path(name).name != name or name in (".", "..") or "\\" in name:
                raise ValueError("Unexpected attachment path")
            names.add("uploads/" + name)
        return names


def digest(stream):
    result = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        result.update(chunk)
    return result.hexdigest()


def backup(source, output):
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / DB_NAME
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as live:
            with closing(sqlite3.connect(snapshot)) as dest:
                live.backup(dest)
                dest.execute("PRAGMA journal_mode=DELETE")
        files = inspect_db(snapshot)
        manifest = {}
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in [DB_NAME, *sorted(files)]:
                path = snapshot if name == DB_NAME else source.parent / name
                if path.is_symlink() or not path.is_file() or path.parent.is_symlink():
                    raise ValueError("Missing or unsafe backup entry: " + name)
                checksum = hashlib.sha256()
                with path.open("rb") as src, archive.open(name, "w", force_zip64=True) as dst:
                    while chunk := src.read(1024 * 1024):
                        checksum.update(chunk)
                        dst.write(chunk)
                manifest[name] = checksum.hexdigest()
            archive.writestr("manifest.json", json.dumps(manifest, sort_keys=True))


def restore(source, target):
    target.mkdir(mode=0o700, exist_ok=False)
    try:
        with zipfile.ZipFile(source) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            if len(archive.namelist()) != len(manifest) + 1:
                raise ValueError("Unexpected archive entries")

            def copy(name):
                path = target / name
                with archive.open(name) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                with path.open("rb") as f:
                    if digest(f) != manifest[name]:
                        raise ValueError("Checksum mismatch: " + name)

            copy(DB_NAME)
            names = inspect_db(target / DB_NAME)
            if set(manifest) != names | {DB_NAME}:
                raise ValueError("Incomplete backup")
            (target / "uploads").mkdir(mode=0o700)
            for name in names:
                copy(name)
    except BaseException:
        shutil.rmtree(target)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("backup").add_argument("--database", type=Path, default=DEFAULT)
    recovery = commands.add_parser("restore")
    recovery.add_argument("archive", type=Path)
    recovery.add_argument("destination", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "backup":
        if sys.stdout.isatty():
            parser.error("Redirect standard output to a new backup file")
        backup(args.database, sys.stdout.buffer)
    else:
        restore(args.archive, args.destination)
