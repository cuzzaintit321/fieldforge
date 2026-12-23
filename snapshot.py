"""Stream an online SQLite backup or restore it to a new, private directory."""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

DB_NAME = "fieldforge.db"
DEFAULT = Path(os.getenv("DATABASE_PATH", "/data/fieldforge.db"))
ATTACHMENTS = "SELECT name FROM companies WHERE 0"
MAX_MANIFEST_BYTES = 5 * 1024 * 1024


def inspect_db(path: Path) -> set[str]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid database path")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Database integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Missing referenced record")
        names: set[str] = set()
        for (name,) in db.execute(ATTACHMENTS):
            if not name or Path(name).name != name or name in (".", "..") or "\\" in name:
                raise ValueError("Unexpected attachment path")
            names.add("uploads/" + name)
        return names


def digest(stream) -> str:
    result = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        result.update(chunk)
    return result.hexdigest()


def backup(source: Path, output) -> None:
    if source.is_symlink() or not source.is_file():
        raise ValueError("Invalid database path")
    source_dir = source.parent.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / DB_NAME
        with (
            closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as live,
            closing(sqlite3.connect(snapshot)) as dest,
        ):
            live.backup(dest)
            dest.execute("PRAGMA journal_mode=DELETE")
        files = inspect_db(snapshot)
        manifest: dict[str, str] = {}
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in [DB_NAME, *sorted(files)]:
                if name == DB_NAME:
                    path = snapshot
                else:
                    path = source.parent / name
                    if not path.resolve().is_relative_to(source_dir):
                        raise ValueError("Unsafe backup entry path: " + name)
                if path.is_symlink() or not path.is_file() or path.parent.is_symlink():
                    raise ValueError("Missing or unsafe backup entry: " + name)
                checksum = hashlib.sha256()
                with path.open("rb") as src, archive.open(name, "w", force_zip64=True) as dst:
                    while chunk := src.read(1024 * 1024):
                        checksum.update(chunk)
                        dst.write(chunk)
                manifest[name] = checksum.hexdigest()
            archive.writestr("manifest.json", json.dumps(manifest, sort_keys=True))


def restore(source, target: Path) -> None:
    target.mkdir(mode=0o700, exist_ok=False)
    target_root = target.resolve()
    try:
        with zipfile.ZipFile(source) as archive:
            namelist = archive.namelist()
            if len(namelist) != len(set(namelist)):
                raise ValueError("Duplicate archive entries")
            manifest_info = archive.getinfo("manifest.json")
            if manifest_info.file_size > MAX_MANIFEST_BYTES:
                raise ValueError("Manifest exceeds size limit")
            manifest = json.loads(archive.read("manifest.json"))
            if not isinstance(manifest, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in manifest.items()
            ):
                raise ValueError("Invalid backup manifest")
            if set(namelist) != set(manifest) | {"manifest.json"}:
                raise ValueError("Unexpected archive entries")

            def copy(name: str) -> None:
                info = archive.getinfo(name)
                if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError("Unsafe archive entry: " + name)
                path = (target_root / name).resolve()
                if not path.is_relative_to(target_root):
                    raise ValueError("Unsafe restore path: " + name)
                with archive.open(name) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                with path.open("rb") as f:
                    if not hmac.compare_digest(digest(f), manifest[name]):
                        raise ValueError("Checksum mismatch: " + name)

            copy(DB_NAME)
            names = inspect_db(target / DB_NAME)
            if set(manifest) != names | {DB_NAME}:
                raise ValueError("Incomplete backup")
            (target / "uploads").mkdir(mode=0o700)
            for name in sorted(names):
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
