import hashlib
import io
import json
import sqlite3
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from snapshot import DB_NAME, backup, restore


class RecoveryTest(unittest.TestCase):
    def test_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "uploads").mkdir()
            (root / "uploads/demo.pdf").write_bytes(b"demo")
            with sqlite3.connect(root / DB_NAME) as db:
                db.executescript("CREATE TABLE companies(name); INSERT INTO companies VALUES('demo');")
            db.close()
            archive = io.BytesIO()
            backup(root / DB_NAME, archive)
            target = root / "recovered"
            restore(archive, target)
            self.assertTrue((target / DB_NAME).is_file())
            with sqlite3.connect(target / DB_NAME) as restored:
                self.assertEqual(restored.execute("SELECT name FROM companies").fetchone(), ("demo",))
            restored.close()
            with self.assertRaises(FileExistsError):
                restore(archive, target)
            with self.assertRaises(zipfile.BadZipFile):
                restore(io.BytesIO(b"broken"), root / "bad")
            self.assertFalse((root / "bad").exists())

    def test_zip_slip_and_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / DB_NAME
            with sqlite3.connect(db_path) as db:
                db.executescript("CREATE TABLE companies(name); INSERT INTO companies VALUES('demo');")
            db.close()
            db_bytes = db_path.read_bytes()
            db_hash = hashlib.sha256(db_bytes).hexdigest()

            # Traversal entry inside archive
            traversal_zip = io.BytesIO()
            with zipfile.ZipFile(traversal_zip, "w") as zf:
                zf.writestr(DB_NAME, db_bytes)
                zf.writestr("../escape.txt", b"pwned")
                zf.writestr("manifest.json", json.dumps({DB_NAME: db_hash, "../escape.txt": hashlib.sha256(b"pwned").hexdigest()}))
            traversal_zip.seek(0)
            with self.assertRaises(ValueError):
                restore(traversal_zip, root / "escape_target")
            self.assertFalse((root / "escape.txt").exists())
            self.assertFalse((root / "escape_target").exists())

            # Tampered checksum
            tampered_zip = io.BytesIO()
            with zipfile.ZipFile(tampered_zip, "w") as zf:
                zf.writestr(DB_NAME, db_bytes)
                zf.writestr("manifest.json", json.dumps({DB_NAME: "0" * 64}))
            tampered_zip.seek(0)
            with self.assertRaises(ValueError):
                restore(tampered_zip, root / "tampered_target")
            self.assertFalse((root / "tampered_target").exists())

            # Symlink entry inside archive
            symlink_zip = io.BytesIO()
            with zipfile.ZipFile(symlink_zip, "w") as zf:
                info = zipfile.ZipInfo(DB_NAME)
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, b"/etc/passwd")
                zf.writestr("manifest.json", json.dumps({DB_NAME: hashlib.sha256(b"/etc/passwd").hexdigest()}))
            symlink_zip.seek(0)
            with self.assertRaises(ValueError):
                restore(symlink_zip, root / "symlink_target")
            self.assertFalse((root / "symlink_target").exists())
