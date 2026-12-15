import io
from pathlib import Path
import sqlite3
import tempfile
import unittest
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
            with self.assertRaises(Exception):
                restore(io.BytesIO(b"broken"), root / "bad")
            self.assertFalse((root / "bad").exists())
