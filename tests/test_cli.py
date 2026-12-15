import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from securemail.storage import Storage


class CliTests(unittest.TestCase):
    def test_default_storage_is_inside_project(self):
        project = Path(__file__).resolve().parent.parent
        self.assertEqual(Storage().path, project / "data" / "mail.json")

    def test_interactive_end_to_end(self):
        root_password = "root-demo-password"
        user_password = "user-demo-password"
        # Use pipe input deliberately for test automation; on a real terminal,
        # getpass disables keyboard echo.
        steps = [
            root_password, root_password,
            "1", "alice", user_password, user_password, root_password,
            "1", "bob", user_password, user_password, root_password,
            "2", "alice", user_password,
            "1", "bob", "Lab test", "Hello Bob", ".", "5",
            "2", "bob", user_password, "2", "1", "5", "3",
        ]
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-m", "securemail", "--data", directory],
                input="\n".join(steps) + "\n", text=True, capture_output=True, timeout=30,
                env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Registered alice", result.stdout)
        self.assertIn("Registered bob", result.stdout)
        self.assertIn("Sent and encrypted", result.stdout)
        self.assertIn("Sender certificate, RSA-PSS signature and AES-GCM tag verified", result.stdout)
        self.assertIn("Subject: Lab test", result.stdout)
        self.assertIn("Hello Bob", result.stdout)
        self.assertNotIn("REJECTED:", result.stdout)


if __name__ == "__main__":
    unittest.main()
