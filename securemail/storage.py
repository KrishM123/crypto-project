"""JSON persistence and reversible binary representation."""
import base64
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

DEFAULT_DATA_DIRECTORY = Path(__file__).resolve().parent.parent / "data"


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def decode_bytes(data):
    return base64.b64decode(data, validate=True)


def canonical_json(value):
    """The same bytes must be signed and verified, independent of JSON formatting."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def write_private(path, data):
    """Atomically write a file with owner-only permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


class Storage:
    def __init__(self, directory=DEFAULT_DATA_DIRECTORY):
        self.directory = Path(directory)
        self.path = self.directory / "mail.json"
        self.root_cert = self.directory / "root-ca.pem"
        self.root_key = self.directory / "root-ca-key.pem"
        self.lock_path = self.directory / "mail.lock"

    @contextmanager
    def locked(self):
        """Serialize read-modify-write operations across local processes.

        Lock a separate, stable file because save() replaces mail.json atomically.
        Readers can safely load either the old or new complete JSON snapshot.
        """
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "rb+") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)

    @contextmanager
    def transaction(self):
        """Read the latest state under the lock and publish on success only."""
        with self.locked():
            state = self.load()
            yield state
            self.save(state)

    def load(self):
        if not self.path.exists():
            return {"version": 1, "users": {}, "messages": []}
        with self.path.open(encoding="utf-8") as file:
            data = json.load(file)
        if data.get("version") != 1:
            raise ValueError("Unsupported storage version.")
        return data

    def save(self, state):
        write_private(self.path, json.dumps(state, ensure_ascii=False,
                                           indent=2).encode("utf-8"))
