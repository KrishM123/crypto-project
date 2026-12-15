"""JSON persistence and reversible binary representation."""
import base64
import json
import os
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
    """Write a file with owner-only permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)


class Storage:
    def __init__(self, directory=DEFAULT_DATA_DIRECTORY):
        self.directory = Path(directory)
        self.path = self.directory / "mail.json"
        self.root_cert = self.directory / "root-ca.pem"
        self.root_key = self.directory / "root-ca-key.pem"

    def load(self):
        if not self.path.exists():
            return {"users": {}, "messages": []}
        with self.path.open(encoding="utf-8") as file:
            return json.load(file)

    def save(self, state):
        write_private(self.path, json.dumps(state, ensure_ascii=False,
                                           indent=2).encode("utf-8"))
