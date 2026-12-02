"""Per-user webhook records, including the original Windows DPAPI format."""

import base64
import ctypes
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


class WebhookError(Exception):
    """A status name safe to return to the caller."""


def store_directory():
    if os.name == "nt":
        base = Path(os.environ["LOCALAPPDATA"])
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    return base / "send-webhook" / "aliases"


def alias_file(directory, name):
    if os.name == "nt":
        # Match .NET ToUpperInvariant, including characters like ß and dotless i.
        capacity = len(name.encode("utf-16-le")) // 2 + 1
        output = ctypes.create_unicode_buffer(capacity)
        if not ctypes.windll.kernel32.LCMapStringEx(
            "", 0x200, name, -1, output, capacity, None, None, 0
        ):
            raise OSError("Windows alias normalization failed")
        key = output.value
    else:
        key = name.casefold()
    digest = hashlib.sha256(key.encode()).hexdigest().upper()
    return directory / (digest + ".json")


def publish_once(path, content):
    """Publish complete bytes without overwriting a concurrent registration."""
    f = tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False)
    temp = Path(f.name)
    try:
        with f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "nt":
            os.rename(temp, path)
        else:
            os.link(temp, path)
    except FileExistsError:
        pass
    finally:
        temp.unlink(missing_ok=True)


def dpapi(data, encrypt):
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("pointer", ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.cast(buf, ctypes.c_void_p))
    target = Blob()
    lib = ctypes.windll.crypt32
    transform = lib.CryptProtectData if encrypt else lib.CryptUnprotectData
    if not transform(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(target.pointer, target.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(target.pointer))


class Secrets:
    def __init__(self, directory, create=False):
        if os.name != "nt":
            try:
                from cryptography.fernet import Fernet
            except ImportError:
                raise WebhookError("missing_cryptography") from None
            key_path = directory / "storage.key"
            if create and not key_path.exists() and not any(directory.glob("*.json")):
                publish_once(key_path, Fernet.generate_key())
            self.fernet = Fernet(key_path.read_bytes())

    def protect(self, text):
        data = text.encode()
        if os.name == "nt":
            return base64.b64encode(dpapi(data, True)).decode("ascii")
        return self.fernet.encrypt(data).decode("ascii")

    def reveal(self, value):
        if os.name == "nt":
            return dpapi(base64.b64decode(value, validate=True), False).decode()
        return self.fernet.decrypt(value.encode("ascii")).decode()


def read_record(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save(path, name, url, secret):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    secrets = Secrets(path.parent, create=True)
    if not path.exists():
        record = {"alias": name, "endpoint": secrets.protect(url)}
        if secret:
            record["secret"] = secrets.protect(secret)
        publish_once(path, json.dumps(record, ensure_ascii=False).encode())
    record = read_record(path)
    if secrets.reveal(record["endpoint"]) != url:
        raise WebhookError("alias_conflict")
    if secret and ("secret" not in record or secrets.reveal(record["secret"]) != secret):
        raise WebhookError("signing_secret_conflict")
    return {"status": "saved", "alias": record["alias"]}
