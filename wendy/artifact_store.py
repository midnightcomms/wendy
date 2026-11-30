"""Encrypt persistent scan artifacts with the unlocked account data key."""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import shutil
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import auth_store


MAGIC = b"WENDYENC1"
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024
ROOT = Path(os.environ.get("APP_DATA_DIR", "data")) / "artifacts"
ACTIVE_ROOT = Path("/dev/shm/wendy-active")


def set_root(root: Path) -> None:
    global ROOT
    ROOT = root


def _aad(path: Path) -> bytes:
    return path.absolute().relative_to(ROOT.absolute()).as_posix().encode("utf-8")


def _active(path: Path) -> bool:
    try:
        relative = path.absolute().relative_to(ROOT.absolute())
    except ValueError:
        return False
    return bool(relative.parts) and (ROOT / relative.parts[0]).is_symlink()


def _encrypt(source: BinaryIO, destination: BinaryIO, path: Path) -> None:
    nonce = os.urandom(NONCE_SIZE)
    cipher = Cipher(algorithms.AES(auth_store.data_key()), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(_aad(path))
    destination.write(MAGIC + nonce)
    while chunk := source.read(CHUNK_SIZE):
        destination.write(cipher.update(chunk))
    destination.write(cipher.finalize())
    destination.write(cipher.tag)


def encrypted(path: str | Path) -> bool:
    if _active(Path(path)):
        return False
    with Path(path).open("rb") as source:
        return source.read(len(MAGIC)) == MAGIC


def seal_file(path: Path) -> None:
    if encrypted(path):
        return
    with path.open("rb") as source, tempfile.NamedTemporaryFile(dir=path.parent, prefix=".wendy-",
                                                                   delete=False) as destination:
        temporary = Path(destination.name)
        try:
            _encrypt(source, destination, path)
            destination.flush()
            os.fsync(destination.fileno())
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
    os.replace(temporary, path)


def read_bytes(path: str | Path) -> bytes:
    path = Path(path)
    with path.open("rb") as source:
        if _active(path) or source.read(len(MAGIC)) != MAGIC:
            source.seek(0)
            return source.read()
        nonce = source.read(NONCE_SIZE)
        total = path.stat().st_size
        if len(nonce) != NONCE_SIZE or total < len(MAGIC) + NONCE_SIZE + TAG_SIZE:
            raise ValueError("Encrypted artifact is truncated")
        source.seek(total - TAG_SIZE)
        tag = source.read(TAG_SIZE)
        source.seek(len(MAGIC) + NONCE_SIZE)
        remaining = total - len(MAGIC) - NONCE_SIZE - TAG_SIZE
        cipher = Cipher(algorithms.AES(auth_store.data_key()), modes.GCM(nonce, tag)).decryptor()
        cipher.authenticate_additional_data(_aad(path))
        output = io.BytesIO()
        while remaining:
            chunk = source.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise ValueError("Encrypted artifact is truncated")
            output.write(cipher.update(chunk))
            remaining -= len(chunk)
        output.write(cipher.finalize())
        return output.getvalue()


def write_encrypted_stream(path: Path, source: BinaryIO, *, max_bytes: int,
                           sample_buffer: bytearray | None = None) -> dict[str, int | str]:
    """Encrypt a streamed download directly into the account's artifact volume."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / f".wendy-{uuid.uuid4().hex}"
    sha1, sha256 = hashlib.sha1(usedforsecurity=False), hashlib.sha256()
    size = 0
    nonce = os.urandom(NONCE_SIZE)
    cipher = Cipher(algorithms.AES(auth_store.data_key()), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(_aad(path))
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(MAGIC + nonce)
            while chunk := source.read(min(1024 * 1024, max_bytes - size + 1)):
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("File exceeds the bulk download size limit")
                sha1.update(chunk)
                sha256.update(chunk)
                if sample_buffer is not None and len(sample_buffer) < 8192:
                    sample_buffer.extend(chunk[:8192 - len(sample_buffer)])
                destination.write(cipher.update(chunk))
            destination.write(cipher.finalize())
            destination.write(cipher.tag)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return {"size": size, "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def iter_decrypted_chunks(path: Path) -> Iterator[bytes]:
    """Read an encrypted artifact without loading the whole file into memory."""
    with path.open("rb") as source:
        if source.read(len(MAGIC)) != MAGIC:
            raise ValueError("Bulk file is not encrypted")
        nonce = source.read(NONCE_SIZE)
        total = path.stat().st_size
        if len(nonce) != NONCE_SIZE or total < len(MAGIC) + NONCE_SIZE + TAG_SIZE:
            raise ValueError("Encrypted artifact is truncated")
        source.seek(total - TAG_SIZE)
        tag = source.read(TAG_SIZE)
        source.seek(len(MAGIC) + NONCE_SIZE)
        remaining = total - len(MAGIC) - NONCE_SIZE - TAG_SIZE
        cipher = Cipher(algorithms.AES(auth_store.data_key()), modes.GCM(nonce, tag)).decryptor()
        cipher.authenticate_additional_data(_aad(path))
        while remaining:
            chunk = source.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise ValueError("Encrypted artifact is truncated")
            remaining -= len(chunk)
            yield cipher.update(chunk)
        cipher.finalize()


def verify_encrypted_file(path: Path) -> None:
    for _ in iter_decrypted_chunks(path):
        pass


def read_gzip(path: str | Path) -> bytes:
    return gzip.decompress(read_bytes(path))


def read_gzip_text(path: str | Path, *, encoding: str = "utf-8", errors: str = "replace") -> str:
    return read_gzip(path).decode(encoding, errors=errors)


def open_bytes(path: str | Path) -> io.BytesIO:
    return io.BytesIO(read_bytes(path))


def open_gzip(path: str | Path) -> gzip.GzipFile:
    return gzip.GzipFile(fileobj=open_bytes(path), mode="rb")


def open_gzip_text(path: str | Path, *, encoding: str = "utf-8",
                   errors: str = "replace") -> io.TextIOWrapper:
    return io.TextIOWrapper(open_gzip(path), encoding=encoding, errors=errors)


@contextmanager
def temporary_plaintext(path: Path) -> Iterator[Path]:
    if not encrypted(path):
        yield path
        return
    # Playwright identifies compressed HAR archives by the .zip filename suffix.
    with tempfile.NamedTemporaryFile(dir="/dev/shm", prefix="wendy-artifact-",
                                     suffix="".join(path.suffixes), delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(read_bytes(path))
            handle.flush()
            yield temporary
        finally:
            temporary.unlink(missing_ok=True)


def prepare_scan(scan_id: str) -> None:
    scan_id = str(uuid.UUID(scan_id))
    ROOT.mkdir(parents=True, exist_ok=True)
    ACTIVE_ROOT.mkdir(parents=True, exist_ok=True)
    destination = ROOT / scan_id
    active = ACTIVE_ROOT / scan_id
    if destination.is_symlink():
        destination.unlink()
    elif destination.exists():
        shutil.rmtree(destination)
    if active.exists():
        shutil.rmtree(active)
    active.mkdir(mode=0o700)
    destination.symlink_to(active, target_is_directory=True)


def promote_scan(scan_id: str) -> None:
    scan_id = str(uuid.UUID(scan_id))
    link = ROOT / scan_id
    if not link.is_symlink():
        return
    active = link.resolve()
    if not active.is_dir():
        raise FileNotFoundError("Active scan artifacts are unavailable")
    sealed = ROOT / f".{scan_id}.sealed-{uuid.uuid4().hex}"
    sealed.mkdir(mode=0o700)
    try:
        for source in active.rglob("*"):
            relative = source.relative_to(active)
            target = sealed / relative
            if source.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            elif source.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.open("rb") as reader, target.open("xb") as writer:
                    _encrypt(reader, writer, link / relative)
        link.unlink()
        os.replace(sealed, link)
    except Exception:
        shutil.rmtree(sealed, ignore_errors=True)
        raise
    shutil.rmtree(active)


def seal_existing() -> None:
    if not ROOT.is_dir():
        return
    for scan_dir in ROOT.iterdir():
        if scan_dir.is_symlink():
            scan_dir.unlink()  # The tmpfs staging directory vanished on restart.
            continue
        if scan_dir.is_dir() and not scan_dir.name.startswith("."):
            for path in scan_dir.rglob("*"):
                if path.is_file():
                    if path.name.startswith(".wendy-"):
                        path.unlink()  # Incomplete encrypted replacement from a previous process.
                    else:
                        seal_file(path)
