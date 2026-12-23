"""Small, bounded file transfers over the same pinned SSH account."""
import base64
import binascii
import errno
import hashlib
import posixpath
import secrets
import stat
import threading
import paramiko
from gateway.ssh_security import connect

MAX_BYTES = 32768
MAX_ENTRIES = 100
# Prevent obvious accidental credential reads. Not a general secret detector.
DENIED = {".ssh", ".gnupg", ".aws", ".kube", ".netrc", ".git-credentials",
          ".env", "shadow", "gshadow", "wp-config.php", "id_rsa", "id_ed25519"}
SYSTEM_ROOTS = {"/proc", "/sys", "/dev"}


def checked_path(sftp, path, *, missing=False):
    if (not isinstance(path, str) or not path or len(path.encode("utf-8")) > 2048
            or any(not c.isprintable() for c in path) or ".." in path.split("/")):
        raise ValueError("Invalid path")
    home = sftp.normalize(".")
    full = posixpath.normpath(path if path.startswith("/") else posixpath.join(home, path))
    if full.startswith("//") or not full.startswith("/"):
        raise ValueError("Invalid absolute path")
    if any(full == root or full.startswith(root + "/") for root in SYSTEM_ROOTS):
        raise PermissionError("System pseudo-filesystem unavailable")
    parts = full.strip("/").split("/") if full != "/" else []
    current = "/"
    for i, part in enumerate(parts):
        if (part.lower() in DENIED or part.lower().startswith(".env.")
                or part.lower().endswith((".pem", ".key", ".p12", ".pfx"))):
            raise PermissionError("Credential-like path unavailable")
        current = posixpath.join(current, part)
        try:
            attrs = sftp.lstat(current)
        except OSError as exc:
            if missing and i == len(parts)-1 and exc.errno == errno.ENOENT:
                return full, None
            raise
        if stat.S_ISLNK(attrs.st_mode):
            raise PermissionError("Symbolic links unavailable")
        if i < len(parts)-1 and not stat.S_ISDIR(attrs.st_mode):
            raise ValueError("Invalid parent")
    return full, sftp.lstat(full) if not parts else attrs


def encode(data, encoding):
    if encoding == "utf8":
        return data.decode("utf-8", "strict")
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    raise ValueError("Unknown encoding")


def decode(content, encoding):
    if not isinstance(content, str) or len(content) > MAX_BYTES*2:
        raise ValueError("Invalid content")
    if encoding == "utf8":
        data = content.encode("utf-8")
    elif encoding == "base64":
        try:
            data = base64.b64decode(content, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("Invalid base64") from None
    else:
        raise ValueError("Unknown encoding")
    if len(data) > MAX_BYTES:
        raise ValueError("File exceeds transfer limit")
    return data


def listing(sftp, path):
    full, attrs = checked_path(sftp, path)
    if not stat.S_ISDIR(attrs.st_mode):
        raise ValueError("Directory required")
    entries = []
    for item in sftp.listdir_iter(full, read_aheads=1):
        if len(entries) >= MAX_ENTRIES:
            return dict(path=full, entries=entries, truncated=True)
        kind = ("directory" if stat.S_ISDIR(item.st_mode) else "file" if stat.S_ISREG(item.st_mode)
                else "symlink" if stat.S_ISLNK(item.st_mode) else "other")
        entries.append(dict(name=item.filename, type=kind, size=item.st_size))
    return dict(path=full, entries=entries, truncated=False)


def read_file(sftp, path, encoding):
    full, attrs = checked_path(sftp, path)
    if not stat.S_ISREG(attrs.st_mode) or attrs.st_size > MAX_BYTES:
        raise ValueError("Regular file within transfer limit required")
    with sftp.open(full, "rb") as f:
        if not stat.S_ISREG(f.stat().st_mode):
            raise ValueError("Regular file required")
        data = f.read(MAX_BYTES+1)
    if len(data) > MAX_BYTES:
        raise ValueError("File exceeds transfer limit")
    return dict(path=full, encoding=encoding, content=encode(data, encoding),
                size=len(data), sha256=hashlib.sha256(data).hexdigest())


def write_file(sftp, path, content, encoding, overwrite):
    data = decode(content, encoding)
    if type(overwrite) is not bool:
        raise ValueError("Invalid overwrite option")
    full, attrs = checked_path(sftp, path, missing=True)
    if attrs is not None and (not overwrite or not stat.S_ISREG(attrs.st_mode)):
        raise FileExistsError("Explicit overwrite of regular file required")
    temporary = posixpath.join(posixpath.dirname(full), ".jff-transfer-"+secrets.token_hex(16))
    created = False
    try:
        with sftp.open(temporary, "wxb") as f:
            created = True
            f.chmod(0o600)
            f.write(data)
            f.flush()
            if f.stat().st_size != len(data):
                raise OSError("Incomplete upload")
            if attrs is not None:
                current = f.stat()
                if (current.st_uid, current.st_gid) != (attrs.st_uid, attrs.st_gid):
                    f.chown(attrs.st_uid, attrs.st_gid)
                f.chmod(stat.S_IMODE(attrs.st_mode) & 0o777)
        # Recheck path before commit; SFTP cannot eliminate remote filesystem races.
        _, current = checked_path(sftp, path, missing=True)
        if attrs is None:
            if current is not None:
                raise FileExistsError("Destination appeared")
            sftp.rename(temporary, full)
        else:
            if current is None or not stat.S_ISREG(current.st_mode) or (current.st_size, current.st_mtime, current.st_uid, current.st_gid, current.st_mode) != (attrs.st_size, attrs.st_mtime, attrs.st_uid, attrs.st_gid, attrs.st_mode):
                raise OSError("Destination changed")
            sftp.posix_rename(temporary, full)
        created = False
        return dict(path=full, size=len(data), sha256=hashlib.sha256(data).hexdigest(), overwritten=attrs is not None)
    finally:
        if created:
            try:
                sftp.remove(temporary)
            except OSError:
                pass


def transfer(target, trust, fingerprint, operation, path, *, timeout=25,
             content="", encoding="utf8", overwrite=False):
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ValueError("Invalid timeout")
    client = paramiko.SSHClient()
    timer = threading.Timer(timeout, client.close)
    timer.start()
    try:
        connect(client, target, trust, min(6, timeout))
        if client.get_transport().get_remote_server_key().fingerprint != fingerprint:
            raise PermissionError("Key changed")
        with client.open_sftp() as sftp:
            sftp.get_channel().settimeout(min(10, timeout))
            if operation == "list":
                return listing(sftp, path)
            if operation == "read":
                return read_file(sftp, path, encoding)
            if operation == "write":
                return write_file(sftp, path, content, encoding, overwrite)
            raise ValueError("Invalid transfer operation")
    finally:
        timer.cancel()
        client.close()
