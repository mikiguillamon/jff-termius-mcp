"""Transfer policy and byte-preserving operations with an in-memory SFTP fixture."""
import errno
import io
import posixpath
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from gateway.sftp import listing, read_file, write_file, checked_path, MAX_BYTES


def attrs(mode, size=0):
    return SimpleNamespace(st_mode=mode, st_size=size, st_uid=1000, st_gid=1000, st_mtime=1)


class File(io.BytesIO):
    def __init__(self, client, path, mode):
        self.client, self.path, self.mode = client, path, mode
        super().__init__(client.data.get(path, b""))
    def stat(self):
        return attrs(stat.S_IFREG | 0o600, len(self.getvalue()))
    def chmod(self, mode): pass
    def chown(self, uid, gid): pass
    def close(self):
        if not self.closed and "w" in self.mode:
            self.client.data[self.path] = self.getvalue()
        super().close()


class FakeSFTP:
    def __init__(self):
        self.data = {"/home/doc.txt": b"old", "/home/.env": b"SECRET"}
        self.symlinks = {"/home/link"}
        self.dirs = {"/", "/home"}
    def normalize(self, path): return "/home"
    def lstat(self, path):
        if path in self.dirs: return attrs(stat.S_IFDIR | 0o700)
        if path in self.symlinks: return attrs(stat.S_IFLNK | 0o777)
        if path in self.data: return attrs(stat.S_IFREG | 0o600, len(self.data[path]))
        raise OSError(errno.ENOENT, "missing")
    def listdir_iter(self, path, read_aheads):
        for name in self.data:
            if posixpath.dirname(name) == path:
                yield SimpleNamespace(filename=posixpath.basename(name), **vars(self.lstat(name)))
    def open(self, path, mode):
        if "x" in mode and path in self.data: raise FileExistsError()
        return File(self, path, mode)
    def rename(self, old, new):
        if new in self.data: raise FileExistsError()
        self.posix_rename(old, new)
    def posix_rename(self, old, new):
        self.data[new] = self.data.pop(old)
    def remove(self, path): del self.data[path]


class SFTPTests(unittest.TestCase):
    def setUp(self): self.sftp = FakeSFTP()
    def test_listing_and_reads(self):
        self.assertIn("doc.txt", [i["name"] for i in listing(self.sftp, ".")["entries"]])
        self.assertEqual(read_file(self.sftp, "doc.txt", "utf8")["content"], "old")
        self.assertEqual(read_file(self.sftp, "doc.txt", "base64")["content"], "b2xk")
    def test_create_and_explicit_overwrite(self):
        result = write_file(self.sftp, "new.txt", "aGVsbG8=", "base64", False)
        self.assertFalse(result["overwritten"])
        self.assertEqual(self.sftp.data["/home/new.txt"], b"hello")
        with self.assertRaises(FileExistsError):
            write_file(self.sftp, "doc.txt", "new", "utf8", False)
        self.assertEqual(self.sftp.data["/home/doc.txt"], b"old")
        self.assertTrue(write_file(self.sftp, "doc.txt", "new", "utf8", True)["overwritten"])
        self.assertEqual(self.sftp.data["/home/doc.txt"], b"new")
        self.assertFalse(any(".jff-transfer-" in p for p in self.sftp.data))
    def test_denied_paths_and_limits(self):
        for path in ["../etc/passwd","/proc/1/environ","/home/.env","/home/link","/home/key.pem"]:
            with self.subTest(path=path), self.assertRaises((ValueError, PermissionError)):
                checked_path(self.sftp, path)
        with self.assertRaises(ValueError):
            write_file(self.sftp, "x", "a"*(MAX_BYTES+1), "utf8", False)
        with self.assertRaises(ValueError):
            write_file(self.sftp, "x", "!!!", "base64", False)
        self.sftp.data["/home/big"] = b"a"*(MAX_BYTES+1)
        with self.assertRaises(ValueError):
            read_file(self.sftp, "big", "utf8")
    def test_upload_cleanup_on_failure(self):
        with patch.object(self.sftp, "rename", side_effect=OSError("failure")):
            with self.assertRaises(OSError):
                write_file(self.sftp, "new", "new", "utf8", False)
        self.assertFalse(any(".jff-transfer-" in p for p in self.sftp.data))
