"""Local approval state machine. Only a trusted admin interface may approve."""
import sqlite3
import time
import secrets
from contextlib import closing

class Approvals:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, actor TEXT NOT NULL, target TEXT NOT NULL,
                command TEXT NOT NULL, expires REAL NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','approved','consumed','rejected')),
                approver TEXT)""")

    def request(self, actor, target, command, ttl=300):
        if not all(type(v) is str and 0 < len(v) <= 4096 and '\x00' not in v
                   for v in (actor, target, command)):
            raise ValueError("Invalid request")
        if type(ttl) is not int or not 1 <= ttl <= 600:
            raise ValueError("Invalid TTL")
        token = secrets.token_urlsafe(32)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM approvals WHERE expires<?", (time.time()-86400,))
            if db.execute("SELECT COUNT(*) FROM approvals WHERE expires>? AND state IN ('pending','approved')",
                          (time.time(),)).fetchone()[0] >= 32:
                raise PermissionError("Approval queue full")
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,'pending',NULL)",
                       (token, actor, target, command, time.time()+ttl))
        return token

    def decide(self, token, approver, approve):
        # Caller must authenticate approver independently of the MCP.
        if not isinstance(approver, str) or not approver or type(approve) is not bool:
            raise ValueError("Invalid decision")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute(
                """UPDATE approvals SET state=?, approver=?
                   WHERE id=? AND state='pending' AND expires>?""",
                ('approved' if approve else 'rejected', approver, token, time.time()))
            if result.rowcount != 1:
                raise PermissionError("Approval unavailable")

    def consume(self, token, actor, target, command):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute(
                """UPDATE approvals SET state='consumed'
                   WHERE id=? AND actor=? AND target=? AND command=?
                   AND state='approved' AND expires>?""",
                (token, actor, target, command, time.time()))
            if result.rowcount != 1:
                raise PermissionError("Approval unavailable or mismatched")

    def pending(self, token):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """SELECT actor,target,command,expires FROM approvals
                   WHERE id=? AND state='pending' AND expires>?""",
                (token, time.time())).fetchone()
        if row is None:
            raise PermissionError("Approval unavailable")
        return row

    def check(self, token, actor, target, command):
        """Preflight only. Atomic consume still runs immediately before execution."""
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """SELECT 1 FROM approvals WHERE id=? AND actor=? AND target=?
                   AND command=? AND state='approved' AND expires>?""",
                (token, actor, target, command, time.time())).fetchone()
        if not row:
            raise PermissionError("Approval unavailable")
