"""Private, bounded audit trail. No SSH streams, credentials or command text."""
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import time
import weakref


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class StrictHandler(RotatingFileHandler):
    def handleError(self, record):
        raise OSError("Audit unavailable")


class Audit:
    def __init__(self, path):
        self.handler = StrictHandler(path, maxBytes=2**20, backupCount=5)
        # Service objects may outlive individual ASGI sessions.
        self._close = weakref.finalize(self, self.handler.close)

    def close(self):
        self._close()

    def record(self, actor, action, host="", command="", outcome="started"):
        entry = dict(time=time.time(), actor=actor.split(":", 1)[0], action=action,
                     host=digest(host), command=digest(command), outcome=outcome)
        self.handler.handle(logging.makeLogRecord({"msg": json.dumps(entry)}))
