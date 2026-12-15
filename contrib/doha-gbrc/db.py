import sqlite3
# Database tables: peers (accepted epoch), routes (routing table), rerr_outbox (pending RERR messages)
SCHEMA = """
CREATE TABLE IF NOT EXISTS peers (peer_id TEXT PRIMARY KEY, accepted_epoch INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS routes (dest TEXT PRIMARY KEY, next_hop TEXT, valid INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS rerr_outbox (
  rerr_id TEXT, neighbor TEXT, dest TEXT,
  state TEXT NOT NULL DEFAULT 'PENDING',
  attempts INTEGER NOT NULL DEFAULT 0,
  next_retry REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (rerr_id, neighbor));
"""


def open_db(path=":memory:"):
    db = sqlite3.connect(path, isolation_level=None)
    db.executescript(SCHEMA)
    return db
