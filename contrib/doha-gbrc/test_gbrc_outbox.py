import pytest
from db import open_db
from gbrc_outbox import gbrc_commit, outbox_tick, on_ack


@pytest.fixture
def db():
    d = open_db()
    d.execute("INSERT INTO peers VALUES('B',1)")
    d.execute("INSERT INTO routes VALUES('E','B',1)")
    d.execute("INSERT INTO routes VALUES('F','C',1)")
    return d


def test_commit_updates_epoch_and_invalidates_routes(db):
    assert gbrc_commit(db, "B", 2, ["A", "C"])
    assert db.execute("SELECT accepted_epoch FROM peers WHERE peer_id='B'").fetchone()[0] == 2
    assert db.execute("SELECT valid FROM routes WHERE dest='E'").fetchone()[0] == 0


def test_unrelated_routes_untouched(db):
    gbrc_commit(db, "B", 2, ["A"])
    assert db.execute("SELECT valid FROM routes WHERE dest='F'").fetchone()[0] == 1


def test_stale_or_equal_epoch_rejected_and_nothing_changes(db):
    assert not gbrc_commit(db, "B", 1, ["A"])
    assert not gbrc_commit(db, "B", 0, ["A"])
    assert db.execute("SELECT valid FROM routes WHERE dest='E'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM rerr_outbox").fetchone()[0] == 0


def test_rerr_enqueued_in_same_commit(db):
    gbrc_commit(db, "B", 2, ["A", "C"])
    assert db.execute("SELECT COUNT(*) FROM rerr_outbox").fetchone()[0] == 2


def test_rollback_on_failure(db):
    db.execute("DROP TABLE rerr_outbox")
    with pytest.raises(Exception):
        gbrc_commit(db, "B", 2, ["A"])
    assert db.execute("SELECT accepted_epoch FROM peers WHERE peer_id='B'").fetchone()[0] == 1
    assert db.execute("SELECT valid FROM routes WHERE dest='E'").fetchone()[0] == 1


def test_lost_rerr_is_retried_with_same_id(db):
    gbrc_commit(db, "B", 2, ["A"])
    sent = []
    outbox_tick(db, lambda n, m: sent.append(m), now=0)
    outbox_tick(db, lambda n, m: sent.append(m), now=100)
    assert len(sent) == 2 and sent[0]["id"] == sent[1]["id"]


def test_no_resend_before_backoff_expires(db):
    gbrc_commit(db, "B", 2, ["A"])
    sent = []
    outbox_tick(db, lambda n, m: sent.append(m), now=0)
    outbox_tick(db, lambda n, m: sent.append(m), now=0.1)
    assert len(sent) == 1


def test_lost_ack_causes_duplicate_then_stops_after_ack(db):
    gbrc_commit(db, "B", 2, ["A"])
    sent = []
    outbox_tick(db, lambda n, m: sent.append(m), now=0)
    outbox_tick(db, lambda n, m: sent.append(m), now=100)
    on_ack(db, sent[0]["id"], "A")
    on_ack(db, sent[0]["id"], "A")
    outbox_tick(db, lambda n, m: sent.append(m), now=500)
    assert len(sent) == 2


def test_gives_up_after_max_attempts(db):
    gbrc_commit(db, "B", 2, ["A"])
    for i in range(10):
        outbox_tick(db, lambda n, m: None, now=i * 1000)
    assert db.execute("SELECT state FROM rerr_outbox").fetchone()[0] == "FAILED"


def test_backoff_grows(db):
    gbrc_commit(db, "B", 2, ["A"])
    gaps, prev = [], 0
    for _ in range(4):
        outbox_tick(db, lambda n, m: None, now=prev)
        nr = db.execute("SELECT next_retry FROM rerr_outbox").fetchone()[0]
        gaps.append(nr - prev)
        prev = nr
    assert gaps[0] < gaps[1] < gaps[2] < gaps[3]
