import time, random, uuid

MAX_ATTEMPTS, BASE, CAP = 5, 1.0, 30.0


def gbrc_commit(db, peer, new_epoch, neighbors):
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT accepted_epoch FROM peers WHERE peer_id=?", (peer,)).fetchone()
        if row and new_epoch <= row[0]:
            db.execute("ROLLBACK")
            return False
        db.execute("INSERT INTO peers VALUES(?,?) ON CONFLICT(peer_id) "
                   "DO UPDATE SET accepted_epoch=excluded.accepted_epoch", (peer, new_epoch))
        dead = [r[0] for r in db.execute(
            "SELECT dest FROM routes WHERE next_hop=? AND valid=1", (peer,))]
        db.execute("UPDATE routes SET valid=0 WHERE next_hop=? AND valid=1", (peer,))
        for dest in dead:
            rid = uuid.uuid4().hex
            for n in neighbors:
                db.execute("INSERT INTO rerr_outbox(rerr_id,neighbor,dest) VALUES(?,?,?)",
                           (rid, n, dest))
        db.execute("COMMIT")
        return True
    except Exception:
        db.execute("ROLLBACK")
        raise


def outbox_tick(db, send, now=None):
    now = time.time() if now is None else now
    rows = db.execute("SELECT rerr_id,neighbor,dest,attempts FROM rerr_outbox "
                      "WHERE state='PENDING' AND next_retry<=?", (now,)).fetchall()
    for rid, nb, dest, att in rows:
        send(nb, {"type": "RERR", "id": rid, "dest": dest})
        att += 1
        if att >= MAX_ATTEMPTS:
            db.execute("UPDATE rerr_outbox SET state='FAILED',attempts=? "
                       "WHERE rerr_id=? AND neighbor=?", (att, rid, nb))
        else:
            delay = min(CAP, BASE * 2 ** (att - 1)) * random.uniform(0.8, 1.2)
            db.execute("UPDATE rerr_outbox SET attempts=?,next_retry=? "
                       "WHERE rerr_id=? AND neighbor=?", (att, now + delay, rid, nb))


def on_ack(db, rerr_id, neighbor):
    db.execute("UPDATE rerr_outbox SET state='ACKED' WHERE rerr_id=? AND neighbor=?",
               (rerr_id, neighbor))
