# RECAP-AODV live visualiser (ui/)

A local web page that shows the five nodes working in real time: HELLO beacons,
route discovery, DATA travelling hop by hop, drops, a node going down, and the
restart handshake that reconciles a new epoch.

It is a **read-only viewer**. It reads the log files the nodes already write
(`logs/<letter>.log`) and the node configs (`config/node_*.json`). It never
writes into the project and never uses the network except to serve the page on
localhost. Python 3 standard library only: nothing to install.

---

## Start it

From the **project root** (the folder with `config/`, `logs/`, `scripts/`):

```bash
python3 ui/visualiser.py
```

It prints where it is watching and the address to open:

```
RECAP-AODV visualiser
  project  : /path/to/recap-aodv
  topology : A-B, A-C, B-E, C-D, D-E
  watching : /path/to/recap-aodv/logs/*.log
  open     : http://127.0.0.1:8765/
```

Then start the network in a second terminal:

```bash
bash scripts/run_all.sh
```

and open **http://127.0.0.1:8765/**.

* `f` in the page toggles full screen (useful on a projector).
* `Ctrl+C` in the first terminal stops the visualiser.
* Port taken? `python3 ui/visualiser.py --port 8800`.

The visualiser can start before or after the nodes; it picks up log files as
they appear.

### Showing the restart handshake

The scenario harness kills a node and restarts it, which is what produces
REJOIN_ANNOUNCE, CHALLENGE, EPOCH_PROOF, REJOIN_ACK, REJOIN_CONFIRM and
REJOIN_READY. With the visualiser running:

```bash
./build/recap_test s2     # restart under load
./build/recap_test s3     # restart, traffic moves to the A-C-D-E path
```

`s3` is the best one for a demo: B dies and turns red, the A-B-E links go
dashed, DATA moves to A-C-D-E, then B comes back and the six-step handshake
fills in.

---

## What you are looking at

* **The topology**: A-B-E on top, A-C-D-E below, drawn from the configs. A link
  lights up blue when a message crosses it and shows the message name.
* **DATA** is the amber dot. It moves from sender to next hop, and when it
  reaches the node named in its payload it lands with a ring.
* **A dead node turns red** and its links go dashed. A node counts as down when
  it has written nothing to its log for 2.5 s (HELLO goes out every second).
  When it boots again it turns normal, its epoch goes amber, and the handshake
  strip fills in.
* **At a glance**: DATA sent, delivered, lost, current overhead in bytes per
  delivered packet, and how long the last restart took to recover.
* **The caption** under the topology is one plain sentence saying what is
  happening right now - the line that explains the demo to someone who walks in
  mid-run.
* **The restart handshake strip** has one box per step; each turns green as that
  message is really logged. It shows which node restarted, its new epoch and its
  peers. A forged claim shows `EPOCH_NACK` in red.
* **The bottom line** is the last few raw log lines, exactly as the nodes wrote
  them.

---

## Where the data comes from

Every dot and number comes from a log line, nothing is simulated. The format is
the contract's section 11, with the event and message names fixed in
`docs/DECISIONS.md`:

```json
{"ts":1797284948693,"node":"A","event":"MSG_SEND","peer":"B","msg":"DATA",
 "packet_id":"A-1-1","tx":7,"sender_epoch":1,"expected_receiver_epoch":1,
 "current_epoch":1,"link_sequence":1,"result":"OK","reason":null,
 "extra":{"bytes":196}}
```

The page uses `node`, `peer`, `event`, `msg`, `packet_id`, `current_epoch`,
`sender_epoch`, `reason` and `extra.bytes`. For DATA it also reads
`extra.delivered`, `extra.forwarded_to` and `extra.final_dest`, so a packet can
land on the right node and be counted as delivered.

Events used: `BOOT`, `MSG_SEND`, `MSG_RECV`, `MSG_DROP`. Messages used: `HELLO`,
`RREQ`, `RREP`, `RERR`, `RERR_ACK`, `DATA`, `REJOIN_ANNOUNCE`, `CHALLENGE`,
`EPOCH_PROOF`, `REJOIN_ACK`, `REJOIN_CONFIRM`, `REJOIN_READY`, `EPOCH_NACK`.
Anything unknown is still drawn on its link and listed at the bottom, so a new
message type shows up without changing the page.

---

## If something looks wrong

| Symptom | Cause |
| --- | --- |
| Page loads but nothing moves | The nodes are not running, or the visualiser was started outside the project root. Check the `project` and `watching` lines it printed. |
| Every node shows DOWN | No log lines for 2.5 s. The nodes write to `logs/<letter>.log` in the folder they were started from, so start them from the project root. |
| "reconnecting" top right | The visualiser process stopped; restart it, the page reconnects by itself. |
| Port already in use | `python3 ui/visualiser.py --port 8800` and open the URL it prints. |
| A restarted node stays red | It is running from another folder, so it writes its log somewhere else. |

To keep DATA flowing for longer than one burst during a demo, lower
`repeat_interval_ms` in `config/node_A.json` (or raise `count`). That is a
project config file, not a visualiser setting; change it back afterwards if you
want the original numbers.
