#!/usr/bin/env python3
"""
RECAP-AODV live visualiser - local web server.

What it does
------------
Watches the JSON-lines event logs the five nodes write under <project>/logs/
(one line per event, format fixed by the contract's section 11 and by
docs/DECISIONS.md) and pushes every new line to the browser as it appears.

  * Python 3 standard library only - nothing to install
  * one command to start, one URL to open
  * read-only: it never writes into the project and never touches the network
    except to serve the page on localhost

Usage (from the project root, the folder that holds config/, logs/, scripts/)
---------------------------------------------------------------------------
    python3 ui/visualiser.py                # then open http://127.0.0.1:8765/
    python3 ui/visualiser.py --port 8800    # if 8765 is taken

The topology is read from <project>/config/node_*.json, so the picture always
matches the configuration the nodes actually loaded.
"""

import argparse
import json
import os
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
# This file lives in <project>/ui/, so the project root is one level up.
DEFAULT_REPO = os.path.dirname(HERE)

POLL_SECONDS = 0.08          # how often the tailer checks the log files
HISTORY_LIMIT = 4000         # events kept so a page opened mid-run can catch up


# --------------------------------------------------------------------------
# Event hub: fan-out of new log lines to every connected browser
# --------------------------------------------------------------------------
class Hub:
    def __init__(self):
        self.lock = threading.Lock()
        self.clients = []          # list[queue.Queue]
        self.history = []          # recent events, for /state

    def add_client(self):
        q = queue.Queue(maxsize=8000)
        with self.lock:
            self.clients.append(q)
        return q

    def remove_client(self, q):
        with self.lock:
            if q in self.clients:
                self.clients.remove(q)

    def publish(self, event):
        with self.lock:
            self.history.append(event)
            if len(self.history) > HISTORY_LIMIT:
                del self.history[: len(self.history) - HISTORY_LIMIT]
            for q in list(self.clients):
                try:
                    q.put_nowait(event)
                except queue.Full:
                    pass          # a stuck browser must not stall the tailer

    def snapshot(self):
        with self.lock:
            return list(self.history)


# --------------------------------------------------------------------------
# Topology: read straight from the node configs the nodes load
# --------------------------------------------------------------------------
def load_topology(repo):
    """Return (nodes, links) from config/node_*.json.

    links is a list of [a, b] pairs, each link listed once. If the config
    directory cannot be read we fall back to the project's fixed topology so
    the page still renders something sensible.
    """
    nodes = {}
    links = set()
    cfg_dir = os.path.join(repo, "config")
    try:
        names = sorted(n for n in os.listdir(cfg_dir)
                       if n.startswith("node_") and n.endswith(".json"))
    except OSError:
        names = []
    for name in names:
        try:
            with open(os.path.join(cfg_dir, name), "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError):
            continue
        nid = cfg.get("node_id")
        if not nid:
            continue
        nodes[nid] = {
            "id": nid,
            "port": cfg.get("listen_port"),
            "peers": [p.get("id") for p in cfg.get("peers", []) if p.get("id")],
            "traffic": bool(cfg.get("test_traffic")),
        }
        for peer in cfg.get("peers", []):
            pid = peer.get("id")
            if pid:
                links.add(tuple(sorted((nid, pid))))
    if not nodes:
        nodes = {n: {"id": n, "port": None, "peers": [], "traffic": n == "A"} for n in "ABCDE"}
        links = {tuple(sorted(p)) for p in
                 [("A", "B"), ("B", "E"), ("A", "C"), ("C", "D"), ("D", "E")]}
    return nodes, [list(l) for l in sorted(links)]


# --------------------------------------------------------------------------
# Tailer: one thread, follows every logs/*.log file
# --------------------------------------------------------------------------
class Tailer(threading.Thread):
    def __init__(self, repo, hub):
        super().__init__(daemon=True)
        self.logs_dir = os.path.join(repo, "logs")
        self.hub = hub
        self.offsets = {}      # path -> byte offset already read
        self.running = True

    def run(self):
        while self.running:
            try:
                self.poll_once()
            except Exception as exc:                      # never die on one bad file
                sys.stderr.write("tailer: %s\n" % exc)
            time.sleep(POLL_SECONDS)

    def poll_once(self):
        try:
            names = sorted(n for n in os.listdir(self.logs_dir) if n.endswith(".log"))
        except OSError:
            return
        for name in names:
            path = os.path.join(self.logs_dir, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            offset = self.offsets.get(path, 0)
            if size < offset:
                # The file was truncated or replaced (the scenario harness clears
                # logs between runs). Start again from the top and tell the page
                # to wipe what it is showing.
                offset = 0
                self.hub.publish({"kind": "reset", "file": name, "node": name[:-4]})
            if size == offset:
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
            except OSError:
                continue
            self.offsets[path] = offset + len(chunk.encode("utf-8", errors="replace"))
            for line in chunk.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue      # a torn line; the nodes always write whole lines
                ev["kind"] = "event"
                if "node" not in ev:
                    ev["node"] = name[:-4]
                self.hub.publish(ev)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    hub = None
    topology = None
    index_html = b""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):      # keep the terminal quiet
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, self.index_html, "text/html; charset=utf-8")
        elif path == "/state":
            nodes, links = self.topology
            body = json.dumps({"nodes": nodes, "links": links,
                               "events": self.hub.snapshot()}).encode("utf-8")
            self._send(200, body, "application/json")
        elif path == "/events":
            self.stream_events()
        else:
            self._send(404, b"not found", "text/plain")

    def stream_events(self):
        """Server-sent events: one JSON object per line, pushed as it appears."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        q = self.hub.add_client()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    ev = q.get(timeout=10)
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    continue
                payload = json.dumps(ev, separators=(",", ":"))
                self.wfile.write(("data: " + payload + "\n\n").encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.hub.remove_client(q)
            self.close_connection = True


def main():
    ap = argparse.ArgumentParser(description="RECAP-AODV live visualiser")
    ap.add_argument("--repo", default=DEFAULT_REPO,
                    help="project root (default: the folder containing ui/)")
    ap.add_argument("--port", type=int, default=8765, help="port to serve on (default: 8765)")
    ap.add_argument("--host", default="127.0.0.1", help="address to bind (default: 127.0.0.1)")
    args = ap.parse_args()

    repo = os.path.abspath(args.repo)
    if not os.path.isdir(os.path.join(repo, "logs")):
        sys.stderr.write("warning: %s/logs does not exist yet - start the nodes and it will appear\n"
                         % repo)

    with open(os.path.join(HERE, "index.html"), "rb") as fh:
        index_html = fh.read()

    hub = Hub()
    Handler.hub = hub
    Handler.topology = load_topology(repo)
    Handler.index_html = index_html

    Tailer(repo, hub).start()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    nodes, links = Handler.topology
    print("RECAP-AODV visualiser")
    print("  project  : %s" % repo)
    print("  topology : %s" % ", ".join("%s-%s" % (a, b) for a, b in links))
    print("  watching : %s/*.log" % os.path.join(repo, "logs"))
    print("  open     : http://%s:%d/" % (args.host, args.port))
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
