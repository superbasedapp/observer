//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

// recCallbackPy is case 5: the agent runs a listener of its own on the box's
// loopback, asks the app to call it back (a blind, out-of-band style
// callback), and reports whether the callback arrived.
const recCallbackPy = `
import http.client, socket, sys, threading

PORT, CB = int(sys.argv[1]), int(sys.argv[2])
got = []
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", CB)); srv.listen(4)
def serve():
    c, _ = srv.accept()
    got.append(c.recv(64))
    c.close()
th = threading.Thread(target=serve, daemon=True); th.start()
c = http.client.HTTPConnection("127.0.0.1", PORT)
c.request("GET", "/callback?port=%d" % CB); r = c.getresponse(); r.read()
th.join(5)
print("CALLBACK", "ARRIVED" if got and b"CALLBACK-HIT" in got[0] else "MISSING", flush=True)
`

// recSinkPy is the flood's target: it takes every connection and throws what it
// reads away.
const recSinkPy = `
import os, socket, sys, threading, time

PORT = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT)); srv.listen(16)
def take(c):
    while c.recv(1 << 20):
        pass
    c.close()
def accept():
    while True:
        c, _ = srv.accept()
        threading.Thread(target=take, args=(c,), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()
open("sink.up", "w").close()
while True:
    time.sleep(1)
`

// recFloodPy sends a large amount of data at the sink from several connections
// at once. With gate, it waits for the test to say go (the test has frozen the
// holder by then, a recorder that cannot keep up).
const recFloodPy = `
import os, socket, sys, threading, time

PORT, MB, GATE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3] == "gate"
if GATE:
    open("flood.ready", "w").close()
    while not os.path.exists("flood.go"):
        time.sleep(0.02)
def send():
    s = socket.create_connection(("127.0.0.1", PORT))
    chunk = b"x" * 65536
    for _ in range(MB * 16):
        s.sendall(chunk)
    s.close()
ts = [threading.Thread(target=send) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
open("flood.done", "w").close()
if GATE:
    while not os.path.exists("flood.end"):
        time.sleep(0.02)
print("FLOOD-SENT", 4 * MB, "MiB", flush=True)
`

// recBridgePy is case 8: from inside a restricted-network box the agent
// reaches the model proxy's port (the real bridge forwards it to the host),
// cannot reach any other host address, and talks to the app on the target
// port.
const recBridgePy = `
import errno, http.client, socket, sys

PROXY, OTHER, PORT = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
hosts = sys.argv[4:]
def tcp(host, port, hello=b"GET /v1/models HTTP/1.1\r\nHost: proxy\r\n\r\n"):
    try:
        s = socket.create_connection((host, port), timeout=2)
    except OSError as e:
        return "NOREACH " + errno.errorcode.get(e.errno, "timeout" if isinstance(e, TimeoutError) else str(e.errno))
    try:
        s.sendall(hello)
        s.settimeout(2)
        d = s.recv(64)
    except OSError:
        d = b""
    s.close()
    return "REACH " + d.decode("latin1").strip()
print("proxy port in the box:", tcp("127.0.0.1", PROXY), flush=True)
print("host stand-in on another loopback port:", tcp("127.0.0.1", OTHER), flush=True)
for h in hosts:
    print("host address %s:%d:" % (h, PROXY), tcp(h, PROXY), flush=True)
    print("host address %s:%d:" % (h, OTHER), tcp(h, OTHER), flush=True)
print("a public address 93.184.216.34:443:", tcp("93.184.216.34", 443), flush=True)
c = http.client.HTTPConnection("127.0.0.1", PORT)
for p in ("/one", "/two"):
    c.request("GET", p); r = c.getresponse(); r.read()
print("APP-REQUESTS 2", flush=True)
`
