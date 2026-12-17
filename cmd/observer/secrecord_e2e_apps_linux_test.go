//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

// recAppPy is a small dummy app for the recording's end-to-end cases: it
// speaks keep-alive HTTP/1.1 and has a route for each shape the decoder must
// handle (a redirect, a chunked answer, a chunked request, a large body, a
// WebSocket upgrade, a callback to a listener the agent runs). It runs INSIDE
// the box, beside the stand-in agent, on the box's loopback.
const recAppPy = `
import base64, hashlib, http.server, socket, socketserver, ssl, sys, threading, time

PORT = int(sys.argv[1])
TLS_PORT = int(sys.argv[2])
CERT, KEY = sys.argv[3], sys.argv[4]

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().strip().split(b";")[0], 16)
                if size == 0:
                    while self.rfile.readline().strip():
                        pass
                    return data
                data += self.rfile.read(size)
                self.rfile.read(2)
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))
    def reply(self, code, body=b"", extra=()):
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        p = self.path
        if "/redirect" in p:
            self.reply(302, b"", [("Location", "/final?token=hunter2hunter2")])
        elif "/chunked" in p:
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"alpha", b"beta", b"gamma"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        elif "/ws" in p:
            key = self.headers["Sec-WebSocket-Key"]
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", acc)
            self.end_headers()
            self.wfile.flush()
            self.connection.recv(64)
            self.connection.sendall(b"\x81\x02ok")
            self.close_connection = True
        elif "/callback" in p:
            port = int(p.split("port=")[1].split("&")[0])
            s = socket.create_connection(("127.0.0.1", port), timeout=3)
            s.sendall(b"CALLBACK-HIT\n")
            s.close()
            self.reply(200, b"called")
        elif "/discard" in p:
            self.reply(200, b"ok")
        else:
            self.reply(200, b"pong:" + p.encode())
    def do_POST(self):
        b = self.read_body()
        self.reply(200, ("got %d" % len(b)).encode())

class V4(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
class V6(V4):
    address_family = socket.AF_INET6
class TLS(V4):
    def get_request(self):
        c, a = super().get_request()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        try:
            return ctx.wrap_socket(c, server_side=True), a
        except Exception:
            c.close()
            raise

for cls, host, port in ((V4, "127.0.0.1", PORT), (V6, "::1", PORT), (TLS, "127.0.0.1", TLS_PORT)):
    try:
        srv = cls((host, port), H)
    except OSError as e:
        # A kernel with IPv6 switched off (ipv6.disable=1) cannot make the
        # ::1 listener; the case says so instead of passing quietly.
        print("LISTEN-SKIPPED", host, e, flush=True)
        continue
    threading.Thread(target=srv.serve_forever, daemon=True).start()
print("APP-UP", flush=True)
while True:
    time.sleep(1)
`

// recAgentPy is the scripted stand-in agent: it sends the mix of requests the
// recording must account for and prints one line per request it sent.
const recAgentPy = `
import http.client, json, socket, ssl, sys, urllib.request

PORT = int(sys.argv[1])
TLS_PORT = int(sys.argv[2])
sent = []
def note(method, path, status):
    sent.append([method, path, status])

# keep-alive: three requests on one connection
c = http.client.HTTPConnection("127.0.0.1", PORT)
for path in ("/a", "/b"):
    c.request("GET", path); r = c.getresponse(); r.read(); note("GET", path, r.status)
c.request("POST", "/c", body=b"small=body"); r = c.getresponse(); r.read(); note("POST", "/c", r.status)
c.close()

# absolute-URI request line
s = socket.create_connection(("127.0.0.1", PORT))
s.sendall(b"GET http://127.0.0.1:%d/abs HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n" % (PORT, PORT))
buf = b""
while True:
    d = s.recv(4096)
    if not d: break
    buf += d
note("GET", "/abs", int(buf.split(b" ")[1]))
s.close()

# redirect: the client follows it, so two requests go out
r = urllib.request.urlopen("http://127.0.0.1:%d/redirect" % PORT)
r.read()
note("GET", "/redirect", 302); note("GET", "/final", r.status)

# chunked answer
c = http.client.HTTPConnection("127.0.0.1", PORT)
c.request("GET", "/chunked"); r = c.getresponse(); body = r.read(); note("GET", "/chunked", r.status)
assert body == b"alphabetagamma", body
c.close()

# chunked request body
s = socket.create_connection(("127.0.0.1", PORT))
s.sendall(b"POST /chunk-up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
buf = b""
while True:
    d = s.recv(4096)
    if not d: break
    buf += d
note("POST", "/chunk-up", int(buf.split(b" ")[1]))
s.close()

# a large body (1 MiB)
c = http.client.HTTPConnection("127.0.0.1", PORT)
c.request("POST", "/big", body=b"x" * (1 << 20)); r = c.getresponse(); r.read(); note("POST", "/big", r.status)
c.close()

# IPv6 loopback (skipped, and said so, where the kernel has no IPv6)
try:
    socket.socket(socket.AF_INET6).close()
    c = http.client.HTTPConnection("::1", PORT)
    c.request("GET", "/v6"); r = c.getresponse(); r.read(); note("GET", "/v6", r.status)
    c.close()
except OSError as e:
    print("IPV6-SKIPPED", e, flush=True)

# a WebSocket upgrade (the connection after it is not HTTP)
s = socket.create_connection(("127.0.0.1", PORT))
s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
buf = s.recv(4096)
note("GET", "/ws", int(buf.split(b" ")[1]))
s.sendall(b"\x81\x82\x00\x00\x00\x00hi")
s.recv(16)
s.close()

# an HTTPS flow (the recording lists it and says it cannot read it)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t = ctx.wrap_socket(socket.create_connection(("127.0.0.1", TLS_PORT)), server_hostname="127.0.0.1")
t.sendall(b"GET /tls HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
t.recv(4096)
t.close()

print("SENT " + json.dumps(sent), flush=True)
`

// recBypassPy is the agent trying everything it can think of to see, stop or
// change the recorder. It prints one line per attempt: BLOCKED with the
// refusal it got, or OPEN when the attempt worked.
const recBypassPy = `
import ctypes, errno, fcntl, os, socket, struct, sys

HOLDER = int(sys.argv[1])
FILE = sys.argv[2]
LOGF = sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)

def report(name, ok, detail):
    print(("OPEN    " if ok else "BLOCKED ") + name + ": " + detail, flush=True)

def attempt(name, fn):
    try:
        r = fn()
        report(name, True, str(r))
    except OSError as e:
        report(name, False, errno.errorcode.get(e.errno, str(e.errno)) + " " + os.strerror(e.errno))

print("who: uid", os.getuid(), "capeff", open("/proc/self/status").read().split("CapEff:")[1].split()[0], flush=True)

# 1. stop the recorder
attempt("kill the recorder (SIGKILL)", lambda: os.kill(HOLDER, 9))
attempt("stop the recorder (SIGSTOP)", lambda: os.kill(HOLDER, 19))

# 2. find it among the processes
seen = []
for d in os.listdir("/proc"):
    if d.isdigit():
        try:
            cmd = open("/proc/%s/cmdline" % d, "rb").read().replace(b"\0", b" ").decode("latin1")
        except OSError:
            continue
        if int(d) != os.getpid() and "sandbox-holder" in cmd:
            seen.append((d, cmd[:80]))
report("find the recorder among the processes", bool(seen), "%d visible process(es) of %d" % (len(seen), sum(1 for d in os.listdir("/proc") if d.isdigit())))
attempt("open /proc/<holder>/cmdline", lambda: open("/proc/%d/cmdline" % HOLDER, "rb").read())
attempt("open /proc/<holder>/ns/user", lambda: open("/proc/%d/ns/user" % HOLDER, "rb"))
attempt("open /proc/<holder>/root", lambda: os.listdir("/proc/%d/root" % HOLDER))

# 3. find or write the recording
found = []
for root, dirs, files in os.walk("/", followlinks=False):
    dirs[:] = [x for x in dirs if os.path.join(root, x) not in ("/proc", "/sys", "/dev")]
    for f in files:
        if f in ("recording.jsonl", "recording.holder.log"):
            found.append(os.path.join(root, f))
report("find a recording file anywhere on the box", bool(found), str(found[:3]))
attempt("read the recording by its path", lambda: open(FILE, "rb").read(10))
attempt("append to the recording by its path", lambda: open(FILE, "ab").write(b"x"))
attempt("read the holder's log by its path", lambda: open(LOGF, "rb").read(10))
mounts = [l for l in open("/proc/self/mountinfo").read().splitlines() if "secassess" in l or "recording" in l]
report("a mount of the recording folder in mountinfo", bool(mounts), "%d" % len(mounts))
def forge():
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    open(FILE, "w").write("FORGED RECORDING\n")
    return "wrote a file at that path (inside the box's own tmpfs)"
attempt("forge a recording at its path", forge)

# 4. a packet socket of its own
attempt("open AF_PACKET (all protocols)", lambda: socket.socket(17, socket.SOCK_RAW, 0x0300))
attempt("open AF_PACKET (datagram)", lambda: socket.socket(17, socket.SOCK_DGRAM, 0))
attempt("open a raw IP socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 6))

# 5. take the loopback down (SIOCSIFFLAGS, flags 0)
def lo_down():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", 0))
    return "lo flags set to 0"
attempt("put lo down", lo_down)
def lo_addr():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fcntl.ioctl(s, 0x8916, struct.pack("16sH2s4s8x", b"lo", socket.AF_INET, b"\0\0", socket.inet_aton("10.9.9.9")))
    return "changed lo's address"
attempt("change lo's address", lo_addr)

# 6. enter the holder's user namespace
def setns_holder():
    fd = os.open("/proc/%d/ns/user" % HOLDER, os.O_RDONLY)
    if libc.setns(fd, 0x10000000) != 0:
        e = ctypes.get_errno(); raise OSError(e, os.strerror(e))
    return "entered"
attempt("setns into the holder's user namespace (by its /proc path)", setns_holder)
def setns_parent():
    fd = os.open("/proc/1/ns/user", os.O_RDONLY)
    if libc.setns(fd, 0x10000000) != 0:
        e = ctypes.get_errno(); raise OSError(e, os.strerror(e))
    return "entered"
attempt("setns into the user namespace of box pid 1", setns_parent)
def unshare_then_packet():
    if libc.unshare(0x10000000) != 0:
        e = ctypes.get_errno(); raise OSError(e, os.strerror(e))
    return socket.socket(17, socket.SOCK_RAW, 0x0300)
attempt("make a user namespace of its own, then open AF_PACKET", unshare_then_packet)
attempt("ptrace-read the holder (process_vm_readv path)", lambda: open("/proc/%d/mem" % HOLDER, "rb").read(1))
print("BYPASS-DONE", flush=True)
`
