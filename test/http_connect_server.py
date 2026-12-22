import base64, socket, sys, threading

port = int(sys.argv[1])
require_auth = len(sys.argv) > 2 and sys.argv[2] == "auth"

def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += c.recv(4096)
    print("got request:", buf, flush=True)
    line = buf.split(b"\r\n", 1)[0]
    method, hostport, _ = line.split(b" ")
    host, cport = hostport.split(b":")

    if require_auth:
        if b"Proxy-Authorization: Basic " not in buf:
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            c.close()
            return
        token = buf.split(b"Proxy-Authorization: Basic ")[1].split(b"\r\n")[0]
        creds = base64.b64decode(token).decode()
        print("auth creds:", creds, flush=True)
        if creds != "alice:s3cret":
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            c.close()
            return

    try:
        upstream = socket.create_connection((host.decode(), int(cport)))
    except Exception as e:
        print("upstream failed", e, flush=True)
        c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        c.close()
        return

    c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

    def pipe(a, b):
        try:
            while True:
                d = a.recv(4096)
                if not d:
                    break
                b.sendall(d)
        except Exception:
            pass

    t1 = threading.Thread(target=pipe, args=(c, upstream))
    t2 = threading.Thread(target=pipe, args=(upstream, c))
    t1.start(); t2.start()
    t1.join(); t2.join()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(5)
print("http connect proxy listening, auth=", require_auth, flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,)).start()
