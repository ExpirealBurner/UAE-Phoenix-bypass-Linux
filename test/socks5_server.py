import socket, struct, sys, threading

port = int(sys.argv[1])

def handle(c):
    greeting = c.recv(2)
    nmethods = greeting[1]
    c.recv(nmethods)
    c.sendall(b"\x05\x00")
    req = c.recv(4)
    atyp = req[3]
    if atyp == 1:
        addr = socket.inet_ntoa(c.recv(4))
    else:
        raise RuntimeError("unsupported atyp")
    port_b = c.recv(2)
    dport = struct.unpack("!H", port_b)[0]
    print("SOCKS5 CONNECT ->", addr, dport, flush=True)
    try:
        upstream = socket.create_connection((addr, dport))
        c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    except Exception as e:
        print("upstream connect failed", e, flush=True)
        c.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
        c.close()
        return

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
print("socks5 listening", flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,)).start()
