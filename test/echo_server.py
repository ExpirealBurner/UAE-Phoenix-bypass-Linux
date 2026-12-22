import socket, sys

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(1)
print("echo listening", flush=True)
conn, addr = s.accept()
print("echo accepted", addr, flush=True)
data = conn.recv(4096)
conn.sendall(b"ECHO:" + data)
conn.close()
