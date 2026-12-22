import socket, sys

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
print("udp listening", flush=True)
for _ in range(5):
    data, addr = s.recvfrom(4096)
    print("got", len(data), "bytes from", addr, ":", data[:8], flush=True)
