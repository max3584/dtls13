import socket, sys, time
out, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(1); s.settimeout(10)
c, _ = s.accept(); c.settimeout(2)
data = b""
try:
    while True:
        d = c.recv(65535)
        if not d: break
        data += d
        if len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big"): break
except socket.timeout:
    pass
open(out, "wb").write(data); print(len(data))
