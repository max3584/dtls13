import socket, sys
out, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
s.settimeout(10)
data, _ = s.recvfrom(65535)
open(out, "wb").write(data)
print(len(data))
