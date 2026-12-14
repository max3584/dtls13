# Answer the first DTLS 1.2 ClientHello with a HelloVerifyRequest (RFC 6347
# section 4.2.1) and save both ClientHellos.
import socket, sys, struct
prefix, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
s.settimeout(10)
ch1, peer = s.recvfrom(65535)
open(prefix + "-ch1.bin", "wb").write(ch1)
seq = ch1[5:11]
cookie = bytes(range(0xa0, 0xb0))
body = b"\xfe\xff" + bytes([len(cookie)]) + cookie
hs = bytes([3]) + struct.pack(">I", len(body))[1:] + b"\x00\x00" + b"\x00\x00\x00" + struct.pack(">I", len(body))[1:] + body
rec = b"\x16\xfe\xff\x00\x00" + seq + struct.pack(">H", len(hs)) + hs
open(prefix + "-hvr.bin", "wb").write(rec)
s.sendto(rec, peer)
while True:
    ch2, _ = s.recvfrom(65535)
    if ch2 != ch1:
        break
open(prefix + "-ch2.bin", "wb").write(ch2)
print(len(ch1), len(ch2))
