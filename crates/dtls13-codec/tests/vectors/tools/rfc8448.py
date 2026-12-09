# Extract handshake messages (TLS 1.3 header + body) from RFC 8448 by line.
import re, sys
lines = open(sys.argv[1]).read().split("\n")
outdir = sys.argv[2]
want = {
    177: "s3_client_hello", 241: "s3_server_hello", 376: "s3_encrypted_extensions",
    382: "s3_certificate", 415: "s3_certificate_verify", 441: "s3_server_finished",
    764: "s3_new_session_ticket", 1609: "s5_client_hello1", 1656: "s5_hello_retry_request",
    1710: "s5_client_hello2", 2591: "s6_certificate_request", 2597: "s6_certificate",
    2616: "s6_certificate_verify",
}
for ln, name in want.items():
    first = lines[ln - 1]
    m = re.search(r"\((\d+) octets\):(.*)$", first)
    n = int(m.group(1)); hexs = m.group(2).split()
    i = ln
    while len(hexs) < n:
        l = lines[i]; i += 1
        if l.startswith("RFC 8448") or l.startswith("Thomson") or "\f" in l or not l.strip():
            continue
        hexs += l.split()
    assert len(hexs) == n, (name, len(hexs), n)
    open(f"{outdir}/rfc8448_{name}.hex", "w").write(" ".join(hexs) + "\n")
    print(name, n)
