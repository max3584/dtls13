#!/usr/bin/env python3
"""Convert the published test vectors into the line format of this directory.

Usage: python3 -I convert.py <download dir> <vectors dir>

The download directory holds the files exactly as published (see each
README.md for the URLs):

  rfc/rfc4231.txt rfc/rfc5869.txt rfc/rfc7748.txt rfc/rfc8032.txt
  rfc/rfc8439.txt
  nist/gcmtestvectors/*.rsp  nist/ecccdhtestvectors/KAS_ECC_CDH_PrimitiveTest.txt
  nist/186-4ecdsatestvectors/186-4ecdsatestvectors/{SigVer.rsp,SigGen.txt}
  nist/shabytetestvectors/shabytetestvectors/SHA{256,384}{Short,Long}Msg.rsp
  acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json
  wp/<name>.json (Wycheproof testvectors_v1)

Output format (parsed by `dtls13_crypto::conformance::vectors`): records of
`name = value` lines separated by blank lines; `#` starts a comment line.
Values are lowercase hex unless the README of the set says otherwise. An
empty value is an empty byte string.
"""

import json
import os
import re
import sys

SRC, OUT = sys.argv[1], sys.argv[2]


def write(rel, header, records):
    path = os.path.join(OUT, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for line in header:
            f.write("# " + line + "\n" if line else "#\n")
        for rec in records:
            f.write("\n")
            for k, v in rec:
                f.write(f"{k} = {v}\n" if v != "" else f"{k} =\n")
    print(rel, len(records))


def rsp_records(path):
    """CAVP .rsp: yields (section attrs, record dict), keeping FAIL lines."""
    attrs, rec = {}, {}
    with open(path) as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("#"):
                continue
            if not line:
                if rec:
                    yield dict(attrs), rec
                    rec = {}
                continue
            m = re.match(r"^\[(.*)\]$", line)
            if m:
                if rec:
                    yield dict(attrs), rec
                    rec = {}
                inner = m.group(1)
                if "=" in inner:
                    k, v = inner.split("=", 1)
                    attrs[k.strip()] = v.strip()
                else:
                    attrs = {"section": inner}
                continue
            if line == "FAIL":
                rec["FAIL"] = True
                continue
            k, v = line.split("=", 1)
            rec[k.strip()] = v.strip()
    if rec:
        yield dict(attrs), rec


# ---------------------------------------------------------------- NIST CAVP

def nist_gcm():
    gcm = os.path.join(SRC, "nist/gcmtestvectors")
    for bits in (128, 256):
        recs = []
        # Encryption: every PT/AAD length group with a 96-bit IV and a
        # 128-bit tag, the first three counts of each.
        for attrs, r in rsp_records(f"{gcm}/gcmEncryptExtIV{bits}.rsp"):
            if attrs.get("IVlen") != "96" or attrs.get("Taglen") != "128":
                continue
            if int(r["Count"]) >= 3:
                continue
            recs.append([("tc", f"enc-{attrs['PTlen']}-{attrs['AADlen']}-{r['Count']}"),
                         ("result", "valid"), ("key", r["Key"]), ("iv", r["IV"]),
                         ("aad", r["AAD"]), ("msg", r["PT"]), ("ct", r["CT"]), ("tag", r["Tag"])])
        # Decryption, including the FAIL cases: the first five counts.
        for attrs, r in rsp_records(f"{gcm}/gcmDecrypt{bits}.rsp"):
            if attrs.get("IVlen") != "96" or attrs.get("Taglen") != "128":
                continue
            if int(r["Count"]) >= 5:
                continue
            fail = r.get("FAIL", False)
            recs.append([("tc", f"dec-{attrs['PTlen']}-{attrs['AADlen']}-{r['Count']}"),
                         ("result", "invalid" if fail else "valid"), ("key", r["Key"]),
                         ("iv", r["IV"]), ("aad", r["AAD"]), ("msg", "" if fail else r["PT"]),
                         ("ct", r["CT"]), ("tag", r["Tag"])])
        write(f"nist-cavp/aes{bits}_gcm.txt",
              [f"NIST CAVP GCM test vectors (gcmtestvectors.zip), AES-{bits}:",
               f"gcmEncryptExtIV{bits}.rsp (first 3 counts) and gcmDecrypt{bits}.rsp (first 5 counts)",
               "of every group with IVlen = 96 and Taglen = 128.",
               "Fields: tc, result (valid | invalid), key, iv, aad, msg, ct, tag."], recs)


def nist_sha():
    d = os.path.join(SRC, "nist/shabytetestvectors/shabytetestvectors")
    for alg in ("SHA256", "SHA384"):
        recs = []
        for kind, limit in (("ShortMsg", None), ("LongMsg", 4)):
            n = 0
            for _, r in rsp_records(f"{d}/{alg}{kind}.rsp"):
                if limit is not None and n >= limit:
                    break
                n += 1
                length = int(r["Len"]) // 8
                recs.append([("tc", f"{kind}-{r['Len']}"), ("msg", r["Msg"][: 2 * length]), ("md", r["MD"])])
        write(f"nist-cavp/{alg.lower()}.txt",
              [f"NIST CAVP SHA test vectors (shabytetestvectors.zip): {alg}ShortMsg.rsp (all)",
               f"and {alg}LongMsg.rsp (first 4). The message is Msg truncated to Len bits.",
               "Fields: tc, msg, md."], recs)


def nist_ecdh():
    path = os.path.join(SRC, "nist/ecccdhtestvectors/KAS_ECC_CDH_PrimitiveTest.txt")
    for curve, name in (("P-256", "p256"), ("P-384", "p384")):
        recs = []
        for attrs, r in rsp_records(path):
            if attrs.get("section") != curve:
                continue
            recs.append([("tc", r["COUNT"]), ("private", r["dIUT"]),
                         ("public", "04" + r["QIUTx"] + r["QIUTy"]),
                         ("peer", "04" + r["QCAVSx"] + r["QCAVSy"]), ("shared", r["ZIUT"])])
        write(f"nist-cavp/ecdh_{name}.txt",
              [f"NIST CAVP ECC CDH primitive test vectors (ecccdhtestvectors.zip,",
               f"KAS_ECC_CDH_PrimitiveTest.txt), section [{curve}], all counts.",
               "public and peer are uncompressed points (04 || x || y) built from",
               "QIUTx/QIUTy and QCAVSx/QCAVSy.",
               "Fields: tc, private (dIUT), public (QIUT), peer (QCAVS), shared (ZIUT)."], recs)


def nist_ecdsa():
    d = os.path.join(SRC, "nist/186-4ecdsatestvectors/186-4ecdsatestvectors")
    for curve, hashname, name in (("P-256", "SHA-256", "p256_sha256"), ("P-384", "SHA-384", "p384_sha384")):
        sect = f"{curve},{hashname}"
        recs = []
        n = 0
        for attrs, r in rsp_records(f"{d}/SigVer.rsp"):
            if attrs.get("section") != sect:
                continue
            res = r["Result"]
            recs.append([("tc", f"sigver-{n}"), ("result", "valid" if res.startswith("P") else "invalid"),
                         ("comment", res), ("public", "04" + r["Qx"] + r["Qy"]), ("msg", r["Msg"]),
                         ("r", r["R"]), ("s", r["S"])])
            n += 1
        write(f"nist-cavp/ecdsa_{name}_sigver.txt",
              [f"NIST CAVP FIPS 186-4 ECDSA SigVer.rsp, section [{sect}], all cases.",
               "public is 04 || Qx || Qy. The signature is (r, s); the test encodes it",
               "as the DER Ecdsa-Sig-Value that TLS uses (RFC 8446 §4.2.3).",
               "Fields: tc, result (valid | invalid), comment (text), public, msg, r, s."], recs)
        recs = []
        n = 0
        for attrs, r in rsp_records(f"{d}/SigGen.txt"):
            if attrs.get("section") != sect:
                continue
            recs.append([("tc", f"siggen-{n}"), ("private", r["d"]), ("public", "04" + r["Qx"] + r["Qy"]),
                         ("msg", r["Msg"]), ("r", r["R"]), ("s", r["S"])])
            n += 1
        write(f"nist-cavp/ecdsa_{name}_siggen.txt",
              [f"NIST CAVP FIPS 186-4 ECDSA SigGen.txt (SigGen.rsp with d and k), section [{sect}], all cases.",
               "The (r, s) values come from the per-message nonce k, which this",
               "suite does not use: ECDSA signing is randomized here. The test",
               "verifies (r, s) under the public key, loads the private key d and",
               "checks that its public key is Q and that its own signatures verify.",
               "Fields: tc, private (d), public (04 || Qx || Qy), msg, r, s."], recs)


# ---------------------------------------------------------------- NIST ACVP

def acvp_mlkem():
    d = json.load(open(os.path.join(SRC, "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json")))
    enc, dec, ekc, dkc = [], [], [], []
    for g in d["testGroups"]:
        if g["parameterSet"] != "ML-KEM-768":
            continue
        for t in g["tests"]:
            f = g["function"]
            if f == "encapsulation":
                enc.append([("tc", t["tcId"]), ("ek", t["ek"].lower()), ("dk", t["dk"].lower()),
                            ("m", t["m"].lower()), ("c", t["c"].lower()), ("k", t["k"].lower())])
            elif f == "decapsulation":
                dec.append([("tc", t["tcId"]), ("comment", t["reason"]), ("dk", t["dk"].lower()),
                            ("c", t["c"].lower()), ("k", t["k"].lower())])
            elif f == "encapsulationKeyCheck":
                ekc.append([("tc", t["tcId"]), ("result", "valid" if t["testPassed"] else "invalid"),
                            ("comment", t["reason"]), ("ek", t["ek"].lower())])
            elif f == "decapsulationKeyCheck":
                dkc.append([("tc", t["tcId"]), ("result", "valid" if t["testPassed"] else "invalid"),
                            ("comment", t["reason"]), ("dk", t["dk"].lower())])
    common = [f"NIST ACVP-Server, gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
              f"(vsId {d['vsId']}, revision {d['revision']}), parameter set ML-KEM-768."]
    write("nist-acvp/mlkem768_encap.txt", common + [
        "Function encapsulation (AFT), all cases. m is the encapsulation randomness.",
        "Fields: tc, ek, dk, m, c, k."], enc)
    write("nist-acvp/mlkem768_decap.txt", common + [
        "Function decapsulation (VAL), all cases. For a modified ciphertext, k is the",
        "implicit-rejection key (FIPS 203 Algorithm 18), so decapsulation succeeds.",
        "Fields: tc, comment (text), dk, c, k."], dec)
    write("nist-acvp/mlkem768_ek_check.txt", common + [
        "Function encapsulationKeyCheck (VAL), all cases: the FIPS 203 §7.2 checks.",
        "Fields: tc, result (valid | invalid), comment (text), ek."], ekc)
    write("nist-acvp/mlkem768_dk_check.txt", common + [
        "Function decapsulationKeyCheck (VAL), all cases: the FIPS 203 §7.3 checks.",
        "Fields: tc, result (valid | invalid), comment (text), dk."], dkc)


# ---------------------------------------------------------------- Wycheproof

def wp_load(name):
    return json.load(open(os.path.join(SRC, f"wp/{name}.json")))


def wp_header(d, name, extra):
    return [f"Project Wycheproof (C2SP/wycheproof), testvectors_v1/{name}.json",
            f"({d['algorithm']}, {d['numberOfTests']} tests in the original file).",
            "Licensed under the Apache License 2.0; see LICENSE in this directory."] + extra


def flags(t):
    return " ".join(t.get("flags", []))


def wp_aead(name, out, keysizes):
    d = wp_load(name)
    recs = []
    for g in d["testGroups"]:
        if g["ivSize"] != 96 or g["tagSize"] != 128 or g["keySize"] not in keysizes:
            continue
        for t in g["tests"]:
            recs.append([("tc", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                         ("key", t["key"]), ("iv", t["iv"]), ("aad", t["aad"]), ("msg", t["msg"]),
                         ("ct", t["ct"]), ("tag", t["tag"])])
    write(f"wycheproof/{out}.txt", wp_header(d, name, [
        "Kept: the groups with a 96-bit IV and a 128-bit tag (the only nonce and tag",
        f"sizes TLS 1.3 and DTLS use), key sizes {sorted(keysizes)} bits.",
        "Fields: tc, result, flags (text), key, iv, aad, msg, ct, tag."]), recs)


def wp_hkdf(name):
    d = wp_load(name)
    recs = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            recs.append([("tc", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                         ("ikm", t["ikm"]), ("salt", t["salt"]), ("info", t["info"]),
                         ("size", str(t["size"])), ("okm", t["okm"])])
    write(f"wycheproof/{name.replace('_test', '')}.txt", wp_header(d, name, [
        "All cases. size is decimal. An empty salt means no salt (HashLen zeros).",
        "Fields: tc, result, flags (text), ikm, salt, info, size, okm."]), recs)


def wp_hmac(name):
    d = wp_load(name)
    recs = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            recs.append([("tc", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                         ("key", t["key"]), ("msg", t["msg"]), ("tag", t["tag"])])
    write(f"wycheproof/{name.replace('_test', '')}.txt", wp_header(d, name, [
        "All cases. Some groups use truncated tags: compare the first len(tag)",
        "bytes of the HMAC output. Fields: tc, result, flags (text), key, msg, tag."]), recs)


def wp_simple(name, out, fields, extra):
    d = wp_load(name)
    recs = []
    for g in d["testGroups"]:
        for t in g["tests"]:
            rec = [("tc", t["tcId"]), ("result", t["result"]), ("flags", flags(t))]
            for f in fields:
                rec.append((f, t[f]))
            recs.append(rec)
    write(f"wycheproof/{out}.txt", wp_header(d, name, extra), recs)


def wp_sig(name, out):
    d = wp_load(name)
    recs = []
    for g in d["testGroups"]:
        pk = g["publicKey"]
        key = pk.get("uncompressed") or pk.get("pk")
        for t in g["tests"]:
            recs.append([("tc", t["tcId"]), ("result", t["result"]), ("flags", flags(t)),
                         ("public", key), ("msg", t["msg"]), ("sig", t["sig"])])
    write(f"wycheproof/{out}.txt", wp_header(d, name, [
        "All cases. public is the raw public key (the uncompressed point for ECDSA,",
        "32 bytes for Ed25519); sig is DER (ECDSA) or 64 bytes (Ed25519).",
        "Fields: tc, result, flags (text), public, msg, sig."]), recs)


def wp_mlkem():
    d = wp_load("mlkem_768_encaps_test")
    recs = []
    plain_invalid = 0
    valid = 0
    for g in d["testGroups"]:
        for t in g["tests"]:
            fl = t.get("flags", [])
            if t["result"] == "valid":
                if valid >= 10:
                    continue
                valid += 1
            elif "ModulusOverflow" not in fl and len(t["ek"]) // 2 == 1184:
                if plain_invalid >= 20:
                    continue
                plain_invalid += 1
            recs.append([("tc", t["tcId"]), ("result", t["result"]), ("flags", " ".join(fl)),
                         ("ek", t["ek"])])
    write("wycheproof/mlkem768_encaps.txt", wp_header(d, "mlkem_768_encaps_test", [
        "Kept: the encapsulation keys only. All ModulusOverflow cases, all keys of",
        "the wrong length, the first 20 other invalid keys and the first 10 valid",
        "keys (encapsulation is randomized here, so c and K cannot be compared).",
        "Fields: tc, result, flags (text), ek."]), recs)


# ---------------------------------------------------------------- RFCs

def rfc_lines(name):
    with open(os.path.join(SRC, f"rfc/{name}.txt")) as f:
        for line in f:
            line = line.rstrip("\n").replace("\f", "")
            if re.match(r"^(RFC \d+ |\S.*\[Page \d+\]$)", line):
                continue
            yield line


def rfc5869():
    recs, cur, key = [], None, None
    for line in rfc_lines("rfc5869"):
        m = re.match(r"^A\.(\d)\.  Test Case", line)
        if m:
            if cur:
                recs.append(cur)
            cur = None if int(m.group(1)) > 3 else {"tc": m.group(1)}
            continue
        if cur is None:
            continue
        m = re.match(r"^   (IKM|salt|info|L|PRK|OKM)\s+=\s+(.*)$", line)
        if m:
            key = m.group(1)
            v = m.group(2)
            if key == "L":
                cur["L"] = v.strip()
                key = None
                continue
            hx = re.match(r"^0x([0-9a-f]+)", v)
            cur[key] = hx.group(1) if hx else ""
            continue
        m = re.match(r"^\s{10}([0-9a-f]+)", line)
        if m and key:
            cur[key] += m.group(1)
    if cur:
        recs.append(cur)
    out = [[("tc", r["tc"]), ("ikm", r["IKM"]), ("salt", r["salt"]), ("info", r["info"]),
            ("size", r["L"]), ("prk", r["PRK"]), ("okm", r["OKM"])] for r in recs]
    write("rfc/rfc5869_hkdf_sha256.txt", [
        "RFC 5869 Appendix A, test cases 1 to 3 (SHA-256; cases 4 to 7 use SHA-1).",
        "size is decimal. Fields: tc, ikm, salt, info, size, prk, okm."], out)


def rfc4231():
    recs, cur, key = [], None, None
    for line in rfc_lines("rfc4231"):
        m = re.match(r"^4\.\d+\.  Test Case (\d)", line)
        if m:
            if cur:
                recs.append(cur)
            cur = {"tc": m.group(1)}
            key = None
            continue
        if line.startswith("5.  Security"):
            break
        if cur is None:
            continue
        # Test case 3 prints "Key" without "=" (RFC 4231 as published).
        m = re.match(r"^   (Key|Data|HMAC-SHA-\d+)\s+=?\s+([0-9a-f]+)", line)
        if m:
            key = m.group(1)
            cur[key] = m.group(2)
            continue
        m = re.match(r"^\s{18}([0-9a-f]+)", line)
        if m and key:
            cur[key] += m.group(1)
        else:
            key = None if line.strip() else key
    if cur:
        recs.append(cur)
    for alg in ("256", "384"):
        out = [[("tc", r["tc"]), ("key", r["Key"]), ("msg", r["Data"]), ("tag", r[f"HMAC-SHA-{alg}"]),
                ("truncated", "yes" if r["tc"] == "5" else "no")] for r in recs]
        write(f"rfc/rfc4231_hmac_sha{alg}.txt", [
            f"RFC 4231 §4.2 to §4.8, test cases 1 to 7, HMAC-SHA-{alg}.",
            "Test case 5 gives only the first 128 bits of the output (truncated = yes):",
            "compare that prefix. Fields: tc, key, msg, tag, truncated."], out)


def rfc8032():
    recs, cur, key = [], None, None
    for line in rfc_lines("rfc8032"):
        if line.startswith("7.2.  Test Vectors for Ed25519ctx"):
            break
        m = re.match(r"^   -----TEST (.+)$", line)
        if m:
            if cur:
                recs.append(cur)
            cur = {"tc": m.group(1).strip(), "SECRET KEY": "", "PUBLIC KEY": "", "MESSAGE": "", "SIGNATURE": ""}
            key = None
            continue
        if cur is None:
            continue
        m = re.match(r"^   (SECRET KEY|PUBLIC KEY|MESSAGE|SIGNATURE)", line)
        if m:
            key = m.group(1)
            continue
        m = re.match(r"^   ([0-9a-f]+)\s*$", line)
        if m and key:
            cur[key] += m.group(1)
        elif line.startswith("   -----"):
            key = None
    if cur:
        recs.append(cur)
    out = [[("tc", r["tc"]), ("private", r["SECRET KEY"]), ("public", r["PUBLIC KEY"]),
            ("msg", r["MESSAGE"]), ("sig", r["SIGNATURE"])] for r in recs]
    write("rfc/rfc8032_ed25519.txt", [
        "RFC 8032 §7.1, Test Vectors for Ed25519: TEST 1, 2, 3, 1024 and SHA(abc).",
        "private is the 32-byte seed. Fields: tc, private, public, msg, sig."], out)


def hexdump(lines):
    out = ""
    for line in lines:
        m = re.match(r"^\s+\d{3}  ((?:[0-9a-f]{2} )*[0-9a-f]{2})", line)
        if m:
            out += m.group(1).replace(" ", "")
    return out


def rfc8439():
    lines = list(rfc_lines("rfc8439"))

    def block(start, label, stop_labels):
        i = next(i for i, l in enumerate(lines) if l.startswith(start))
        j = next(k for k in range(i, len(lines)) if lines[k].strip().startswith(label))
        k = j + 1
        acc = []
        while k < len(lines) and not any(lines[k].strip().startswith(s) for s in stop_labels):
            acc.append(lines[k])
            k += 1
        return hexdump(acc)

    s = "2.8.2.  Example and Test Vector"
    pt = block(s, "Plaintext:", ["AAD:"])
    aad = block(s, "AAD:", ["Key:"])
    key = block(s, "Key:", ["IV:"])
    iv = block(s, "IV:", ["32-bit"])
    fixed = block(s, "32-bit fixed-common part:", ["Setup"])
    ct = block(s, "Ciphertext:", ["AEAD Construction"])
    i = next(i for i, l in enumerate(lines) if l.startswith(s))
    j = next(k for k in range(i, len(lines)) if lines[k].strip() == "Tag:")
    tag = lines[j + 1].strip().replace(":", "")
    a = "A.5.  ChaCha20-Poly1305 AEAD Decryption"
    key5 = block(a, "The ChaCha20 Key", ["Ciphertext:"])
    ct5 = block(a, "Ciphertext:", ["The nonce:"])
    nonce5 = block(a, "The nonce:", ["The AAD:"])
    aad5 = block(a, "The AAD:", ["Received Tag:"])
    tag5 = block(a, "Received Tag:", ["First, we calculate"])
    pt5 = block(a, "Plaintext::", ["Appendix B"]) if any("Plaintext::" in l for l in lines) else None
    if pt5 is None:
        pt5 = block(a, "Plaintext:", ["Appendix B"])
    # RFC 9001 Appendix A.5, transcribed by hand: the "quic key", the nonce,
    # the unprotected header as AAD, the PING payload 01, and the 17-byte
    # payload ciphertext split into the 1-byte ciphertext and the tag.
    rfc9001 = [("tc", "rfc9001-A.5"),
               ("key", "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"),
               ("iv", "e0459b3474bdd0e46d417eb0"), ("aad", "4200bff4"), ("msg", "01"), ("ct", "65"),
               ("tag", "5e5cd55c41f69080575d7999c25a5bfb")]
    write("rfc/rfc8439_chacha20_poly1305.txt", [
        "RFC 8439 §2.8.2 (AEAD_CHACHA20_POLY1305 example) and Appendix A.5",
        "(AEAD decryption), and RFC 9001 Appendix A.5 (ChaCha20-Poly1305 packet",
        "protection of a one-byte payload, transcribed by hand). The §2.8.2 nonce",
        "is the 32-bit fixed-common part followed by the 64-bit IV.",
        "Fields: tc, key, iv, aad, msg, ct, tag."], [
        [("tc", "2.8.2"), ("key", key), ("iv", fixed + iv), ("aad", aad), ("msg", pt), ("ct", ct), ("tag", tag)],
        [("tc", "A.5"), ("key", key5), ("iv", nonce5), ("aad", aad5), ("msg", pt5), ("ct", ct5), ("tag", tag5)],
        rfc9001,
    ])


def main():
    nist_gcm()
    nist_sha()
    nist_ecdh()
    nist_ecdsa()
    acvp_mlkem()
    wp_aead("aes_gcm_test", "aes_gcm", {128, 256})
    wp_aead("chacha20_poly1305_test", "chacha20_poly1305", {256})
    for n in ("hkdf_sha256_test", "hkdf_sha384_test"):
        wp_hkdf(n)
    for n in ("hmac_sha256_test", "hmac_sha384_test"):
        wp_hmac(n)
    wp_simple("x25519_test", "x25519", ["public", "private", "shared"], [
        "All cases. Cases whose shared secret is all zeros (low-order points) must be",
        "refused by a TLS key exchange (RFC 8446 §7.4.2).",
        "Fields: tc, result, flags (text), public, private, shared."])
    for curve in ("secp256r1", "secp384r1"):
        wp_simple(f"ecdh_{curve}_ecpoint_test", f"ecdh_{curve}", ["public", "private", "shared"], [
            "All cases. public is the encoded point as sent on the wire (it may be",
            "compressed, off the curve or malformed: see result and flags).",
            "Fields: tc, result, flags (text), public, private, shared."])
    wp_sig("ecdsa_secp256r1_sha256_test", "ecdsa_p256_sha256")
    wp_sig("ecdsa_secp384r1_sha384_test", "ecdsa_p384_sha384")
    wp_sig("ed25519_test", "ed25519")
    wp_mlkem()
    rfc5869()
    rfc4231()
    rfc8032()
    rfc8439()


main()
