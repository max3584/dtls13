#!/usr/bin/env python3
"""Compares and checks the Mealy machines that DTLS-Fuzzer learns (.dot).

    models.py compare EXPECTED.dot LEARNED.dot
        Exit status 1, with the shortest input word on which the two
        differ, unless the machines are equivalent. State names and
        numbering do not matter (DTLS-Fuzzer's own regression,
        diff_hyps.sh, compares the files as text).

    models.py check MODEL.dot CONFIG [TESTS]
        Exit status 1 if the model breaks one of the properties below;
        CONFIG is the name of the configuration, for example
        server_dtls13_cert_req or client_dtls12_cert. With TESTS (a file
        of state-learning/tests/), also unless the model completes each
        handshake of the file: a model the learner left incomplete
        (its tests missed a path) fails here instead of becoming the
        reference.

    models.py summary MODEL.dot...
        States and transitions of each model, and the input words that
        reach an established connection without visiting a state twice.

The properties, on every path from the initial state (RFC 9147, RFC 6347,
RFC 8446):

1. Application data is echoed (an APPLICATION output on an APPLICATION
   input) only after the peer's Finished was accepted.
2. Before that Finished, the peer authenticated: the client's Certificate
   and CertificateVerify when the server requires a client certificate
   (cert_req), Certificate and CertificateVerify or an empty Certificate
   when it asks for one (cert_nreq); the server's Certificate and
   CertificateVerify (DTLS 1.3) or Certificate and ServerKeyExchange
   (DTLS 1.2) for the client.
3. The server sends its ServerHello only after a HelloRetryRequest
   (DTLS 1.3) or a HelloVerifyRequest (DTLS 1.2): the cookie exchange.
4. Each state has exactly one transition per input (the learner checks
   determinism while it learns; this catches a hand-edited model).
"""

import collections
import re
import sys

EDGE = re.compile(r'^\s*(\w+)\s*->\s*(\w+)\s*\[label="(.*) / (.*)"\];?\s*$')
START = re.compile(r"^\s*__start0\s*->\s*(\w+)")


class Model:
    def __init__(self, path):
        self.path = path
        self.delta = collections.defaultdict(dict)
        self.initial = None
        self.inputs = []
        with open(path) as f:
            for line in f:
                m = START.match(line)
                if m:
                    self.initial = m.group(1)
                    continue
                m = EDGE.match(line)
                if not m:
                    continue
                src, dst, inp, out = m.groups()
                if inp in self.delta[src]:
                    raise SystemExit(f"{path}: {src} has two transitions on {inp}")
                self.delta[src][inp] = (out, dst)
                if inp not in self.inputs:
                    self.inputs.append(inp)
        if self.initial is None:
            raise SystemExit(f"{path}: no initial state")
        for s, t in self.delta.items():
            missing = set(self.inputs) - set(t)
            if missing:
                raise SystemExit(f"{path}: {s} has no transition on {sorted(missing)}")

    def states(self):
        return sorted(self.delta)

    def step(self, state, inp):
        return self.delta[state][inp]


def compare(a, b):
    """The shortest word on which a and b answer differently, or None."""
    if set(a.inputs) != set(b.inputs):
        return ("alphabets differ", sorted(set(a.inputs) ^ set(b.inputs)))
    seen = {(a.initial, b.initial)}
    queue = collections.deque([(a.initial, b.initial, [])])
    while queue:
        sa, sb, word = queue.popleft()
        for inp in a.inputs:
            oa, na = a.step(sa, inp)
            ob, nb = b.step(sb, inp)
            if oa != ob:
                return word + [inp], oa, ob
            if (na, nb) not in seen:
                seen.add((na, nb))
                queue.append((na, nb, word + [inp]))
    return None


def is_alert(out):
    """A fatal alert: the connection is over (a warning, such as DTLS
    1.2's no_renegotiation, leaves it open; close_notify is a warning)."""
    return "Alert(FATAL" in out


def required(config):
    """What the path to an established connection must contain, in this
    order of facts (see check)."""
    role, version, *auth = config.split("_")
    auth = "_".join(auth)
    if role == "server":
        if auth == "cert_req":
            return [{"cert", "cv"}]
        if auth == "cert_nreq":
            return [{"cert", "cv"}, {"empty_cert"}]
        return [set()]
    if version == "dtls13":
        return [{"hello", "cert", "cv"}]
    return [{"hello", "cert", "ske"}]


def check(model, config):
    """Property violations of `model`, as (word, message) pairs.

    Walks the product of the model with the facts a path has gathered:
    which inputs the SUT took without an alert while its connection was
    alive (silence counts as taken; the model cannot tell a held message
    from a dropped one, which is why the established words are also
    reviewed by hand, see summary), whether the cookie exchange was made,
    and whether the connection died (a fatal alert or close_notify was
    sent). A state where
    APPLICATION is echoed is an established connection."""
    server = config.startswith("server")
    needs = required(config)
    initial = (model.initial, frozenset())
    seen = {initial}
    queue = collections.deque([(initial, [])])
    violations = []
    reported = set()

    def note(word, message):
        if message not in reported:
            reported.add(message)
            violations.append((" ".join(word), message))

    while queue:
        (state, facts), word = queue.popleft()
        for inp in model.inputs:
            out, nxt = model.step(state, inp)
            w = word + [f"{inp} / {out}"]
            tokens = out.split("|")
            new = set(facts)
            if inp == "APPLICATION" and "APPLICATION" in tokens:
                if "dead" in facts:
                    note(w, "application data echoed after a fatal alert")
                if "finished" not in facts:
                    note(w, "application data echoed before the peer's Finished")
                if not any(n <= facts for n in needs):
                    note(w, "application data echoed without the peer's authentication: "
                         f"needs one of {[sorted(n) for n in needs]}, has {sorted(facts)}")
            if server:
                if "SERVER_HELLO(HRR)" in tokens or "HELLO_VERIFY_REQUEST" in tokens:
                    new.add("cookie")
                if "SERVER_HELLO" in tokens:
                    if "cookie" not in facts:
                        note(w, "ServerHello without a cookie exchange first")
                    new.add("hello")
            taken = "dead" not in facts and not is_alert(out)
            if taken and ("hello" in facts or not server):
                if inp == "SERVER_HELLO":
                    new.add("hello")
                elif inp == "CERTIFICATE":
                    new.add("cert")
                elif inp == "EMPTY_CERTIFICATE":
                    new.add("empty_cert")
                elif inp == "CERTIFICATE_VERIFY" and "cert" in facts:
                    new.add("cv")
                elif inp == "SERVER_KEY_EXCHANGE" and "cert" in facts:
                    new.add("ske")
                elif inp == "FINISHED" and "hello" in facts:
                    new.add("finished")
            if is_alert(out) or "Alert(WARNING,CLOSE_NOTIFY)" in out:
                new.add("dead")
            key = (nxt, frozenset(new))
            if key not in seen:
                seen.add(key)
                queue.append((key, w))
    return violations


def incomplete(model, config, tests):
    """The handshakes of the file `tests` (words separated by blank
    lines; the last input is APPLICATION) that do not end in an echo in
    `model`; the server's handshakes that its configuration refuses are
    skipped."""
    words, word = [], []
    with open(tests) as f:
        for line in f:
            line = line.strip()
            if line.startswith("#"):
                continue
            if line:
                word.append(line)
            elif word:
                words.append(word)
                word = []
    if word:
        words.append(word)
    out = []
    for word in words:
        # what the server's configuration makes a handshake fail with:
        # no certificate where one is required, none at all where one is
        # asked for (RFC 8446 §4.4.2: the client then sends an empty one),
        # a certificate where none is asked for
        if config.endswith("cert_req") and "CERTIFICATE" not in word:
            continue
        if config.endswith("cert_nreq") and not {"CERTIFICATE", "EMPTY_CERTIFICATE"} & set(word):
            continue
        if config.endswith("cert_none") and {"CERTIFICATE", "EMPTY_CERTIFICATE"} & set(word):
            continue
        state, outs = model.initial, []
        for inp in word:
            o, state = model.step(state, inp)
            outs.append(f"{inp} / {o}")
        if "APPLICATION" not in outs[-1].split(" / ")[1]:
            out.append((" ".join(outs), "the model does not complete this handshake of " + tests))
    return out


def established_words(model, limit=40):
    """Input words from the initial state to the first echoed APPLICATION,
    visiting no state twice."""
    words = []

    def walk(state, word, visited):
        if len(words) >= limit:
            return
        for inp in model.inputs:
            out, nxt = model.step(state, inp)
            if inp == "APPLICATION" and "APPLICATION" in out:
                words.append(word)
                continue
            if nxt in visited:
                continue
            walk(nxt, word + [inp], visited | {nxt})

    walk(model.initial, [], {model.initial})
    return words


def main(argv):
    if len(argv) >= 3 and argv[0] == "compare":
        a, b = Model(argv[1]), Model(argv[2])
        diff = compare(a, b)
        if diff is None:
            print(f"equivalent: {argv[1]} ({len(a.states())} states), {argv[2]} ({len(b.states())} states)")
            return 0
        if diff[0] == "alphabets differ":
            print(f"the alphabets differ: {diff[1]}")
            return 1
        word, oa, ob = diff
        print(f"{argv[1]} and {argv[2]} differ after: {' '.join(word)}")
        print(f"  {argv[1]}: {oa}")
        print(f"  {argv[2]}: {ob}")
        return 1
    if len(argv) in (3, 4) and argv[0] == "check":
        model = Model(argv[1])
        violations = check(model, argv[2])
        if len(argv) == 4:
            violations += incomplete(model, argv[2], argv[3])
        for word, message in violations:
            print(f"{argv[1]}: {message}:\n    {word}")
        if violations:
            return 1
        print(f"{argv[1]}: no property violated ({len(model.states())} states)")
        return 0
    if len(argv) >= 2 and argv[0] == "summary":
        for path in argv[1:]:
            model = Model(path)
            n = sum(len(t) for t in model.delta.values())
            print(f"{path}: {len(model.states())} states, {n} transitions, {len(model.inputs)} inputs")
            for word in established_words(model):
                print(f"    {' '.join(word)} APPLICATION")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
