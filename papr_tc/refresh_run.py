"""Distributed execution of preprocessing and refresh (Sections IV-D and IV-E).

Unlike protocol.IdealMPC, nothing here is computed by a trusted party. Every
member of C_e and C_{e+1} is a separate object that holds only its own shares
and keys; all messages go through an in-process bulletin board, private
messages are encrypted under the recipient's per-refresh key (hashed ElGamal on
G1, SHAKE-256 keystream, HMAC-SHA256), and every received share is checked
against the dealer's Pedersen commitments.

Implemented: preprocessing P1-P4 (Beaver triples with GRR degree reduction
and proofs of correct multiplication), refresh steps 1-5 (unscale, re-randomise,
inversion and rescale, zero-sharing re-randomisation and private opening,
proactive resharing of the tag layer), GJKR generation of the new tags with
Feldman extraction, complaints, blame, P3/P4 recovery, and erasure.

Batch verification. A recipient checks all sharings of one dealing at once
with small-exponent coefficients derived from a hash of the dealer's whole post
(commitments and all ciphertexts) [BGR98]; on failure it checks share by share
and complains about every bad share (an undecryptable message is one complaint
about the whole dealing), and the dealer answers in public. The multiplication
proofs and the opened shares of a round are batch-verified with coefficients
hashed from all posts of the round, so they are fixed only after every post;
on failure every item is checked and every invalid one blamed. The receiver of
a private opening uses its own secret random coefficients. Every opened share is
checked, also beyond the first t valid ones.

Timing. Each member's own computation is timed separately (process CPU time).
Computations on public data that every member repeats identically (deriving
commitments, aggregating a dealing's commitments, verifying proofs and opened
shares) are executed once, timed, and charged to every member of the committee
that needs them. Traffic is counted from the exact bytes each member posts.

The state before the first refresh is created by a dealer in the test
harness (setup uses the same sub-protocols and is not measured).
"""
import hashlib
import secrets
import hmac
import time
from collections import defaultdict, Counter
from operator import mul

from .group import G, H, IDENTITY, ORDER, inv, rand_scalar, multiexp, ELEMENT_BYTES, SCALAR_BYTES, BACKEND
from .group import Elem
from .shamir import lagrange_at_zero

P = ORDER
# Test hooks used only by attack_tests.py (attack regression tests); empty in normal runs.
HOOKS = {}
EB, SB, TAGB = ELEMENT_BYTES, SCALAR_BYTES, 32


# ---------------------------------------------------------------- group helpers

class RefreshStopped(Exception):
    """A run stopped because |R_e| >= t_Z; it is not complete and its triples are discarded."""

class FixedBase:
    """Comb table for exponentiations of a fixed base (8-bit windows)."""

    def __init__(self, base, w=8):
        self.w, self.mask = w, (1 << w) - 1
        nwin = (P.bit_length() + w - 1) // w
        self.rows = []
        b = base
        for _ in range(nwin):
            row = [IDENTITY]
            for _ in range(self.mask):
                row.append(row[-1] * b)
            self.rows.append(row)
            b = row[-1] * b                      # base^(2^w)
        self.native = "arkworks" in BACKEND

    def exp(self, x):
        x %= P
        acc = IDENTITY
        i = 0
        while x:
            v = x & self.mask
            if v:
                acc = acc * self.rows[i][v]
            x >>= self.w
            i += 1
        return acc


_FG = _FH = None


def fixed():
    global _FG, _FH
    if _FG is None:
        _FG, _FH = FixedBase(G), FixedBase(H)
    return _FG, _FH


def ped(a, b):
    fg, fh = fixed()
    return fg.exp(a) * fh.exp(b)


def gexp(a):
    return fixed()[0].exp(a)


def coeffs_from(seed: bytes, count: int):
    """Small-exponent (128-bit) batching coefficients from a public hash."""
    out = []
    ctr = 0
    while len(out) < count:
        d = hashlib.sha512(b"RTC-batch|" + seed + ctr.to_bytes(4, "big")).digest()
        out += [int.from_bytes(d[i:i + 16], "big") | 1 for i in range(0, 64, 16)]
        ctr += 1
    return out[:count]


def digest_elems(tag: str, elems) -> bytes:
    h = hashlib.sha256(tag.encode())
    for e in elems:
        h.update(e.to_bytes())
    return h.digest()


# ---------------------------------------------------------------- Fischlin multiplication proofs (P2)
# Statement: A = g^al h^alb, B = g^be h^beb, C0 = A^be h^w (= g^{al be} h^tau, w = tau - be*alb).
# Sigma protocol: T1 = g^k1 h^k2, T2 = A^k1 h^k3; z = (k1 + c be, k2 + c beb, k3 + c w).
# Fischlin's transform with R_F repetitions: for repetition j the prover searches for a
# T_F-bit challenge c whose B_F-bit hash of (statement, all first messages, j, c, z) is zero.
R_F, B_F, T_F = 16, 8, 16


def _mp_prefix(label, A, B, C0, Ts):
    h = hashlib.sha256(f"mulproof-F|{label}".encode())
    for e in (A, B, C0):
        h.update(e.to_bytes())
    for (T1, T2) in Ts:
        h.update(T1.to_bytes() + T2.to_bytes())
    return h


def _mp_hash(prefix, j, c, z):
    h = prefix.copy()
    h.update(j.to_bytes(1, "big") + c.to_bytes(2, "big") + pack(z))
    return int.from_bytes(h.digest()[:2], "big") >> (16 - B_F)      # B_F-bit hash


def mp_prove(label, A, B, C0, be, beb, w, rng):
    """Fischlin proof (C0, [(T1, T2)], [c], [(z1, z2, z3)]) of correct multiplication.
    If some repetition finds no challenge with a zero hash (probability about
    R_F e^-256), the prover starts again with fresh first messages."""
    while True:
        ks = [(rand_scalar(rng), rand_scalar(rng), rand_scalar(rng)) for _ in range(R_F)]
        Ts = [(ped(k1, k2), (A ** k1) * fixed()[1].exp(k3)) for (k1, k2, k3) in ks]
        pre = _mp_prefix(label, A, B, C0, Ts)
        cs, zs = [], []
        for j, (k1, k2, k3) in enumerate(ks):
            for c in range(1 << T_F):
                z = ((k1 + c * be) % P, (k2 + c * beb) % P, (k3 + c * w) % P)
                if _mp_hash(pre, j, c, z) == 0:
                    cs.append(c)
                    zs.append(z)
                    break
            else:
                break
        if len(cs) == R_F:
            return (C0, Ts, cs, zs)


def mp_shape_ok(pr):
    return (isinstance(pr, tuple) and len(pr) == 4 and is_elem(pr[0])
            and isinstance(pr[1], list) and len(pr[1]) == R_F
            and all(isinstance(T, tuple) and len(T) == 2 and all(is_elem(x) for x in T) for T in pr[1])
            and isinstance(pr[2], list) and len(pr[2]) == R_F
            and all(isinstance(c, int) and not isinstance(c, bool) and 0 <= c < (1 << T_F) for c in pr[2])
            and isinstance(pr[3], list) and len(pr[3]) == R_F
            and all(isinstance(z, tuple) and len(z) == 3 and all(is_scalar(x) for x in z) for z in pr[3]))


def mp_hash_ok(label, A, B, pr):
    """The B_F-bit hash of every repetition is zero."""
    C0, Ts, cs, zs = pr
    pre = _mp_prefix(label, A, B, C0, Ts)
    return all(_mp_hash(pre, j, cs[j], zs[j]) == 0 for j in range(R_F))


def mp_equations(A, B, pr):
    """Exponent lists of the 2 R_F verification equations, each of the form
    g^z1 h^z2 = T1 B^c and A^z1 h^z3 = T2 C0^c."""
    C0, Ts, cs, zs = pr
    return [(T1, T2, c, z) for (T1, T2), c, z in zip(Ts, cs, zs)]


def pack(xs) -> bytes:
    return b"".join(int(x).to_bytes(SB, "big") for x in xs)


def unpack(b: bytes):
    return [int.from_bytes(b[i:i + SB], "big") for i in range(0, len(b), SB)]


def eval_commit(V, j):
    """Pedersen commitment vector evaluated at point j."""
    return multiexp(V, [pow(j, c, P) for c in range(len(V))])


# ---------------------------------------------------------------- encryption
def msg_context(kind: str, label, rnd: str, sender, recipient) -> bytes:
    """Context of a private message: committee/epoch label, round, sender and
    recipient. It enters the key derivation and the MAC, so a ciphertext copied
    into another sender's post, round or epoch fails to decrypt."""
    return f"{kind}|{label}|{rnd}|{sender}|{recipient}".encode()


def encrypt(ek, payload: bytes, rng, ctx: bytes):
    r = rand_scalar(rng)
    R = gexp(r)
    k = hashlib.sha512(b"RTC-enc|" + (ek ** r).to_bytes() + R.to_bytes() + ctx).digest()
    ks = hashlib.shake_256(k[:32]).digest(len(payload))
    ct = (int.from_bytes(payload, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(payload), "big")
    tag = hmac.new(k[32:], ctx + R.to_bytes() + ct, "sha256").digest()
    return (R, ct, tag)


def decrypt(dk, c, ctx: bytes):
    R, ct, tag = c
    k = hashlib.sha512(b"RTC-enc|" + (R ** dk).to_bytes() + R.to_bytes() + ctx).digest()
    if not hmac.compare_digest(tag, hmac.new(k[32:], ctx + R.to_bytes() + ct, "sha256").digest()):
        raise ValueError("bad ciphertext")
    ks = hashlib.shake_256(k[:32]).digest(len(ct))
    return (int.from_bytes(ct, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(ct), "big")


def ct_bytes(c):
    return EB + len(c[1]) + TAGB


# ---------------------------------------------------------------- format checks of public posts
def is_elem(x):
    return isinstance(x, Elem)


def is_scalar(x):
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < P


def is_ct(c):
    return (isinstance(c, tuple) and len(c) == 3 and is_elem(c[0])
            and isinstance(c[1], bytes) and isinstance(c[2], bytes) and len(c[2]) == TAGB)


def is_share(x):
    return isinstance(x, tuple) and len(x) == 2 and is_scalar(x[0]) and is_scalar(x[1])


# ---------------------------------------------------------------- bookkeeping
class Meter:
    """CPU time and posted bytes per (committee, member), plus public work."""

    def __init__(self):
        self.cpu = defaultdict(float)       # (com, j) -> s
        self.pub = defaultdict(float)       # com -> s (charged to every member of com)
        self.bytes = defaultdict(int)       # (com, j) -> bytes posted
        self.kind = defaultdict(int)        # kind -> total bytes
        self.events = []

    def own(self, com, j):
        return _Clock(self.cpu, (com, j))

    def public(self, com):
        return _Clock(self.pub, com)

    def post(self, com, j, nbytes, kind):
        self.bytes[(com, j)] += nbytes
        self.kind[kind] += nbytes


class _Clock:
    __slots__ = ("d", "k", "t")

    def __init__(self, d, k):
        self.d, self.k = d, k

    def __enter__(self):
        self.t = time.process_time()

    def __exit__(self, *a):
        self.d[self.k] += time.process_time() - self.t


class Member:
    def __init__(self, com, j, rng):
        self.com, self.j, self.rng = com, j, rng
        self.dk = rand_scalar(rng)
        self.ek = gexp(self.dk)
        self.sh = {}            # sharing name -> (share, blinding share)
        self.key = None         # (a, rho)
        self.silent = set()     # rounds in which this member posts nothing (fault injection)
        self.cheat = {}         # fault injection


# ---------------------------------------------------------------- sharings
class Dealing:
    """One dealer's batch of Pedersen sharings in one round."""

    def __init__(self, dealer, names, C, const, cts, coef):
        self.dealer, self.names, self.C, self.const, self.cts, self.coef = dealer, names, C, const, cts, coef
        self.agg = None


def evals(poly, pw):
    return sum(map(mul, poly, pw)) % P


class Committee:
    def __init__(self, label, n, rng):
        self.label, self.n = label, n
        self.m = {j: Member(label, j, rng) for j in range(1, n + 1)}
        self.V = {}             # sharing name -> public commitment vector (t elements)


class RefreshRun:
    """Runs setup-by-dealer, then refreshes C_e -> C_{e+1} with real messages."""

    def __init__(self, n, k, t, E, rng, meter=None, faults=None):
        assert k <= t and n >= 2 * t - 1
        self.n, self.k, self.t, self.E, self.rng = n, k, t, E, rng
        self.meter = meter or Meter()
        self.faults = faults or {}
        self.pw = {j: [pow(j, c, P) for c in range(t)] for j in range(1, n + 1)}
        self.Y = {}             # tag -> g^y (public); ("tau", j) -> T_j^C, the committee's part of the trapdoor of period j
        self.nz = n + 1         # GJKR sharings per refresh: the n new tags and tau^C of the next period
        self.tau_open = {}      # j -> tau_j^C opened by the committee when period j's escrows expire
        self.A = {}             # (e, i) -> key commitment (public)
        self.blamed = defaultdict(set)
        self.R_e = defaultdict(set)
        self.pending = None
        self.late_pending = {}  # receiver -> {dealer: indices of bad shares not yet complained about}
        self.tr = None          # state of the last tag-layer resharing until its handover
        self.epoch = 0
        self.p4_posted = set()
        fixed()

    # ------------------------------------------------------------ dealing
    def deal(self, com_from, d, com_to, specs, rnd, layout, force_c0=None):
        """Dealer d of com_from deals sharings to com_to. specs: list of
        (name, secret or None, blind or None, const_commitment or None).
        layout: the round's list of (name, constant public?) fixed by the
        protocol; it alone decides the names, the number of sharings and which
        constant-term commitments are not posted (public already, or the
        identity for a zero-sharing) and are taken from the public record."""
        t, mt = self.t, self.meter
        mem = com_from.m[d]
        rng = mem.rng
        specs = HOOKS.get("specs", lambda s, rnd, d, specs: specs)(self, rnd, d, list(specs))   # attack tests only
        with mt.own(com_from.label, d):
            A, B, C, const, names = [], [], [], [], []
            for name, s, b, c0 in specs:
                a = [rng.randrange(P) if s is None else s % P] + [rng.randrange(P) for _ in range(t - 1)]
                bb = [rng.randrange(P) if b is None else b % P] + [rng.randrange(P) for _ in range(t - 1)]
                A.append(a)
                B.append(bb)
                Ci = [ped(a[c], bb[c]) for c in range(1 if c0 is not None else 0, t)]
                if c0 is not None:
                    Ci = [c0] + Ci
                C.append(Ci)
                const.append(c0 is not None)
                names.append(name)
            cts = {}
            for j, rec in com_to.m.items():
                pw = self.pw[j]
                vals = []
                for a, bb in zip(A, B):
                    vals.append(evals(a, pw))
                    vals.append(evals(bb, pw))
                for idx in mem.cheat.get((rnd, j), ()):          # fault injection: wrong shares
                    vals[2 * idx] = (vals[2 * idx] + 1) % P
                vals = HOOKS.get("dealvals", lambda s, rnd, d, j, vals, C: vals)(self, rnd, d, j, vals, C)
                cts[j] = encrypt(rec.ek, pack(vals), rng, msg_context("deal", com_from.label, rnd, d, j))
                cts[j] = HOOKS.get("ct", lambda s, rnd, d, j, c: c)(self, rnd, d, j, cts[j])
                if ("garble", rnd, j) in mem.cheat:                 # fault injection: undecryptable
                    R_, ct_, tag_ = cts[j]
                    cts[j] = (R_, bytes([ct_[0] ^ 1]) + ct_[1:], tag_)
        posted = (sum(t - (1 if (i < len(layout) and layout[i][1]) else 0) for i in range(len(C))) * EB
                  + sum(ct_bytes(c) if is_ct(c) else 0 for c in cts.values()))
        mt.post(com_from.label, d, posted, f"deal:{rnd}")
        dl = Dealing(d, names, C, const, cts, None)
        # the round's layout (sharing names and which constant terms are not posted)
        # is fixed by the protocol, never taken from the dealer's own post
        dl.names = [nm for nm, _ in layout]
        dl.expected, dl.const_expected = len(layout), [cst for _, cst in layout]
        dl.force, dl.rnd, dl.label = force_c0, rnd, com_from.label
        dl.checked = None
        dl.secret = (A, B)      # kept by the dealer only (to answer complaints)
        dl = HOOKS.get("dealing", lambda s, dl: dl)(self, dl)      # attack tests only
        # attribution by the bulletin board (committee, round, author), not taken
        # from the dealer's post; the message context and the batching seed use it
        dl.board = (com_from.label, rnd, d)
        return dl

    def aggregate(self, com_to, dl):
        """Public: one aggregated commitment vector per dealing."""
        with self.meter.public(com_to.label):
            dl.agg = [multiexp([Ci[c] for Ci in dl.C], dl.coef) for c in range(self.t)]

    def receive(self, com_to, j, dl):
        """Recipient j decrypts and batch-checks the dealing; on failure it
        checks share by share. Returns (indices of bad shares, shares)."""
        mem = com_to.m[j]
        bad = []
        with self.meter.own(com_to.label, j):
            try:
                vals = unpack(decrypt(mem.dk, dl.cts[j], msg_context("deal", *dl.board, j)))
                if len(vals) != 2 * len(dl.C):
                    raise ValueError("wrong length")
                if not all(is_scalar(v) for v in vals):
                    raise ValueError("value out of range")
            except Exception:       # undecryptable or malformed: one complaint about the whole dealing
                return None, [(0, 0)] * len(dl.C)
            sv = vals[0::2]
            bv = vals[1::2]
            lhs = ped(sum(map(mul, dl.coef, sv)) % P, sum(map(mul, dl.coef, bv)) % P)
            if lhs != multiexp(dl.agg, self.pw[j]):
                bad = [idx for idx, Ci in enumerate(dl.C)
                       if ped(sv[idx], bv[idx]) != multiexp(Ci, self.pw[j])]
        return bad, list(zip(sv, bv))

    def run_dealings(self, com_from, com_to, spec_fn, rnd, layout_fn, force_fn=None):
        """All active dealers of com_from deal; all members of com_to receive.
        Complaints are posted and answered. Returns (valid dealings, shares)
        with shares[(d, j)] = list of (s, s')."""
        dealings = {}
        for d, mem in com_from.m.items():
            if rnd in mem.silent:
                continue
            dealings[d] = self.deal(com_from, d, com_to, spec_fn(d), rnd, layout_fn(d),
                                    force_c0=None if force_fn is None else force_fn(d))
        shares, disq = self.collect(com_from, com_to, dealings, rnd)
        for d in disq:
            del dealings[d]
        return dealings, shares

    def well_formed(self, com_to, dl):
        """Verifier side, done once when a dealing is received: format and type
        check of the post (number of sharings, length and type of every
        commitment vector, one well-shaped ciphertext per recipient); the
        constant terms that are not posted are then taken from the public record,
        and the batching coefficients are hashed from the whole post. Returns
        False for a malformed post."""
        t = self.t
        if dl.checked is not None:      # already checked (e.g. the tag-layer resharing)
            return dl.checked
        dl.checked = self._well_formed(com_to, dl)
        return dl.checked

    def _well_formed(self, com_to, dl):
        t = self.t
        try:
            if not isinstance(dl.C, list) or len(dl.C) != dl.expected:
                return False
            for idx, Ci in enumerate(dl.C):
                if not isinstance(Ci, list) or len(Ci) != t:
                    return False
                if not all(is_elem(c) for c in Ci[(1 if dl.const_expected[idx] else 0):]):
                    return False
            if not isinstance(dl.cts, dict) or set(dl.cts) != set(com_to.m) or not all(is_ct(c) for c in dl.cts.values()):
                return False
            if dl.force is not None:
                for idx, (nm, cst) in enumerate(zip(dl.names, dl.const_expected)):
                    if cst:
                        dl.C[idx][0] = dl.force(nm)
            if not all(is_elem(c) for Ci in dl.C for c in Ci):
                return False
            seed = digest_elems("{1}|{0}|{2}".format(*dl.board),
                                [c for Ci, cst in zip(dl.C, dl.const_expected) for c in (Ci[1:] if cst else Ci)])
            seed = hashlib.sha256(seed + b"".join(dl.cts[j][2] for j in sorted(dl.cts))).digest()
            dl.coef = coeffs_from(seed, len(dl.C))
            return True
        except Exception:
            return False

    def collect(self, com_from, com_to, dealings, rnd):
        """Every recipient checks every dealing and complains about each bad
        share; the dealer answers in public. A malformed dealing is invalid:
        its dealer is blamed and the dealing discarded. Returns (shares,
        disqualified)."""
        shares = {}
        disq = set()
        # members of com_to offline in this complaint round (fault injection): they
        # cannot complain now and keep their bad shares for a late complaint
        offline = self.faults.get("offline_compl", {}).get((self.epoch, rnd), set())
        for d, dl in list(dealings.items()):
            with self.meter.public(com_to.label):
                wf = self.well_formed(com_to, dl)
            if not wf:
                self.blame(com_from, d, f"malformed:{rnd}")
                disq.add(d)
                continue
            self.aggregate(com_to, dl)
            for j in com_to.m:
                bad, sh = self.receive(com_to, j, dl)
                if bad is None:     # undecryptable: the dealer publishes all of j's shares
                    self.meter.post(com_to.label, j, 4, f"complaint:{rnd}")
                    self.meter.events.append(("complaint", rnd, d, j, "undecryptable"))
                    bad, silent_complaint = list(range(len(dl.C))), True
                else:
                    silent_complaint = False
                bad = HOOKS.get("falsecompl", lambda s, rnd, d, j, bad: bad)(self, rnd, d, j, bad)
                if j in offline:
                    if bad:
                        self.late_pending.setdefault(j, {})[d] = list(bad)
                    shares[(d, j)] = sh
                    continue
                if (not isinstance(bad, list)
                        or not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x < len(dl.C) for x in bad)
                        or len(set(bad)) != len(bad)):
                    # not a list of distinct indices of sharings of d: format rule
                    self.blame(com_to, j, f"malformed-complaint:{rnd}")
                    shares[(d, j)] = sh
                    continue
                for idx in bad:
                    if not silent_complaint:
                        self.meter.post(com_to.label, j, 4, f"complaint:{rnd}")
                        self.meter.events.append(("complaint", rnd, d, j, dl.names[idx]))
                    ans = self.answer_complaint(com_from, d, com_to, j, dl, idx, rnd, log=not silent_complaint)
                    if ans is None:
                        disq.add(d)
                    else:
                        sh[idx] = ans
                if silent_complaint and d not in disq:
                    self.meter.events.append(("complaint-resolved", rnd, d, j))
                shares[(d, j)] = sh
        return shares, disq

    def answer_complaint(self, com_from, d, com_to, j, dl, idx, rnd, log=True):
        """Dealer publishes the disputed share and its randomness; anyone checks.
        Returns the share, or None (dealer blamed and its dealing discarded)."""
        A, B = dl.secret
        pw = self.pw[j]
        s, b = evals(A[idx], pw), evals(B[idx], pw)
        if com_from.m[d].cheat.get(("answer", rnd)) == "invalid":
            s = (s + 1) % P
        self.meter.post(com_from.label, d, 2 * SB, f"answer:{rnd}")
        with self.meter.public(com_to.label):
            ok = is_share((s, b)) and ped(s, b) == multiexp(dl.C[idx], pw)
        if not ok:
            self.blame(com_from, d, rnd)
            return None
        if log:
            self.meter.events.append(("complaint-resolved", rnd, d, j))
        return (s, b)

    def blame(self, com, j, why):
        if (com.label, j) not in self.blamed[self.epoch]:
            self.blamed[self.epoch].add((com.label, j))
            self.meter.events.append(("blame", why, j))

    # ------------------------------------------------------------ openings
    def open_values(self, com, names, rnd, exclude=()):
        """Each member posts its shares of the named sharings; anyone checks
        them in one batch per member and reconstructs from t valid members."""
        t, mt = self.t, self.meter
        posts = {}
        for j, mem in com.m.items():
            if rnd in mem.silent or j in exclude:
                continue
            with mt.own(com.label, j):
                posts[j] = [mem.sh[nm] for nm in names]
                for o, delta in mem.cheat.get(("open", rnd), ()):    # fault injection
                    posts[j][o] = ((posts[j][o][0] + delta) % P, posts[j][o][1])
            mt.post(com.label, j, 2 * SB * len(names), f"open:{rnd}")
        HOOKS.get("open", lambda *a: None)(self, com, names, rnd, posts)
        for j in [j for j in posts if not (isinstance(posts[j], list) and len(posts[j]) == len(names)
                                           and all(is_share(x) for x in posts[j]))]:    # malformed post
            self.blame(com, j, f"malformed:{rnd}")
            del posts[j]
        with mt.public(com.label):
            # coefficients are drawn after all shares of the round are posted
            h = hashlib.sha256(digest_elems(f"open|{rnd}", [com.V[nm][0] for nm in names]))
            for j in sorted(posts):
                h.update(j.to_bytes(4, "big") + pack(x for pr in posts[j] for x in pr))
            coef = coeffs_from(h.digest(), len(names))
            W = [multiexp([com.V[nm][c] for nm in names], coef) for c in range(t)]
            valid = []
            for j, ps in sorted(posts.items()):
                lhs = ped(sum(c * s for c, (s, _) in zip(coef, ps)) % P, sum(c * b for c, (_, b) in zip(coef, ps)) % P)
                if lhs == multiexp(W, self.pw[j]):
                    valid.append(j)
                else:   # check share by share; any invalid share is blamed
                    if any(ped(s_, b_) != eval_commit(com.V[nm], j) for (s_, b_), nm in zip(ps, names)):
                        self.blame(com, j, f"open:{rnd}")
            if len(valid) < t:
                raise RuntimeError("opening needs t valid shares (honest participation fails)")
            valid = valid[:t]
            lam = lagrange_at_zero(valid)
            out = [sum(l * posts[j][o][0] for l, j in zip(lam, valid)) % P for o in range(len(names))]
        return out

    # ------------------------------------------------------------ linear algebra on sharings
    def lin(self, com, out, terms, const=0):
        """[out] = sum coef*[name] + const (public value)."""
        t = self.t
        with self.meter.public(com.label):
            V = [multiexp([com.V[nm][c] for _, nm in terms], [cf for cf, _ in terms]) for c in range(t)]
            if const:
                V[0] = V[0] * gexp(const)
            com.V[out] = V
        for j, mem in com.m.items():
            with self.meter.own(com.label, j):
                s = sum(cf * mem.sh[nm][0] for cf, nm in terms) + const
                b = sum(cf * mem.sh[nm][1] for cf, nm in terms)
                mem.sh[out] = (s % P, b % P)

    def sum_dealt(self, com, dealings, shares, idx_name, out_name, dealers=None):
        """[out] = sum over dealers of their sharing number idx."""
        ds = sorted(dealings if dealers is None else dealers)
        with self.meter.public(com.label):
            V = []
            for c in range(self.t):
                acc = IDENTITY
                for d in ds:
                    acc = acc * dealings[d].C[idx_name][c]
                V.append(acc)
            com.V[out_name] = V
        for j, mem in com.m.items():
            with self.meter.own(com.label, j):
                s = sum(shares[(d, j)][idx_name][0] for d in ds) % P
                b = sum(shares[(d, j)][idx_name][1] for d in ds) % P
                mem.sh[out_name] = (s, b)

    # ------------------------------------------------------------ harness setup
    def bootstrap(self):
        """State of epoch 1 created by a dealer (not measured)."""
        n, k, t, E, rng = self.n, self.k, self.t, self.E, self.rng
        self.sk_R = rand_scalar(rng)
        self.pk_R = G ** self.sk_R
        self.x = rand_scalar(rng)             # harness only, for checks
        self.X = G ** self.x
        com = Committee(1, n, rng)
        self.y_true = {}
        for e in range(1, E + 1):
            for i in range(1, n + 1):
                self._deal_tag_by_dealer(com, (e, i))
        self._deal_tag_by_dealer(com, ("tau", 1))   # committee part of the trapdoor of period 1
        f = [self.x] + [rng.randrange(P) for _ in range(k - 1)]
        for i, mem in com.m.items():
            a = evals(f + [0] * (t - k), self.pw[i]) * inv(self.y_true[(1, i)]) % P
            rho = rand_scalar(rng)
            mem.key = (a, rho)
            self.A[(1, i)] = ped(a, rho)
        self.epoch = 1
        self.com = com
        return com

    def _deal_tag_by_dealer(self, com, tag):
        t, rng = self.t, self.rng
        y = rand_scalar(rng)
        self.y_true[tag] = y
        a = [y] + [rng.randrange(P) for _ in range(t - 1)]
        b = [rng.randrange(P) for _ in range(t)]
        com.V[("tag", tag)] = [ped(a[c], b[c]) for c in range(t)]
        self.Y[tag] = gexp(y)
        for j, mem in com.m.items():
            mem.sh[("tag", tag)] = (evals(a, self.pw[j]), evals(b, self.pw[j]))

    # ------------------------------------------------------------ preprocessing
    def preprocess(self, com, M):
        """P1-P4: M Beaver triples, degree t-1, in committee com."""
        self.p4_posted = set()
        t, n, mt = self.t, self.n, self.meter
        # P1: every member deals alpha_m, beta_m for each triple
        p1_layout = [(("al", q), False) for q in range(M)] + [(("be", q), False) for q in range(M)]
        dealings, shares = self.run_dealings(
            com, com, lambda d: [(("al", q), None, None, None) for q in range(M)] + [(("be", q), None, None, None) for q in range(M)], "P1",
            layout_fn=lambda d: p1_layout)
        Qp = sorted(dealings)
        for q in range(M):
            self.sum_dealt(com, dealings, shares, q, ("al", q), Qp)
            self.sum_dealt(com, dealings, shares, M + q, ("be", q), Qp)
        # public commitments to alpha(i), beta(i) of every member
        with mt.public(com.label):
            Acom = {(i, q): eval_commit(com.V[("al", q)], i) for i in com.m for q in range(M)}
            Bcom = {(i, q): eval_commit(com.V[("be", q)], i) for i in com.m for q in range(M)}
        # P2: member i deals a sharing of alpha(i)beta(i) with a proof of correct multiplication
        lab = com.label
        p2 = {}
        failed = []
        for i, mem in com.m.items():
            if "P2" in mem.silent:
                failed.append(i)
                continue
            specs, proofs = [], []
            with mt.own(com.label, i):
                for q in range(M):
                    al, alb = mem.sh[("al", q)]
                    be, beb = mem.sh[("be", q)]
                    tau = rand_scalar(mem.rng)
                    gam = al * be % P
                    if q == 0 and ("P2", "wrong-product") in mem.cheat:     # fault injection
                        gam = (gam + 1) % P
                    C0 = ped(gam, tau)
                    w = (tau - be * alb) % P
                    proofs.append(mp_prove(lab, Acom[(i, q)], Bcom[(i, q)], C0, be, beb, w, mem.rng))
                    specs.append((("g", q, i), gam, tau, C0))
            dl = self.deal(com, i, com, specs, "P2", [(("g", q, i), True) for q in range(M)])
            # C0, then per repetition T1, T2, the 16-bit challenge and z1..z3
            mt.post(com.label, i, M * (EB + R_F * (2 * EB + 3 * SB + 2)), "proof:P2")
            p2[i] = (dl, proofs)
        # public verification of all multiplication proofs: every repetition's hash is
        # checked, and the algebraic equations are batched with coefficients drawn after
        # all proofs are posted
        HOOKS.get("mp", lambda *a: None)(self, com, p2, Acom, Bcom, lab, M)
        for i in [i for i in p2 if not (isinstance(p2[i][1], list) and len(p2[i][1]) == M
                                        and all(mp_shape_ok(pr) for pr in p2[i][1]))]:     # malformed proofs
            self.blame(com, i, "malformed:P2")
            failed.append(i)
            del p2[i]
        bad_provers = []
        with mt.public(com.label):
            for i in sorted(p2):
                if not all(mp_hash_ok(lab, Acom[(i, q)], Bcom[(i, q)], pr) for q, pr in enumerate(p2[i][1])):
                    bad_provers.append(i)
            h = hashlib.sha256(b"mp-batch")
            for i in sorted(p2):
                for (C0, Ts, cs, zs) in p2[i][1]:
                    h.update(C0.to_bytes() + b"".join(T1.to_bytes() + T2.to_bytes() for T1, T2 in Ts)
                             + b"".join(c.to_bytes(2, "big") for c in cs)
                             + b"".join(pack(z) for z in zs))
            live = [i for i in sorted(p2) if i not in bad_provers]
            coef = iter(coeffs_from(h.digest(), 2 * R_F * M * len(live)))
            bases, exps = [], []
            gz = hz = 0
            for i in live:
                for q, (C0, Ts, cs, zs) in enumerate(p2[i][1]):
                    ea = eb = ec = 0
                    for (T1, T2), c, (z1, z2, z3) in zip(Ts, cs, zs):
                        r1, r2 = next(coef), next(coef)
                        gz += r1 * z1
                        hz += r1 * z2 + r2 * z3
                        ea += r2 * z1
                        eb -= r1 * c
                        ec -= r2 * c
                        bases += [T1, T2]
                        exps += [-r1 % P, -r2 % P]
                    bases += [Acom[(i, q)], Bcom[(i, q)], C0]
                    exps += [ea % P, eb % P, ec % P]
            ok = (ped(gz % P, hz % P) * multiexp(bases, exps)) == IDENTITY if live else True
            if not ok:   # check proof by proof and blame the provers whose proofs fail
                for i in live:
                    for q, (C0, Ts, cs, zs) in enumerate(p2[i][1]):
                        Ai, Bi = Acom[(i, q)], Bcom[(i, q)]
                        if any(ped(z1, z2) != T1 * Bi ** c or (Ai ** z1) * fixed()[1].exp(z3) != T2 * C0 ** c
                               for (T1, T2), c, (z1, z2, z3) in zip(Ts, cs, zs)):
                            bad_provers.append(i)
                            break
        for i in bad_provers:
            self.blame(com, i, "P2-proof")
            failed.append(i)
            del p2[i]
        # the constant-term commitment of each product sharing is the one in the verified
        # proof (posted once, in the proof); shares are checked against it
        for i in p2:
            p2[i][0].force = (lambda proofs: lambda nm: proofs[nm[1]][0])(p2[i][1])
        rec, disq = self.collect(com, com, {i: p2[i][0] for i in p2}, "P2")
        for i in disq:
            failed.append(i)
            del p2[i]
        failed = sorted(set(failed))
        # P3/P4: public alpha(i), beta(i) for failed members, from the dealers of the summands
        public_contrib = {}
        # stop rule: a run stops when P2 ends if its failed members together with R_e
        # (in the first refresh also R_0) number at least t_Z; its triples would be
        # public. A stopped run reconstructs nothing, so R_e is left unchanged.
        exposed = set(failed) | self.R_e[self.epoch] | (self.R_e[0] if self.epoch == 1 else set())
        if len(exposed) >= self.t:
            raise RefreshStopped(f"|R_e u failed| = {len(exposed)} >= t_Z = {self.t}: run stopped before the online phase")
        if failed:
            self.R_e[self.epoch] |= set(failed)
        if failed:
            p4_done = {}
            for i in failed:
                gams = []
                for q in range(M):
                    al = be = 0
                    for m in Qp:
                        A_, B_ = dealings[m].secret
                        sa = (evals(A_[q], self.pw[i]), evals(B_[q], self.pw[i]))
                        sb_ = (evals(A_[M + q], self.pw[i]), evals(B_[M + q], self.pw[i]))
                        ok3 = False
                        if "P3" not in com.m[m].silent and m not in p4_done:
                            if ("P3", "invalid") in com.m[m].cheat:      # fault injection
                                sa = ((sa[0] + 1) % P, sa[1])
                            mt.post(com.label, m, 4 * SB, "P3")
                            with mt.public(com.label):
                                ok3 = (is_share(sa) and is_share(sb_) and ped(*sa) == multiexp(dealings[m].C[q], self.pw[i])
                                       and ped(*sb_) == multiexp(dealings[m].C[M + q], self.pw[i]))
                            if not ok3:
                                self.blame(com, m, "P3")
                        if not ok3:
                            if m not in p4_done:
                                p4_done[m] = True
                                self.meter.events.append(("P4", m))
                            sa, sb_ = self.p4_reconstruct(com, dealings, shares, m, q, M, i)
                        al += sa[0]
                        be += sb_[0]
                    gams.append(al * be % P)
                public_contrib[i] = gams
                self.meter.events.append(("P3", i))
        # degree reduction over the first 2t-1 members (public contributions for failed ones)
        Pset = sorted(com.m)[: 2 * t - 1]
        lam = lagrange_at_zero(Pset)
        for q in range(M):
            with mt.public(com.label):
                V = []
                for c in range(t):
                    bs, es = [], []
                    for l, i in zip(lam, Pset):
                        if i in public_contrib:
                            if c == 0:
                                bs.append(gexp(public_contrib[i][q]))
                                es.append(l)
                        else:
                            bs.append(p2[i][0].C[q][c])
                            es.append(l)
                    V.append(multiexp(bs, es))
                com.V[("ga", q)] = V
            for j, mem in com.m.items():
                with mt.own(com.label, j):
                    s = b = 0
                    for l, i in zip(lam, Pset):
                        if i in public_contrib:
                            s += l * public_contrib[i][q]
                        else:
                            ss, bb = rec[(i, j)][q]
                            s += l * ss
                            b += l * bb
                    mem.sh[("ga", q)] = (s % P, b % P)
        self.triples = list(range(M))
        return failed

    def _gjkr_reconstruct(self, old, d, dealings, shares, zoff):
        """GJKR: the members publish their shares of dealer d's tag sharings; shares
        that do not verify against d's Pedersen commitments are discarded and their
        publishers blamed; d's tag secrets follow from t verified shares and its
        contribution to Y becomes public."""
        n, t, mt = self.n, self.t, self.meter
        nz = self.nz
        pub = {h: [shares[(d, h)][zoff + i] for i in range(nz)] for h in sorted(old.m) if h != d}
        for h in pub:
            if ("gjkr-pub", d) in old.m[h].cheat:          # fault injection: wrong published share
                pub[h][0] = ((pub[h][0][0] + 1) % P, pub[h][0][1])
        for h in pub:
            mt.post(old.label, h, nz * 2 * SB, "GJKR-reconstruct")
        with mt.public(old.label):
            good = []
            for h, vals in pub.items():
                if (isinstance(vals, list) and len(vals) == nz and all(is_share(v) for v in vals)
                        and all(ped(*vals[i]) == multiexp(dealings[d].C[zoff + i], self.pw[h]) for i in range(nz))):
                    good.append(h)
                else:
                    self.blame(old, h, "GJKR-reconstruct")
            if len(good) < t:
                raise RuntimeError("GJKR reconstruction needs t valid shares (honest participation fails)")
            good = good[:t]
            lam_h = lagrange_at_zero(good)
            for i in range(nz):
                z = sum(l * pub[h][i][0] for l, h in zip(lam_h, good)) % P
                dealings[d].F[i] = [gexp(z)]

    def p4_reconstruct(self, com, dealings, shares, m, q, M, i):
        """P4: dealer m failed P3; t holders publish their subshares of its
        summands alpha_m, beta_m, which become public; returns the points at i."""
        t = self.t
        pts = []
        for off in (q, M + q):
            with self.meter.public(com.label):
                holders = [j for j in sorted(com.m) if j != m
                           and is_share(shares[(m, j)][off])
                           and ped(*shares[(m, j)][off]) == multiexp(dealings[m].C[off], self.pw[j])][:t]
            if len(holders) < t:
                raise RuntimeError("P4 needs t valid holders (honest participation fails)")
            if (m, off) not in self.p4_posted:   # holders publish once; later points are public
                self.p4_posted.add((m, off))
                for j in holders:
                    self.meter.post(com.label, j, 2 * SB, "P4")
            with self.meter.public(com.label):
                # interpolate the polynomial at i from the t points
                lam_i = []
                for a, xa in enumerate(holders):
                    num = den = 1
                    for b_, xb in enumerate(holders):
                        if a != b_:
                            num = num * (i - xb) % P
                            den = den * (xa - xb) % P
                    lam_i.append(num * inv(den) % P)
                s = sum(l * shares[(m, j)][off][0] for l, j in zip(lam_i, holders)) % P
                b = sum(l * shares[(m, j)][off][1] for l, j in zip(lam_i, holders)) % P
            pts.append((s, b))
        return pts[0], pts[1]

    def beaver(self, com, pairs, rnd):
        """Multiply pairs [(u, v, out, q)] with triples q in one opening round."""
        names = []
        for u, v, out, q in pairs:
            self.lin(com, ("d", out), [(1, u), (P - 1, ("al", q))])
            self.lin(com, ("f", out), [(1, v), (P - 1, ("be", q))])
            names += [("d", out), ("f", out)]
        vals = self.open_values(com, names, rnd, exclude=self.R_e[self.epoch])
        for idx, (u, v, out, q) in enumerate(pairs):
            d, f = vals[2 * idx], vals[2 * idx + 1]
            self.lin(com, out, [(d, ("be", q)), (f, ("al", q)), (1, ("ga", q))], const=d * f % P)
            for nm in (("d", out), ("f", out), ("al", q), ("be", q), ("ga", q)):
                com.V.pop(nm, None)
                for mem in com.m.values():
                    mem.sh.pop(nm, None)

    # ------------------------------------------------------------ the refresh
    def refresh(self):
        n, k, t, E, mt = self.n, self.k, self.t, self.E, self.meter
        assert self.pending is None, "a handover is pending: no new refresh before it"
        e = self.epoch
        old = self.com
        new = Committee(e + 1, n, self.rng)
        for i in new.m:     # each new member certifies its per-refresh encryption key on BB
            mt.post(new.label, i, EB, "ek")
        for j in self.faults.get("silent", {}).get(e, {}):
            old.m[j].silent |= self.faults["silent"][e][j]
        for (d, key, val) in self.faults.get("cheat", {}).get(e, []):
            old.m[d].cheat[key] = val
        for j, mem in old.m.items():    # fresh per-refresh key pair (certified on BB)
            with mt.own(old.label, j):
                mem.dk = rand_scalar(mem.rng)
                mem.ek = gexp(mem.dk)
            mt.post(old.label, j, EB, "ek")
        self.preprocess(old, 3 * n)
        # online dealing round: key VSS, masks, coefficients, GJKR new tags, zero-sharings
        def spec(d):
            a, rho = old.m[d].key
            return ([(("key", d), a, rho, self.A[(e, d)])]
                    + [(("u", i), None, None, None) for i in range(1, n + 1)]
                    + [(("c", u), None, None, None) for u in range(1, k)]
                    + [(("z", i), None, None, None) for i in range(1, n + 2)]
                    + [(("zero", i), 0, 0, IDENTITY) for i in range(1, n + 1)])
        def on_layout(d):       # fixed by the protocol: key and zero constants are public
            return ([(("key", d), True)]
                    + [(("u", i), False) for i in range(1, n + 1)]
                    + [(("c", u), False) for u in range(1, k)]
                    + [(("z", i), False) for i in range(1, n + 2)]
                    + [(("zero", i), True) for i in range(1, n + 1)])
        def public_const(d):
            return lambda nm: self.A[(e, d)] if nm[0] == "key" else IDENTITY
        dealings, shares = self.run_dealings(old, old, spec, "ON", layout_fn=on_layout, force_fn=public_const)
        Qd = sorted(dealings)
        # GJKR phase 2 for the new tags: Feldman commitments of the tag sharings
        newtags = [(e + E, i) for i in range(1, n + 1)] + [("tau", e + 1)]   # + tau^C of the next period
        nz = self.nz
        zoff = 1 + n + (k - 1)
        for d in Qd:
            A_, _ = dealings[d].secret
            with mt.own(old.label, d):
                F = [[gexp(A_[zoff + i][c]) for c in range(t)] for i in range(nz)]
                if ("feld", "bad") in old.m[d].cheat:      # fault injection
                    F[0][1] = F[0][1] * G
                if ("feld", "short") in old.m[d].cheat:    # fault injection: malformed post
                    F.pop()
            dealings[d].F = F
            mt.post(old.label, d, nz * t * EB, "feldman")
        feld_malformed = set()
        with mt.public(old.label):
            for d in Qd:
                F = dealings[d].F
                if not (isinstance(F, list) and len(F) == nz
                        and all(isinstance(Fi, list) and len(Fi) == t and all(is_elem(x) for x in Fi) for Fi in F)):
                    feld_malformed.add(d)
                    dealings[d].F = [[IDENTITY] * t for _ in range(nz)]   # replaced below
        for d in Qd:
            if d in feld_malformed:   # treated like a failed Feldman check
                self.blame(old, d, "malformed:feld")
                self._gjkr_reconstruct(old, d, dealings, shares, zoff)
        with mt.public(old.label):
            for d in Qd:
                if d in feld_malformed:
                    continue
                coef = coeffs_from(digest_elems(f"feld|{d}", [c for F in dealings[d].F for c in F]), nz)
                dealings[d].Fagg = [multiexp([dealings[d].F[i][c] for i in range(nz)], coef) for c in range(t)]
                dealings[d].Fcoef = coef
        for d in Qd:
            if d in feld_malformed:
                continue
            for j, mem in old.m.items():
                with mt.own(old.label, j):
                    sv = [shares[(d, j)][zoff + i][0] for i in range(nz)]
                    ok = gexp(sum(map(mul, dealings[d].Fcoef, sv)) % P) == multiexp(dealings[d].Fagg, self.pw[j])
                    ok = HOOKS.get("feld", lambda s, d, j, sv, ok: ok)(self, d, j, sv, ok)
                if not ok:
                    # GJKR: the complainer publishes its shares of this dealer's tag sharings
                    # (valid against the Pedersen commitments); anyone checks them against the
                    # Feldman commitments. If one fails, the dealer is blamed and its tag secrets
                    # are reconstructed in public from t members' shares; its public
                    # contribution to Y is then g^{z}. Otherwise the complaint is rejected.
                    bv = [shares[(d, j)][zoff + i][1] for i in range(nz)]
                    mt.post(old.label, j, nz * 2 * SB, "complaint:feld")
                    self.meter.events.append(("complaint", "feld", d, j))
                    if not (isinstance(sv, list) and len(sv) == nz and all(is_scalar(x) for x in sv)
                            and isinstance(bv, list) and len(bv) == nz and all(is_scalar(x) for x in bv)):
                        self.blame(old, j, "malformed-complaint:feld")      # format rule
                        continue
                    with mt.public(old.label):
                        # the published shares must match the dealer's Pedersen commitments
                        pedersen_ok = all(ped(sv[i], bv[i]) == multiexp(dealings[d].C[zoff + i], self.pw[j])
                                          for i in range(nz))
                        failing = pedersen_ok and any(gexp(sv[i]) != multiexp(dealings[d].F[i], self.pw[j])
                                                      for i in range(nz))
                    if not pedersen_ok:     # the complainer published shares it never received
                        self.meter.events.append(("complaint-rejected", "feld", d, j))
                        self.blame(old, j, "false-complaint:feld")
                        continue
                    if not failing:
                        self.meter.events.append(("complaint-rejected", "feld", d, j))
                        continue
                    self.blame(old, d, "feld")
                    self._gjkr_reconstruct(old, d, dealings, shares, zoff)
                    break
        with mt.public(old.label):
            for i, tag in enumerate(newtags):
                acc = IDENTITY
                for d in Qd:
                    acc = acc * dealings[d].F[i][0]
                self.Y[tag] = acc
        for i, tag in enumerate(newtags):
            self.sum_dealt(old, dealings, shares, zoff + i, ("tag", tag), Qd)
        for i in range(1, n + 1):
            self.sum_dealt(old, dealings, shares, i, ("u", i), Qd)
            self.sum_dealt(old, dealings, shares, 1 + n + k - 1 + nz + i - 1, ("zero", i), Qd)
        for u in range(1, k):
            self.sum_dealt(old, dealings, shares, n + u, ("c", u), Qd)
        for d in Qd:   # each verified key sharing, as dealt
            with mt.public(old.label):
                old.V[("key", d)] = dealings[d].C[0]
            for j, mem in old.m.items():
                mem.sh[("key", d)] = shares[(d, j)][0]
        # step 1 (unscale) and the inversion products, one opening round
        pairs = [(("key", d), ("tag", (e, d)), ("fe", d), q) for q, d in enumerate(Qd)]
        pairs += [(("tag", (e + 1, i)), ("u", i), ("yu", i), n + i - 1) for i in range(1, n + 1)]
        self.beaver(old, pairs, "O1")
        v = self.open_values(old, [("yu", i) for i in range(1, n + 1)], "O2", exclude=self.R_e[e])
        for i in range(1, n + 1):
            self.lin(old, ("w", i), [(inv(v[i - 1]), ("u", i))])
        # step 2: [x] from k unscaled keys; [f_{e+1}(i')]
        Q = Qd[:k]
        lam = lagrange_at_zero(Q)
        self.lin(old, "x", [(l, ("fe", d)) for l, d in zip(lam, Q)])
        for i in range(1, n + 1):
            self.lin(old, ("fn", i), [(1, "x")] + [(pow(i, u, P), ("c", u)) for u in range(1, k)])
        # step 3: rescale, commitment, zero-sharing, private opening
        self.beaver(old, [(("fn", i), ("w", i), ("an", i), 2 * n + i - 1) for i in range(1, n + 1)], "O3")
        for i in range(1, n + 1):
            self.A[(e + 1, i)] = old.V[("an", i)][0]
            self.lin(old, ("ao", i), [(1, ("an", i)), (1, ("zero", i))])
        for j, mem in old.m.items():
            mem.po = {}
            if "PO" in mem.silent:      # fault injection: silent in the private-opening round
                continue
            with mt.own(old.label, j):
                cts = {}
                for i in range(1, n + 1):
                    sh = mem.sh[("ao", i)]
                    if ("po", i) in mem.cheat:                 # fault injection
                        sh = ((sh[0] + 1) % P, sh[1])
                    cts[i] = encrypt(new.m[i].ek, pack(sh), mem.rng, msg_context("open", old.label, "PO", j, i))
                    if ("po-drop", i) in mem.cheat:              # fault injection: message left out
                        del cts[i]
                    elif ("po-shape", i) in mem.cheat:           # fault injection: 2-field ciphertext
                        cts[i] = cts[i][:2]
            mt.post(old.label, j, sum(ct_bytes(c) if is_ct(c) else 0 for c in cts.values()), "private-open")
            mem.po = cts
        for i, nm in new.m.items():
            with mt.public(new.label):
                Vi = old.V[("ao", i)]
            with mt.own(new.label, i):
                pts = {}
                for j in old.m:
                    po = getattr(old.m[j], "po", None)
                    if not isinstance(po, dict) or i not in po:
                        continue                # no message from j: j is silent towards i
                    try:
                        v = unpack(decrypt(nm.dk, po[i], msg_context("open", old.label, "PO", j, i)))
                        if len(v) != 2 or not all(is_scalar(x) for x in v):
                            raise ValueError("malformed")
                        pts[j] = tuple(v)
                    except Exception:           # undecryptable or malformed: complain
                        pts[j] = (0, 0)
                HOOKS.get("po", lambda *a: None)(self, i, pts, Vi)
                js = sorted(pts)
                coef = [secrets.randbits(128) | 1 for _ in js]     # the recipient's own secret coefficients
                lhs = ped(sum(c * pts[j][0] for c, j in zip(coef, js)) % P, sum(c * pts[j][1] for c, j in zip(coef, js)) % P)
                ex = [sum(c * self.pw[j][cc] for c, j in zip(coef, js)) % P for cc in range(t)]
                badj = []
                if lhs != multiexp(Vi, ex):
                    badj = [j for j in js if ped(*pts[j]) != eval_commit(Vi, j)]
            for j in badj:
                # complaint rule: the sender publishes its share of the re-randomised sharing;
                # anyone checks it against the public commitments. A valid answer resolves the
                # complaint (the receiver uses it); an invalid answer blames the sender, and a
                # sender that does not answer is treated as silent (its share is not used).
                mt.post(new.label, i, 4, "complaint:po")
                ans = old.m[j].sh[("ao", i)]
                if ("po-answer", i) in old.m[j].cheat:     # fault injection
                    ans = ((ans[0] + 1) % P, ans[1])
                mt.post(old.label, j, 2 * SB, "answer:po")
                self.meter.events.append(("complaint", "po", j, i))
                with mt.public(new.label):
                    ok = is_share(ans) and ped(*ans) == eval_commit(Vi, j)
                if ok:
                    pts[j] = ans
                    self.meter.events.append(("complaint-resolved", "po", j, i))
                else:
                    self.blame(old, j, "po")
            with mt.own(new.label, i):
                use = [j for j in js if j not in badj or ped(*pts[j]) == eval_commit(Vi, j)][:t]
                l2 = lagrange_at_zero(use)
                a = sum(l * pts[j][0] for l, j in zip(l2, use)) % P
                rho = sum(l * pts[j][1] for l, j in zip(l2, use)) % P
                if ped(a, rho) != self.A[(e + 1, i)]:
                    # a batch check passed by chance: check every share and use valid ones only
                    use = [j for j in js if ped(*pts[j]) == eval_commit(Vi, j)][:t]
                    l2 = lagrange_at_zero(use)
                    a = sum(l * pts[j][0] for l, j in zip(l2, use)) % P
                    rho = sum(l * pts[j][1] for l, j in zip(l2, use)) % P
                    if ped(a, rho) != self.A[(e + 1, i)]:
                        raise RuntimeError("private opening: fewer than t valid shares")
                nm.key = (a, rho)
        # trapdoor: the escrows of period e-E expired at the end of period e-1; in the
        # first round of period e the committee in charge opens its part tau^C of that
        # period's trapdoor against its commitments
        jx = e - E
        if ("tag", ("tau", jx)) in old.V:
            self.tau_open[jx] = self.open_values(old, [("tag", ("tau", jx))], "TAU")[0]
        # step 4: proactive resharing of the tag layer of epochs e+1..e+E to C_{e+1},
        # together with tau^C of the periods whose trapdoor is not yet posted
        tags = [(ep, i) for ep in range(e + 1, e + E + 1) for i in range(1, n + 1)]
        tags += [("tau", j) for j in range(e - E + 1, e + 2) if ("tag", ("tau", j)) in old.V]
        tr_layout = [(("tag", tg), False) for tg in tags]      # fixed by the protocol
        def tspec(d):
            sp = [(("tag", tg), old.m[d].sh[("tag", tg)][0], old.m[d].sh[("tag", tg)][1], None) for tg in tags]
            return HOOKS.get("tr", lambda s, d, sp: sp)(self, d, sp)
        tdeal = {}
        for d, mem in old.m.items():
            if "TR" in mem.silent:
                continue
            dl = self.deal(old, d, new, tspec(d), "TR", tr_layout)
            # the constant-term commitments are posted; they must equal the old commitments
            # evaluated at d, which anyone checks in one batch
            tdeal[d] = dl
        for d, dl in sorted(tdeal.items()):
            with mt.public(new.label):
                wf = self.well_formed(new, dl)
            if not wf:
                self.blame(old, d, "malformed:TR")
                del tdeal[d]
                continue
            with mt.public(new.label):
                coef = dl.coef
                ok0 = multiexp([dl.C[s][0] for s in range(len(tags))], coef) == eval_commit(
                    [multiexp([old.V[("tag", tg)][c] for tg in tags], coef) for c in range(t)], d)
            if not ok0:   # the dealt values are not the dealer's tag-layer shares
                self.blame(old, d, "TR-const")
                del tdeal[d]
        self.late_pending = {}
        trec, disq = self.collect(old, new, tdeal, "TR")
        valid_d = sorted(d for d in tdeal if d not in disq)
        self.tr = {"tags": tags, "tdeal": tdeal, "trec": trec, "valid": valid_d, "old": old, "new": new}
        self._combine_tr()
        # step 5: confirmations. A member of C_{e+1} whose key matches A_{e+1,i'}
        # and whose tag-layer shares verified confirms on BB; the handover waits for
        # t_Z confirmations, and missing confirmations only postpone it, with no new
        # protocol message. Receivers that were offline in the complaint round and
        # come back complain late first (late_round).
        noconf = self.faults.get("noconfirm", {}).get(e, set())
        self.pending = (old, new, e)
        self.confirmed = set()
        back = self.faults.get("late_return", {}).get(e)
        if back is None:                     # by default they come back in the first late round
            back = set(self.late_pending)
        if back:
            self.late_complaints(sorted(back))
        self.confirm([j for j in new.m if j not in noconf])
        return new

    def _combine_tr(self):
        """Public: combine the resharing of the tag layer over the first t_Z verified
        dealers; every receiver computes its shares from the subshares it holds."""
        t, mt, tr = self.t, self.meter, self.tr
        old, new, tags, tdeal, trec = tr["old"], tr["new"], tr["tags"], tr["tdeal"], tr["trec"]
        if len(tr["valid"]) < t:
            raise RuntimeError("tag-layer resharing needs t valid dealers (honest participation fails)")
        Pt = tr["valid"][:t]
        tr["Pt"] = Pt
        lam = lagrange_at_zero(Pt)
        for s, tg in enumerate(tags):
            with mt.public(new.label):
                new.V[("tag", tg)] = [old.V[("tag", tg)][0]] + [
                    multiexp([tdeal[d].C[s][c] for d in Pt], lam) for c in range(1, t)]
            for j, mem in new.m.items():
                with mt.own(new.label, j):
                    mem.sh[("tag", tg)] = (sum(l * trec[(d, j)][s][0] for l, d in zip(lam, Pt)) % P,
                                           sum(l * trec[(d, j)][s][1] for l, d in zip(lam, Pt)) % P)

    def late_complaints(self, members):
        """Late-complaint round before the handover: each returning member of C_{e+1}
        that was offline in the complaint round of the tag-layer resharing complains
        about its bad shares; the dealer answers in the next round as usual. If a
        dealing is discarded, the combined set (the first t_Z verified dealers not
        discarded) is determined again in public and every receiver recomputes its
        shares from the subshares it holds. Confirmations stay valid. Nothing is run
        again."""
        if self.pending is None or self.tr is None:
            return
        old, new, e = self.pending
        tr = self.tr
        discarded = set()
        for j in members:
            for d, bad in sorted(self.late_pending.pop(j, {}).items()):
                dl = tr["tdeal"][d]
                for idx in bad:
                    self.meter.post(new.label, j, 4, "complaint:TR-late")
                    self.meter.events.append(("complaint", "TR-late", d, j, dl.names[idx]))
                    if old.m[d].cheat.get(("late-answer", "TR")) == "silent":
                        self.meter.events.append(("late-unanswered", "TR", d, j))
                        discarded.add(d)
                        break
                    ans = self.answer_complaint(old, d, new, j, dl, idx, "TR-late")
                    if ans is None:
                        discarded.add(d)
                        break
                    tr["trec"][(d, j)][idx] = ans
        if discarded:
            tr["valid"] = [d for d in tr["valid"] if d not in discarded]
            self.meter.events.append(("dealer-set-redetermined", "TR", sorted(discarded)))
            self._combine_tr()
            # a confirmation states that all subshares of every verified dealer verified,
            # so it stays valid for the smaller dealer set

    def tr_ok(self, j):
        """Receiver j's check of its tag-layer subshares: no unresolved bad subshare
        from any verified dealer, so its confirmation holds for every dealer set."""
        return self.tr is None or not (set(self.late_pending.get(j, {})) & set(self.tr.get("valid", ())))

    def confirm(self, members):
        """Post the confirmations of `members`; hand over once t_Z are posted.
        Returns True when the handover has happened."""
        if self.pending is None:
            return True
        old, new, e = self.pending
        for j in members:
            mem = new.m[j]
            if (j in self.confirmed or mem.key is None or ped(*mem.key) != self.A[(e + 1, j)]
                    or not self.tr_ok(j)):
                continue
            self.meter.post(new.label, j, EB + SB, "confirm")      # signature under the role key
            self.confirmed.add(j)
        if len(self.confirmed) < self.t:
            return False
        # erasure at the handover time: old committee's state and every
        # decryption key used for this refresh
        for mem in old.m.values():
            mem.sh.clear()
            mem.key = None
            mem.dk = None
        for mem in new.m.values():
            mem.dk = None
        self.epoch = e + 1
        self.com = new
        self.pending = None
        self.tr = None
        self.late_pending = {}
        return True

    # ------------------------------------------------------------ checks (harness only)
    def check_epoch(self, old_keys=None):
        """Escrow for the current window, decrypt with k keys and sk_R; key
        commitments; every tag of the window reconstructs to its public Y;
        after a refresh, no member of the new committee holds a share of an
        expired tag."""
        e, n, k, t, rng = self.epoch, self.n, self.k, self.t, self.rng
        com = self.com
        r, r2 = rand_scalar(rng), rand_scalar(rng)
        pkP = G ** rand_scalar(rng)
        window = [(ep, i) for ep in range(e, e + self.E) for i in range(1, n + 1)]
        comps = {tg: self.Y[tg] ** r for tg in window if tg[0] == e}
        CM = pkP * (self.X ** r) * (self.pk_R ** r2)
        ids = sorted(com.m)[:k]
        ds = [comps[(e, i)] ** com.m[i].key[0] for i in ids]
        Xr = multiexp(ds, lagrange_at_zero(ids))
        ok_dec = CM / (Xr * ((G ** r2) ** self.sk_R)) == pkP
        ok_A = all(ped(*com.m[i].key) == self.A[(e, i)] for i in com.m)
        ok_tags = True
        for tg in window:          # every tag of the window
            ids = sorted(com.m)[:t]
            y = sum(l * com.m[j].sh[("tag", tg)][0] for l, j in zip(lagrange_at_zero(ids), ids)) % P
            ok_tags &= G ** y == self.Y[tg]
        # committee part of the trapdoor: every live tau^C reconstructs to its public
        # T^C, and every opened tau^C matches it
        ok_tau = True
        for j in range(e - self.E + 1, e + 1):
            if j < 1 or j in self.tau_open:
                continue
            ids = sorted(com.m)[:t]
            v = sum(l * com.m[h].sh[("tag", ("tau", j))][0] for l, h in zip(lagrange_at_zero(ids), ids)) % P
            ok_tau &= G ** v == self.Y[("tau", j)]
        ok_tau &= all(G ** v == self.Y[("tau", j)] for j, v in self.tau_open.items())
        out = {"decrypts": ok_dec, "key_commitments": ok_A, "tag_layer": ok_tags, "trapdoor_part": ok_tau}
        if old_keys is not None:
            out["expired_tags_absent"] = all(("tag", (e - 1, i)) not in m.sh
                                             for m in com.m.values() for i in range(1, n + 1))
        return out


def run_refresh_experiment(n, k, t, E, rng, refreshes=1, faults=None):
    """Bootstrap epoch 1, run `refreshes` real refreshes, return measurements
    of the last one (per-member CPU and traffic for C_e and C_{e+1})."""
    run = RefreshRun(n, k, t, E, rng, faults=faults)
    run.bootstrap()
    checks = [run.check_epoch()]
    last = None
    for _ in range(refreshes):
        run.meter = Meter()
        old_keys = {i: m.key[0] for i, m in run.com.m.items() if m.key is not None}
        w0 = time.perf_counter()
        old_label = run.epoch
        run.refresh()
        wall = time.perf_counter() - w0
        checks.append(run.check_epoch(old_keys))
        last = (run.meter, old_label, wall)
    mt, ol, wall = last
    nl = ol + 1
    own_old = [mt.cpu[(ol, j)] for j in range(1, n + 1)]
    own_new = [mt.cpu[(nl, j)] for j in range(1, n + 1)]
    bytes_old = [mt.bytes[(ol, j)] for j in range(1, n + 1)]
    bytes_new = [mt.bytes[(nl, j)] for j in range(1, n + 1)]
    return {
        "n": n, "k": k, "t_z": t, "E": E, "refreshes": refreshes,
        "checks": checks,
        "all_checks_pass": all(all(c.values()) for c in checks),
        "wall_s_last_refresh": wall,
        "old_member_cpu_s_own_mean": sum(own_old) / n, "old_member_cpu_s_own_max": max(own_old),
        "old_member_cpu_s_public": mt.pub[ol],
        "old_member_cpu_s_total_mean": sum(own_old) / n + mt.pub[ol],
        "new_member_cpu_s_own_mean": sum(own_new) / n,
        "new_member_cpu_s_public": mt.pub[nl],
        "new_member_cpu_s_total_mean": sum(own_new) / n + mt.pub[nl],
        "old_member_bytes_mean": sum(bytes_old) / n, "old_member_bytes_max": max(bytes_old),
        "new_member_bytes_mean": sum(bytes_new) / n,
        "bytes_by_kind": dict(mt.kind),
        "events": [list(map(str, ev)) for ev in mt.events],
        "blamed": sorted(str(b) for b in run.blamed.get(ol, set())),
        "R_e": sorted(run.R_e.get(ol, set())),
        "tau_opened": sorted(run.tau_open),
    }


FAULT_PLAN = {
    # Faults injected into the refresh C_1 -> C_2 (n = 9, t_Z = 5). Format:
    # "cheat": {epoch: [(member, key, value)]}, "silent": {epoch: {member: rounds}}.
    "cheat": {1: [
        (2, ("P1", 3), [0, 1]),           # P1: two wrong shares to member 3; answered correctly
        (4, ("P1", 5), [0]),              # P1: wrong share to member 5 ...
        (4, ("answer", "P1"), "invalid"),  # ... answered with an invalid share: dealer 4 blamed, dealing discarded
        (3, ("P2", "wrong-product"), True),  # P2: shares a wrong product; its proof fails: blamed, goes to P3
        (5, ("P2", 2), [0]),              # P2: wrong share to member 2; answered correctly
        (6, ("P3", "invalid"), True),     # P3: publishes an invalid subshare: blamed, its summands go to P4
        (9, ("ON", 1), [0, 1]),           # online round: two wrong shares (key and mask) to member 1; answered
        (2, ("feld", "bad"), True),       # wrong Feldman commitment: complaint, blamed, tag secrets reconstructed
        (1, ("open", "O2"), [(0, 1)]),    # wrong share in opening round O2: blamed, opening uses others
        (6, ("garble", "P1", 2), True),   # P1: undecryptable ciphertext to member 2; complaints answered
        (8, ("po", 4), True),             # wrong private-opening share to new member 4; answered correctly
        (9, ("po", 5), True),             # wrong private-opening share to new member 5 ...
        (9, ("po-answer", 5), True),      # ... answered with an invalid share: blamed
        (5, ("TR", 6), [0]),              # tag-layer resharing: wrong share to new member 6; answered
        (1, ("TR", 7), [0]),              # tag-layer resharing: wrong share to new member 7, offline in the
        (1, ("late-answer", "TR"), "silent"),  # complaint round; its late complaint is not answered: dealing
    ]},                                   # discarded, dealer set determined again, no rerun
    "silent": {1: {
        7: {"P2", "P3"},                  # silent in P2 (goes to P3) and in P3 as a dealer (goes to P4)
        8: {"O1", "O3"},                  # silent in the opening rounds O1 and O3
        3: {"PO"},                        # silent in the private opening
    }},
    "offline_compl": {(1, "TR"): {7}},    # new member 7 offline in the complaint round of the resharing
}


def run_fault_demo(n, k, t, E, rng):
    """One refresh with every fault of FAULT_PLAN (needs n >= 9)."""
    assert n >= 9
    r = run_refresh_experiment(n, k, t, E, rng, refreshes=1, faults=FAULT_PLAN)
    kinds = sorted({ev[0] for ev in r["events"]})
    return {"n": n, "k": k, "t_z": t, "E": E, "all_checks_pass": r["all_checks_pass"],
            "event_kinds": kinds, "blamed": r["blamed"], "R_e": r["R_e"],
            "complaints": sum(1 for ev in r["events"] if ev[0] == "complaint"),
            "complaints_resolved": sum(1 for ev in r["events"] if ev[0] == "complaint-resolved"),
            "complaints_by_round": dict(Counter(ev[1] for ev in r["events"] if ev[0] == "complaint")),
            "blame_reasons": sorted({ev[1] for ev in r["events"] if ev[0] == "blame"}),
            "p3_members": sorted(int(ev[1]) for ev in r["events"] if ev[0] == "P3"),
            "p4_dealers": sorted(int(ev[1]) for ev in r["events"] if ev[0] == "P4"),
            "late_complaints": sum(1 for ev in r["events"] if ev[0] == "complaint" and ev[1] == "TR-late"),
            "dealer_set_redetermined": sum(1 for ev in r["events"] if ev[0] == "dealer-set-redetermined"),
            "injected": [f"{m}:{key}" for (m, key, _) in FAULT_PLAN["cheat"][1]]
                        + [f"{m}:silent:{sorted(r_)}" for m, r_ in FAULT_PLAN["silent"][1].items()]
                        + [f"{m}:offline:{rnd}" for (_, rnd), ms in FAULT_PLAN["offline_compl"].items() for m in sorted(ms)]}
