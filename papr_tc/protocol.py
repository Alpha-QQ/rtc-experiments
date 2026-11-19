"""Functional prototype of the epoch-based, publicly traceable committee.

Every (member, epoch) pair owns its own *letter* (the identity code: one
position, one letter per key), so a ciphertext has one component per letter
of the era (n * E components).

Real group operations: escrow (encryption + batched correctness proof),
partial decryption (+ Sigma proof against a Pedersen commitment), combine,
black-box public tracing, and the decoders used to test tracing.

Simulated: the committee MPC (DKG, GRR multiplication, resharing of the
letter-secret layer L). It is modelled as an ideal functionality that holds
the shared secrets and returns exactly the outputs the real protocol gives;
its communication and computation are accounted analytically in costs.py.
"""
import math
import random

from .group import G, H, IDENTITY, ORDER, inv, rand_scalar, hash_to_scalar, multiexp
from .shamir import poly_eval, random_poly, lagrange_at_zero


class Params:
    def __init__(self, n, k, t_z, epochs):
        assert 1 <= k <= t_z and n >= 2 * t_z - 1, "need k <= t_Z and n >= 2 t_Z - 1"
        self.n, self.k, self.t_z, self.epochs = n, k, t_z, epochs


class IdealMPC:
    """Holds x and the letter-secret layer L = {y_letter}; counts operations."""

    def __init__(self):
        self.x = None
        self.y = {}
        self.ops = {"mul": 0, "inv": 0, "vss": 0, "open": 0, "L_reshare": 0}

    def mul(self, a, b):
        self.ops["mul"] += 1
        return a * b % ORDER

    def invert(self, a):
        self.ops["inv"] += 1
        self.ops["mul"] += 1
        self.ops["open"] += 1
        return inv(a)


class Era:
    def __init__(self, params: Params, seed: int = 1):
        self.p = params
        self.rng = random.Random(seed)
        self.mpc = IdealMPC()
        self.letters = [(e, i) for e in range(1, params.epochs + 1) for i in range(1, params.n + 1)]
        self.sk_R = rand_scalar(self.rng)
        self.pk_R = G ** self.sk_R
        self.mpc.x = rand_scalar(self.rng)
        self.X = G ** self.mpc.x
        self.Y = {}
        for lt in self.letters:
            y = rand_scalar(self.rng)
            self.mpc.y[lt] = y
            self.Y[lt] = G ** y
        self.keys = {}      # (e, i) -> (a, rho)
        self.commit = {}    # (e, i) -> Pedersen commitment g^a h^rho (public)
        self.poly = {}      # e -> coefficients (inside the ideal functionality)
        self.epoch = 0

    # ------------------------------------------------------------------ keys
    def _issue_epoch(self, e):
        self.poly[e] = random_poly(self.mpc.x, self.p.k - 1, self.rng)
        for i in range(1, self.p.n + 1):
            s = poly_eval(self.poly[e], i)
            a = self.mpc.mul(s, self.mpc.invert(self.mpc.y[(e, i)]))
            rho = rand_scalar(self.rng)
            self.keys[(e, i)] = (a, rho)
            self.commit[(e, i)] = (G ** a) * (H ** rho)

    def setup(self):
        self.epoch = 1
        self._issue_epoch(1)

    def refresh(self, excluded=()):
        """C_e -> C_{e+1}. Old keys are unscaled inside the MPC ([s] = [a][y]),
        reshared to a fresh polynomial and rescaled with the new letters' z.
        Letter secrets of epoch e are erased afterwards. `excluded` members
        (revoked or blamed) receive nothing in epoch e+1."""
        e = self.epoch
        assert e < self.p.epochs, "era exhausted: run a new setup"
        for i in range(1, self.p.n + 1):
            self.mpc.ops["vss"] += 1
            self.mpc.mul(self.keys[(e, i)][0], self.mpc.y[(e, i)])
        self.mpc.ops["L_reshare"] += sum(1 for lt in self.mpc.y if lt[0] > e)
        self._issue_epoch(e + 1)
        for i in excluded:
            del self.keys[(e + 1, i)]
        for lt in [lt for lt in self.mpc.y if lt[0] == e]:
            del self.mpc.y[lt]
        self.epoch = e + 1

    # ---------------------------------------------------------------- escrow
    def window(self, created):
        """Letters an escrow created in epoch `created` carries: only epochs
        >= created, so keys of earlier epochs have no component to work on."""
        return [lt for lt in self.letters if lt[0] >= created]

    def escrow(self, pk_P, r=None, r2=None, prove=True, created=None):
        r = rand_scalar(self.rng) if r is None else r
        r2 = rand_scalar(self.rng) if r2 is None else r2
        created = self.epoch if created is None else created
        comps = {lt: self.Y[lt] ** r for lt in self.window(created)}
        C_R = G ** r2
        C_0 = G ** r                         # fixes r before the batching coefficients are drawn
        K = (self.X ** r) * (self.pk_R ** r2)
        ct = {"c": comps, "C_0": C_0, "C_R": C_R, "C_M": pk_P * K, "created": created}
        if prove:
            ct["proof"] = self._prove_escrow(ct, r, r2)
        return ct, K

    def _batch(self, ct):
        lts = sorted(ct["c"])
        # beta_l = H(ct, l): one digest over the whole ciphertext (all components, C_0,
        # C_R, C_M), then one short hash per tag, so a component cannot be changed
        # after the coefficients are fixed.
        digest = hash_to_scalar("batch-ct", ct["C_0"], ct["C_R"], ct["C_M"], *[ct["c"][lt] for lt in lts])
        coef = [hash_to_scalar("batch", digest, lt[0], lt[1]) for lt in lts]
        C = multiexp([ct["c"][lt] for lt in lts], coef)
        B = multiexp([self.Y[lt] for lt in lts], coef)
        return C, B

    def _prove_escrow(self, ct, r, r2):
        C, B = self._batch(ct)
        w1, w2 = rand_scalar(self.rng), rand_scalar(self.rng)
        T1, T2, T3 = B ** w1, G ** w2, G ** w1
        ch = hash_to_scalar("escrow", C, B, ct["C_0"], ct["C_R"], ct["C_M"], T1, T2, T3)
        return (ch, (w1 + ch * r) % ORDER, (w2 + ch * r2) % ORDER)

    def verify_escrow(self, ct) -> bool:
        C, B = self._batch(ct)
        if B == IDENTITY or ct["C_R"] == IDENTITY or ct["C_0"] == IDENTITY:
            return False                     # degenerate statements are rejected
        ch, z1, z2 = ct["proof"]
        T1 = (B ** z1) / (C ** ch)
        T2 = (G ** z2) / (ct["C_R"] ** ch)
        T3 = (G ** z1) / (ct["C_0"] ** ch)
        return ch == hash_to_scalar("escrow", C, B, ct["C_0"], ct["C_R"], ct["C_M"], T1, T2, T3)

    # ------------------------------------------------------------ decryption
    def part_dec(self, e, i, ct):
        a, rho = self.keys[(e, i)]
        c = ct["c"][(e, i)]
        d = c ** a
        w1, w2 = rand_scalar(self.rng), rand_scalar(self.rng)
        T1, T2 = (G ** w1) * (H ** w2), c ** w1
        A = self.commit[(e, i)]
        ch = hash_to_scalar("pdec", A, c, d, T1, T2)
        return d, (ch, (w1 + ch * a) % ORDER, (w2 + ch * rho) % ORDER)

    def verify_part(self, e, i, ct, d, proof) -> bool:
        c = ct["c"][(e, i)]
        A = self.commit[(e, i)]
        ch, z1, z2 = proof
        T1 = ((G ** z1) * (H ** z2)) / (A ** ch)
        T2 = (c ** z1) / (d ** ch)
        return ch == hash_to_scalar("pdec", A, c, d, T1, T2)

    def part_dec_R(self, ct):
        return ct["C_R"] ** self.sk_R

    def combine(self, ct, shares: dict, d_R):
        ids = sorted(shares)[: self.p.k]
        Xr = multiexp([shares[i] for i in ids], lagrange_at_zero(ids))
        return ct["C_M"] / (Xr * d_R)


# ======================================================================
# Decoders (adversarial boxes)
# ======================================================================
class CoalitionDecoder:
    """Stateless box from the keys of coalition S_by_epoch plus sk_R. Its only
    input is the queried ciphertext: all its coins are derived from a hash of
    that input and a seed fixed when the box is built, so rerunning it on the
    same query gives the same answer. Each call picks an epoch (mixing allowed)
    and a k-subset of that epoch's coalition; with probability 1 - eps (over
    fresh ciphertexts) it answers with garbage."""

    def __init__(self, era: Era, S_by_epoch: dict, rng, eps=1.0):
        # everything the box needs is copied in now: it never reads the Era again
        self.S = {e: frozenset(v) for e, v in S_by_epoch.items()}
        self.eps, self.k, self.sk_R = eps, era.p.k, era.sk_R
        self.keys = {(e, i): era.keys[(e, i)][0] for e in self.S for i in self.S[e]}
        self.seed = rng.getrandbits(128)

    def _coins(self, ct):
        parts = [self.seed, ct["C_0"], ct["C_R"]]
        for lt in sorted(ct["c"]):
            parts += [lt[0], lt[1], ct["c"][lt]]
        return random.Random(hash_to_scalar("CoalitionDecoder", *parts))

    def __call__(self, ct):
        rng = self._coins(ct)
        if rng.random() > self.eps:
            return G ** rand_scalar(rng)
        usable = [e for e in sorted(self.S) if all((e, i) in ct["c"] for i in self.S[e])]
        if not usable:  # no component for any of its keys: cannot decrypt
            return G ** rand_scalar(rng)
        e = rng.choice(usable)
        sub = sorted(rng.sample(sorted(self.S[e]), self.k))
        ds = [ct["c"][(e, i)] ** self.keys[(e, i)] for i in sub]
        return multiexp(ds, lagrange_at_zero(sub)) * (ct["C_R"] ** self.sk_R)


class FramingDecoder:
    """Proposition 2: >= t_Z members of epoch e open the letter secrets of their
    epoch (possible only with >= t_Z of them), unscale k keys to recover x,
    and mint a key for the public letter of an honest member u of epoch e+1."""

    def __init__(self, era: Era, e: int, S: list, victim: int):
        assert len(S) >= era.p.t_z
        self.victim, self.sk_R = (e + 1, victim), era.sk_R  # no reference to the Era is kept
        sub = sorted(S)[: era.p.k]
        plain = [era.keys[(e, i)][0] * era.mpc.y[(e, i)] % ORDER for i in sub]
        x = sum(l * s for l, s in zip(lagrange_at_zero(sub), plain)) % ORDER
        self.key = x * inv(era.mpc.y[self.victim]) % ORDER

    def __call__(self, ct):
        if self.victim not in ct["c"]:  # deterministic answer: no outside coins
            return IDENTITY
        return (ct["c"][self.victim] ** self.key) * (ct["C_R"] ** self.sk_R)


# ======================================================================
# Public black-box tracing
# ======================================================================
def hoeffding_trials(precision: float, tests: int, delta_log2: float) -> int:
    return math.ceil((math.log(2 * tests) - delta_log2 * math.log(2)) / (2 * precision ** 2))


def trace(era: Era, decoder, eps: float, rng, delta_log2=-40, max_traitors=None, cap_trials=None):
    """Fast sound tracer (Section V-H of the paper).
    The tracer first picks the creation epoch whose escrow format the decoder
    accepts (escrows carry only letters of epochs >= their creation epoch).
    It accuses letter l only after verifying, with precision gamma/8, that
    randomising c_l alone lowers the success rate by >= gamma/2 (gamma=eps/4).
    delta_log2 is the FINAL framing budget; the per-estimate error is reduced
    by the factor (1 + 4L/gamma) of Theorem G4.
    Returns (accused set of (member, epoch), decoder calls, info)."""
    gamma = eps / 4
    calls = 0
    fixed = []  # accused letters: always randomised from now on
    state = {"created": era.epoch, "cand": []}

    def est(prefix_len, T):
        nonlocal calls
        rand_set = set(fixed) | set(state["cand"][:prefix_len])
        ok = 0
        for _ in range(T):
            ct, K = era.escrow(G, prove=False, created=state["created"])  # tracer needs no proof
            for lt in rand_set:
                ct["c"][lt] = G ** rand_scalar(rng)
            calls += 1
            # the decoder sees only the components, C_0 and C_R (no C_M, no proof)
            ok += decoder({"c": ct["c"], "C_0": ct["C_0"], "C_R": ct["C_R"]}) == K
        return ok / T

    L_max = len(era.window(1))
    est_delta_log2 = delta_log2 - math.log2(1 + 4 * L_max / gamma)
    tests = (3 + math.ceil(math.log2(L_max))) * L_max + era.epoch + 1  # per accusation: p0, binary search, 2 checks; final p0; epoch search
    T1 = hoeffding_trials(eps / 16, tests, est_delta_log2)
    T2 = hoeffding_trials(gamma / 8, tests, est_delta_log2)
    if cap_trials:  # prototype runs only (documented in results.json)
        T1, T2 = min(T1, cap_trials), min(T2, cap_trials)

    # choose the escrow format (creation epoch) on which the decoder works best
    best = (-1.0, era.epoch)
    for created in range(1, era.epoch + 1):
        state["created"] = created
        p = est(0, T1)
        if p > best[0]:
            best = (p, created)
    state["created"] = best[1]
    order = era.window(best[1])
    rng.shuffle(order)  # public coins drawn after the decoder is fixed

    accused = set()
    while max_traitors is None or len(accused) < max_traitors:
        state["cand"] = cand = [lt for lt in order if lt not in fixed]
        p0 = est(0, T1)
        if p0 < 3 * eps / 8:
            break
        lo, hi = 0, len(cand)  # est(lo) >= p0/2 > est(hi) (est(len)=~0)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if est(mid, T1) >= p0 / 2:
                lo = mid
            else:
                hi = mid
        if est(lo, T2) - est(hi, T2) >= gamma / 2:
            lt = cand[hi - 1]
            fixed.append(lt)
            accused.add((lt[1], lt[0]))  # (member, epoch)
        else:
            break  # no verifiable jump: stop without accusing
    return accused, calls, {"T1": T1, "T2": T2, "format_epoch": best[1]}
