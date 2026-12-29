"""Attack regression tests for the distributed refresh (small committee, n = 9).

Each test lets one corrupted member (or two colluding ones) deviate through a
test hook of refresh_run.HOOKS and checks the outcome: the refresh completes,
the new keys decrypt and match their commitments, and exactly the expected
members are blamed (an honest member is never blamed).
"""
import hashlib
import random

from . import refresh_run as rr
from .group import inv, IDENTITY, multiexp, rand_scalar, G

P = rr.P


def _mp_forgery(self, com, p2, Acom, Bcom, lab, M):
    """Member 1 alters the first repetition of its proof so that it passes the batch
    check for the coefficients it can predict before the round ends (E3-A1); the
    altered responses also break that repetition's Fischlin hash."""
    i, q = 1, 0
    h = hashlib.sha256(b"mp-batch")
    for ii in sorted(p2):
        for (C0, Ts, cs, zs) in p2[ii][1]:
            h.update(C0.to_bytes() + b"".join(T1.to_bytes() + T2.to_bytes() for T1, T2 in Ts)
                     + b"".join(c.to_bytes(2, "big") for c in cs) + b"".join(rr.pack(z) for z in zs))
    cf = rr.coeffs_from(h.digest(), 2 * rr.R_F * M * len(p2))
    r1, r2 = cf[0], cf[1]
    al, alb = com.m[i].sh[("al", q)]
    C0, Ts, cs, zs = p2[i][1][q]
    c = cs[0]
    z1, z2, z3 = zs[0]
    D = r2 * c * inv((r1 + r2 * al) % P) % P
    e = (-r2 * alb * D * inv(r1)) % P
    zs = [((z1 + D) % P, (z2 + e) % P, z3)] + list(zs[1:])
    p2[i][1][q] = (C0, Ts, cs, zs)


def _cancel_open(rnd_target, who):
    """Member `who` posts two opened shares whose errors cancel for the
    coefficients it predicts (E3-A2)."""
    def h(self, com, names, rnd, posts):
        if rnd != rnd_target or who not in posts:
            return
        hh = hashlib.sha256(rr.digest_elems(f"open|{rnd}", [com.V[nm][0] for nm in names]))
        for j in sorted(posts):
            hh.update(j.to_bytes(4, "big") + rr.pack(x for pr in posts[j] for x in pr))
        c = rr.coeffs_from(hh.digest(), len(names))
        s0, b0 = posts[who][0]
        s1, b1 = posts[who][1]
        posts[who][0] = ((s0 + 1) % P, b0)
        posts[who][1] = ((s1 - c[0] * inv(c[1])) % P, b1)
    return h


def _po_cancel(self, i, pts, Vi):
    """Senders 2 and 3 send new member 4 shares with cancelling errors."""
    if i == 4:
        pts[2] = ((pts[2][0] + 5) % P, pts[2][1])
        pts[3] = ((pts[3][0] - 3) % P, pts[3][1])


def _po_false_complaint(self, i, pts, Vi):
    """New member 4 claims that honest sender 2 sent a wrong share."""
    if i == 4:
        pts[2] = ((pts[2][0] + 1) % P, pts[2][1])


def _feld_false(doctor):
    def h(self, d, j, sv, ok):
        if d == 3 and j == 5:
            if doctor:
                sv[0] = (sv[0] + 1) % P
            return False
        return ok
    return h


def _garble(self, rnd, d, j, c):
    if rnd == "P1" and d == 2 and j == 3:
        R, ct, tag = c
        return (R, bytes([ct[0] ^ 1]) + ct[1:], tag)
    return c


def _grind(self, rnd, d, j, vals, C):
    """Dealer 2 tries cancelling errors for coefficients predicted from its
    commitments alone (the real ones also hash the ciphertexts)."""
    if rnd == "ON" and d == 2 and j == 3:
        c = rr.coeffs_from(rr.digest_elems(f"{rnd}|1|{d}", [x for Ci in C for x in Ci]), 3)
        vals[2] = (vals[2] + c[2]) % P
        vals[4] = (vals[4] - c[1]) % P
    return vals


def _false_p1(self, rnd, d, j, bad):
    return [0] if (rnd == "P1" and d == 6 and j == 7) else bad


def _tr_wrong(self, d, sp):
    if d == 4:
        nm, s, b, c0 = sp[0]
        sp[0] = (nm, (s + 1) % P, b, c0)
    return sp


def _proof_for_other_commitment(self, com, p2, Acom, Bcom, lab, M):
    """Member 1 deals a wrong product but posts an honest proof for a fresh
    commitment to the true product."""
    i, q = 1, 0
    al, alb = com.m[i].sh[("al", q)]
    be, beb = com.m[i].sh[("be", q)]
    tau = rand_scalar(random.Random(99))
    C0 = rr.ped(al * be % P, tau)
    w = (tau - be * alb) % P
    p2[i][1][q] = rr.mp_prove(lab, Acom[(i, q)], Bcom[(i, q)], C0, be, beb, w, random.Random(98))


def _po_predict(self, i, pts, Vi):
    """Senders 2 and 3 guess receiver 4's coefficients from the harness's
    seeded generator and choose cancelling errors."""
    if i != 4:
        return
    cl = random.Random()
    cl.setstate(self.rng.getstate())
    js = sorted(pts)
    c = dict(zip(js, [cl.getrandbits(128) | 1 for _ in js]))
    pts[2] = ((pts[2][0] + c[3]) % P, pts[2][1])
    pts[3] = ((pts[3][0] - c[2]) % P, pts[3][1])


def _shift_unposted_const(which):
    """Online dealer 2 shifts the secret of an unposted constant term (its key,
    or a sharing of (0,0)) and claims a matching constant-term commitment."""
    def h(self, rnd, d, j, vals, C):
        if rnd != "ON" or d != 2:
            return vals
        idx = 0 if which == "key" else 1 + self.n + (self.k - 1) + self.n
        C[idx][0] = C[idx][0] * G
        vals[2 * idx] = (vals[2 * idx] + 1) % P
        return vals
    return h


def _short_proofs(self, com, p2, Acom, Bcom, lab, M):
    p2[1] = (p2[1][0], p2[1][1][:-1])


def _short_commitment(rnd_target, drop_vector):
    def h(self, rnd, d, j, vals, C):
        if rnd == rnd_target and d == 2 and not getattr(self, "_short_done", False):
            self._short_done = True
            if drop_vector:
                C.pop()
            else:
                C[3].pop()
        return vals
    return h


def _drop_vector(rnd_target):
    def h(self, rnd, d, j, vals, C):
        if rnd == rnd_target and d == 2 and not getattr(self, "_drop_done", False):
            self._drop_done = True
            C.pop()
        return vals
    return h


def _bad_ct_shape(self, rnd, d, j, c):
    return c[:2] if (rnd == "ON" and d == 2 and j == 3) else c


def _bad_proof_entry(self, com, p2, Acom, Bcom, lab, M):
    pr = list(p2[1][1])
    C0, Ts, cs, zs = pr[0]
    pr[0] = (C0, Ts, cs, [z[:2] for z in zs])      # responses with two fields
    p2[1] = (p2[1][0], pr)


def _bad_open_entry(kind):
    def h(self, com, names, rnd, posts):
        if rnd == "O1" and 9 in posts:
            if kind == "shape":
                posts[9][0] = (posts[9][0][0],)
            elif kind == "type":
                posts[9][0] = ("1", posts[9][0][1])
            else:
                posts[9][0] = (posts[9][0][0] + P, posts[9][0][1])
    return h


def _bad_complaint_index(val):
    def h(self, rnd, d, j, bad):
        return [val] if (rnd == "P1" and d == 6 and j == 7) else bad
    return h


def _feld_malformed(self, d, j, sv, ok):
    if d == 3 and j == 5:
        sv.pop()
        return False
    return ok


def _tr_count(delta):
    def h(self, d, sp):
        if d == 4:
            return sp[:-1] if delta < 0 else sp + [sp[0]]
        return sp
    return h


def _dealer_specs(rnd_target, kind):
    """Dealer 2 changes what it deals in round rnd_target; the layout stays the protocol's."""
    def h(self, rnd, d, specs):
        if rnd != rnd_target or d != 2:
            return specs
        if kind == "drop":
            return specs[:-1]
        if kind == "extra":
            return specs + [specs[0]]
        if kind == "key_unforced":       # deals a fresh key and posts its own constant term
            return [(specs[0][0], None, None, None)] + specs[1:]
        if kind == "zero_unforced":      # deals a sharing of (1, 0) as a "zero" sharing
            i = next(x for x, sp in enumerate(specs) if sp[0][0] == "zero")
            return specs[:i] + [(specs[i][0], 1, 0, None)] + specs[i + 1:]
        if kind == "relabel":            # names its key sharing as another dealer's
            return [(("key", 3),) + tuple(specs[0][1:])] + specs[1:]
        return specs
    return h


def _complaint_repeated(self, rnd, d, j, bad):
    return [0] * 500 if (rnd == "P1" and d == 6 and j == 7) else bad


def _complaint_not_list(self, rnd, d, j, bad):
    return 0 if (rnd == "P1" and d == 6 and j == 7) else bad


def _short_open(self, com, names, rnd, posts):
    if rnd == "O2" and 9 in posts:
        posts[9] = posts[9][:-1]


def _copy_dealing(relabel=False):
    """Dealer 2 reposts dealer 1's P1 commitments and ciphertexts word for word
    (round 1 review). The ciphertexts are bound to sender, round and recipient,
    so they do not decrypt in dealer 2's post; the honest receivers complain and
    dealer 2 cannot publish shares that match the copied commitments."""
    store = {}

    def h(self, dl):
        if dl.rnd == "P1" and dl.dealer == 1 and "src" not in store:
            store["src"] = dl
        elif dl.rnd == "P1" and dl.dealer == 2 and "src" in store:
            src = store["src"]
            dl.C = [list(Ci) for Ci in src.C]
            dl.cts = dict(src.cts)
            if relabel:                 # the copy also claims to come from dealer 1
                dl.dealer, dl.rnd, dl.label = src.dealer, src.rnd, src.label
        return dl
    return h


TESTS = [
    # (name, hooks, faults, expected blamed members)
    ("baseline", {}, None, set()),
    ("forged multiplication proof (member 1)", {"mp": _mp_forgery},
     {"cheat": {1: [(1, ("P2", "wrong-product"), True)]}}, {1}),
    ("cancelling opened shares in O1 (member 1)", {"open": _cancel_open("O1", 1)}, None, {1}),
    ("cancelling opened shares in O2 (member 9)", {"open": _cancel_open("O2", 9)}, None, {9}),
    ("single wrong opened share in O2 (member 9)", {}, {"cheat": {1: [(9, ("open", "O2"), [(0, 1)])]}}, {9}),
    ("cancelling private-opening shares (senders 2, 3)", {"po": _po_cancel}, None, set()),
    ("false private-opening complaint (new member 4)", {"po": _po_false_complaint}, None, set()),
    ("false Feldman complaint, doctored shares (member 5)", {"feld": _feld_false(True)}, None, {5}),
    ("false Feldman complaint, true shares (member 5)", {"feld": _feld_false(False)}, None, set()),
    ("undecryptable P1 ciphertext (dealer 2)", {"ct": _garble}, None, set()),
    ("dealer grinds its batching coefficients (dealer 2)", {"dealvals": _grind}, None, set()),
    ("false P1 complaint (member 7)", {"falsecompl": _false_p1}, None, set()),
    ("wrong value in tag-layer resharing (dealer 4)", {"tr": _tr_wrong}, None, {4}),
    ("wrong product with a proof for another commitment (member 1)", {"mp": _proof_for_other_commitment},
     {"cheat": {1: [(1, ("P2", "wrong-product"), True)]}}, {1}),
    ("private-opening senders guess the receiver's coefficients (2, 3)", {"po": _po_predict}, None, set()),
    # the dealer also answers complaints with shares of the shifted polynomial
    ("dealer reshares a shifted key (dealer 2)", {"dealvals": _shift_unposted_const("key")},
     {"cheat": {1: [(2, ("answer", "ON"), "invalid")]}}, {2}),
    ("dealer deals a non-zero sharing of (0,0) (dealer 2)", {"dealvals": _shift_unposted_const("zero")},
     {"cheat": {1: [(2, ("answer", "ON"), "invalid")]}}, {2}),
    ("malformed post: one multiplication proof missing (member 1)", {"mp": _short_proofs}, None, {1}),
    ("malformed post: short commitment vector in the online round (dealer 2)",
     {"dealvals": _short_commitment("ON", False)}, None, {2}),
    ("malformed post: one commitment vector missing in P1 (dealer 2)",
     {"dealvals": _short_commitment("P1", True)}, None, {2}),
    ("malformed post: one opened share missing in O2 (member 9)", {"open": _short_open}, None, {9}),
    ("bad Feldman commitment and a wrong share published in its reconstruction (2, 3)", {},
     {"cheat": {1: [(2, ("feld", "bad"), True), (3, ("gjkr-pub", 2), True)]}}, {2, 3}),
    ("malformed post: one sharing missing in the online round (dealer 2)", {"dealvals": _drop_vector("ON")}, None, {2}),
    ("malformed post: one commitment vector missing in P2 (member 2)", {"dealvals": _drop_vector("P2")}, None, {2}),
    ("malformed post: ciphertext with two fields (dealer 2)", {"ct": _bad_ct_shape}, None, {2}),
    ("malformed post: multiplication proof with two-field responses (member 1)", {"mp": _bad_proof_entry}, None, {1}),
    ("malformed post: opened entry of the wrong shape (member 9)", {"open": _bad_open_entry("shape")}, None, {9}),
    ("malformed post: opened value of the wrong type (member 9)", {"open": _bad_open_entry("type")}, None, {9}),
    ("malformed post: opened value out of range (member 9)", {"open": _bad_open_entry("range")}, None, {9}),
    ("malformed post: Feldman matrix one row short (dealer 2)", {}, {"cheat": {1: [(2, ("feld", "short"), True)]}}, {2}),
    ("private opening: one message left out (sender 2)", {}, {"cheat": {1: [(2, ("po-drop", 4), True)]}}, set()),
    ("private opening: two-field ciphertext (sender 2)", {}, {"cheat": {1: [(2, ("po-shape", 4), True)]}}, set()),
    ("private opening: sender silent (member 2)", {}, {"silent": {1: {2: {"PO"}}}}, set()),
    ("malformed complaint: index beyond the dealing (member 7)", {"falsecompl": _bad_complaint_index(999)}, None, {7}),
    ("malformed complaint: index of the wrong type (member 7)", {"falsecompl": _bad_complaint_index("x")}, None, {7}),
    ("malformed complaint: negative index (member 7)", {"falsecompl": _bad_complaint_index(-1)}, None, {7}),
    ("malformed Feldman complaint: one share missing (member 5)", {"feld": _feld_malformed}, None, {5}),
    ("malformed post: one sharing missing in the tag-layer resharing (dealer 4)", {"tr": _tr_count(-1)}, None, {4}),
    ("malformed post: one extra sharing in the tag-layer resharing (dealer 4)", {"tr": _tr_count(+1)}, None, {4}),
    ("malformed post: one sharing missing in P1 (dealer 2)", {"specs": _dealer_specs("P1", "drop")}, None, {2}),
    ("malformed post: one extra sharing in P1 (dealer 2)", {"specs": _dealer_specs("P1", "extra")}, None, {2}),
    ("malformed post: one sharing left out of the online round (dealer 2)", {"specs": _dealer_specs("ON", "drop")}, None, {2}),
    ("malformed post: one extra sharing in the online round (dealer 2)", {"specs": _dealer_specs("ON", "extra")}, None, {2}),
    ("dealer posts its own key constant term (dealer 2)", {"specs": _dealer_specs("ON", "key_unforced")}, None, {2}),
    ("dealer posts its own zero-sharing constant term (dealer 2)", {"specs": _dealer_specs("ON", "zero_unforced")}, None, {2}),
    ("dealer relabels its key sharing (dealer 2)", {"specs": _dealer_specs("ON", "relabel")}, None, set()),
    ("malformed complaint: not a list (member 7)", {"falsecompl": _complaint_not_list}, None, {7}),
    ("malformed complaint: repeated index (member 7)", {"falsecompl": _complaint_repeated}, None, {7}),
    ("copied P1 dealing of an honest dealer (dealer 2 copies dealer 1)", {"dealing": _copy_dealing()}, None, {2}),
    ("copied P1 dealing that also claims dealer 1 as its sender (dealer 2)", {"dealing": _copy_dealing(True)}, None, {2}),
]


def run_attack_tests(seed=7):
    out = []
    for name, hooks, faults, expect in TESTS:
        rr.HOOKS.clear()
        rr.HOOKS.update(hooks)
        try:
            r = rr.run_refresh_experiment(9, 3, 5, 2, random.Random(seed), refreshes=1, faults=faults)
            blamed = {int(b.strip("()").split(",")[1]) for b in r["blamed"]}
            ok = r["all_checks_pass"] and blamed == expect
            out.append({"test": name, "passed": ok, "checks_pass": r["all_checks_pass"],
                        "blamed": sorted(blamed), "expected_blamed": sorted(expect)})
        except Exception as ex:      # an abort is a failure
            out.append({"test": name, "passed": False, "error": f"{type(ex).__name__}: {ex}"})
        finally:
            rr.HOOKS.clear()
    stop = run_stop_test(seed)
    delay = run_delayed_handover_test(seed)
    late = run_late_complaint_test(seed)
    return {"tests": out, "attack_count": len(out) - 1,      # without the baseline
            "all_passed": all(t["passed"] for t in out) and stop["passed"] and delay["passed"] and late["passed"],
            "stop_rule_test": stop, "delayed_handover_test": delay, "late_complaint_test": late}


def run_late_complaint_test(seed=7):
    """Corrupted dealer 1 sends wrong tag-layer shares to new members 1-5 (n - t_Z + 1 = 5),
    which are offline in the complaint round, and leaves their late complaints unanswered.
    Without late complaints these five cannot confirm and the handover waits forever.
    When they come back, their late complaints discard dealer 1's resharing, the dealer
    set is determined again, every receiver recomputes its shares, the five confirm,
    earlier confirmations stay valid, and the handover happens, with no rerun and
    correct states."""
    name = "corrupted dealer vs offline receivers 1-5: late complaints end the stall"
    rr.HOOKS.clear()
    try:
        cheat = [(1, ("TR", j), [0]) for j in (1, 2, 3, 4, 5)] + [(1, ("late-answer", "TR"), "silent")]
        run = rr.RefreshRun(9, 3, 5, 2, random.Random(seed),
                            faults={"cheat": {1: cheat}, "offline_compl": {(1, "TR"): {1, 2, 3, 4, 5}},
                                    "late_return": {1: set()}})
        run.bootstrap()
        old_keys = {i: m.key[0] for i, m in run.com.m.items()}
        run.meter = rr.Meter()
        run.refresh()
        stalled = run.pending is not None and run.epoch == 1 and len(run.confirmed) == 4
        still = not run.confirm(list(range(1, 10)))         # confirming again does not help
        before = dict(run.meter.kind)
        run.late_complaints([1, 2, 3, 4, 5])
        dealer_dropped = 1 not in run.tr["Pt"]
        kept = len(run.confirmed) == 4                       # earlier confirmations stay valid
        done = run.confirm([1, 2, 3, 4, 5])
        after = dict(run.meter.kind)
        new_kinds = {k for k in after if after[k] != before.get(k)}
        no_rerun = new_kinds <= {"complaint:TR-late", "confirm"}
        chk = run.check_epoch(old_keys)
        ok = stalled and still and dealer_dropped and kept and done and no_rerun and run.epoch == 2 and all(chk.values())
        return {"test": name, "passed": ok, "stalled_before": stalled and still, "dealer_dropped": dealer_dropped,
                "confirmations_kept": kept,
                "handover": done, "new_message_kinds": sorted(new_kinds), "checks": chk}
    except Exception as ex:
        return {"test": name, "passed": False, "error": f"{type(ex).__name__}: {ex}"}


def run_delayed_handover_test(seed=7):
    """Five of the nine new members (2-6) do not confirm: the handover waits, the old
    committee keeps its keys, and when they confirm later the handover happens with
    no new protocol message and correct states."""
    name = "missing confirmations (new members 2-6): handover postponed, no rerun"
    rr.HOOKS.clear()
    try:
        run = rr.RefreshRun(9, 3, 5, 2, random.Random(seed), faults={"noconfirm": {1: {2, 3, 4, 5, 6}}})
        run.bootstrap()
        old_keys = {i: m.key[0] for i, m in run.com.m.items()}
        run.meter = rr.Meter()
        run.refresh()
        waiting = run.pending is not None and run.epoch == 1 and all(m.key is not None for m in run.com.m.values())
        before = dict(run.meter.kind)
        done = run.confirm([2, 3, 4, 5, 6])
        after = dict(run.meter.kind)
        only_confirm = all(after[k] == before.get(k) for k in after if k != "confirm")
        chk = run.check_epoch(old_keys)
        ok = waiting and done and only_confirm and run.epoch == 2 and all(chk.values())
        return {"test": name, "passed": ok, "waiting": waiting, "handover": done,
                "no_new_messages": only_confirm, "checks": chk}
    except Exception as ex:
        return {"test": name, "passed": False, "error": f"{type(ex).__name__}: {ex}"}


def run_stop_test(seed=7):
    """t_Z = 5 of n = 9 members silent in P2: the run must stop before the online phase."""
    rr.HOOKS.clear()
    try:
        rr.run_refresh_experiment(9, 3, 5, 2, random.Random(seed), refreshes=1,
                                  faults={"silent": {1: {j: {"P2"} for j in (2, 3, 4, 5, 6)}}})
        return {"test": "t_Z members silent in P2 (2-6): run stops", "passed": False, "error": "run did not stop"}
    except rr.RefreshStopped as ex:
        return {"test": "t_Z members silent in P2 (2-6): run stops", "passed": True, "stopped": str(ex)}
    except Exception as ex:
        return {"test": "t_Z members silent in P2 (2-6): run stops", "passed": False, "error": f"{type(ex).__name__}: {ex}"}
