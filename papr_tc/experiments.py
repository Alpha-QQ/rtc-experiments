"""Functional experiments on the prototype (small parameters)."""
import random

from .group import G, ORDER, rand_scalar
from .protocol import Params, Era, CoalitionDecoder, ProofCheckingDecoder, FramingDecoder, trace


def correctness(era: Era, rng, trials=5) -> dict:
    """Escrow -> public request -> k verified partial decryptions + R -> identity."""
    ok = 0
    e = era.epoch
    alive = sorted(i for (ee, i) in era.keys if ee == e)
    for _ in range(trials):
        pk_P = G ** rand_scalar(rng)
        ct, _ = era.escrow(pk_P)
        assert era.verify_escrow(ct)
        shares = {}
        for i in rng.sample(alive, era.p.k):
            d, pr = era.part_dec(e, i, ct)
            assert era.verify_part(e, i, ct, d, pr)
            shares[i] = d
        ok += era.combine(ct, shares, era.part_dec_R(ct)) == pk_P
    return {"trials": trials, "recovered": ok}


def stale_keys(era: Era, rng, revoked: int) -> dict:
    """A member excluded at the last refresh keeps its old key. Escrows created
    now carry no component for its old letter, so the old key has nothing to
    work on; applying it to the member's new-epoch component gives garbage."""
    e = era.epoch
    pk_P = G ** rand_scalar(rng)
    ct, _ = era.escrow(pk_P)
    alive = sorted(i for (ee, i) in era.keys if ee == e and i != revoked)
    fresh = rng.sample(alive, era.p.k - 1)
    shares = {i: era.part_dec(e, i, ct)[0] for i in fresh}
    shares[revoked] = ct["c"][(e, revoked)] ** era.keys[(e - 1, revoked)][0]
    return {"revoked_member": revoked, "has_epoch_key": (e, revoked) in era.keys,
            "old_letter_in_new_escrow": (e - 1, revoked) in ct["c"],
            "stale_share_decrypts": era.combine(ct, shares, era.part_dec_R(ct)) == pk_P}


def old_coalition(era: Era, old_keys: dict, e_old: int, old_ct, old_pk, rng) -> dict:
    """k members of epoch e_old kept their keys (and the revoker helps).
    They can still open escrows created in epoch e_old (inherent: they could
    open them then), but not escrows created after the refresh."""
    from .shamir import lagrange_at_zero
    from .group import multiexp
    ids = sorted(old_keys)

    def try_open(ct, letter_epoch):
        if any((letter_epoch, i) not in ct["c"] for i in ids):
            return None
        ds = [ct["c"][(letter_epoch, i)] ** old_keys[i] for i in ids]
        return ct["C_M"] / (multiexp(ds, lagrange_at_zero(ids)) * era.part_dec_R(ct))

    new_pk = G ** rand_scalar(rng)
    new_ct, _ = era.escrow(new_pk)
    # best effort on the new escrow: apply the old keys to the new-epoch components
    ds = [new_ct["c"][(era.epoch, i)] ** old_keys[i] for i in ids]
    forced = new_ct["C_M"] / (multiexp(ds, lagrange_at_zero(ids)) * era.part_dec_R(new_ct))
    return {"coalition_size": len(ids), "old_epoch": e_old, "current_epoch": era.epoch,
            "opens_old_escrow": try_open(old_ct, e_old) == old_pk,
            "old_components_in_new_escrow": try_open(new_ct, e_old) is not None,
            "opens_new_escrow": forced == new_pk}


def full_state_coalition(era: Era, keys: dict, y_now: dict, y_next: dict, rng) -> dict:
    """Boundary case (Proposition 2): t_Z members of epoch e kept their FULL
    state (keys and letter-layer shares, i.e. the letter secrets y of epochs
    e and e+1). With the revoker they open escrows created after the refresh.
    This is outside Theorem G1(b), which requires c_e < t_Z."""
    from .shamir import lagrange_at_zero
    from .group import inv
    ids = sorted(keys)[: era.p.k]
    plain = [keys[i] * y_now[i] % ORDER for i in ids]
    x = sum(l * v for l, v in zip(lagrange_at_zero(ids), plain)) % ORDER
    new_pk = G ** rand_scalar(rng)
    ct, _ = era.escrow(new_pk)
    u = sorted(y_next)[0]
    K = (ct["c"][(era.epoch, u)] ** (x * inv(y_next[u]) % ORDER)) * era.part_dec_R(ct)
    return {"coalition_size": len(keys), "opens_new_escrow": ct["C_M"] / K == new_pk}


def tracing_campaign(era: Era, rng, runs: int, eps_list, cap, eps0_factor=1.0) -> dict:
    """Random coalitions with k <= c_e < t_Z, single- and mixed-epoch decoders,
    decoder success eps in eps_list; the tracer's parameter is eps0 = eps0_factor*eps.
    Honest accusations must be 0."""
    p = era.p
    out = []
    for r in range(runs):
        kind = "single" if r % 2 == 0 else "mixed"
        eps = eps_list[r % len(eps_list)]
        epochs = [era.epoch] if kind == "single" else [era.epoch - 1, era.epoch]
        S = {}
        for e in epochs:
            pool = sorted(i for (ee, i) in era.keys if ee == e)
            S[e] = set(rng.sample(pool, rng.randint(p.k, p.t_z - 1)))
        dec = CoalitionDecoder(era, S, random.Random(rng.random()), eps=eps)
        accused, calls, T = trace(era, dec, eps * eps0_factor, rng, cap_trials=cap)
        bad = [(i, e) for (i, e) in accused if i not in S.get(e, set())]
        out.append({"kind": kind, "eps": eps, "eps0": eps * eps0_factor, "coalition": {str(e): len(v) for e, v in S.items()},
                    "accused": len(accused), "honest_accused": len(bad), "calls": calls, **T})
    summ = {}
    for kind in ("single", "mixed"):
        rows = [o for o in out if o["kind"] == kind]
        summ[kind] = {"runs": len(rows),
                      "caught_at_least_one": sum(1 for o in rows if o["accused"] > 0),
                      "honest_accused": sum(o["honest_accused"] for o in rows),
                      "mean_accused": sum(o["accused"] for o in rows) / max(len(rows), 1),
                      "mean_calls": sum(o["calls"] for o in rows) / max(len(rows), 1),
                      "format_epoch_counts": {str(fe): sum(1 for o in rows if o["format_epoch"] == fe)
                                              for fe in sorted({o["format_epoch"] for o in rows})},
                      "mean_accused_by_format_epoch": {
                          str(fe): sum(o["accused"] for o in rows if o["format_epoch"] == fe)
                          / sum(1 for o in rows if o["format_epoch"] == fe)
                          for fe in sorted({o["format_epoch"] for o in rows})}}
    return {"summary": summ, "runs": out}


def checking_campaign(era: Era, rng, runs: int, cap) -> dict:
    """Single-epoch decoders that check escrow proofs (eps = 1). Each is traced
    twice: by the tracer whose test escrows carry trapdoor proofs, and, as a
    control, by the tracer without proofs, which the decoder rejects."""
    p = era.p
    out = []
    for _ in range(runs):
        e = era.epoch
        pool = sorted(i for (ee, i) in era.keys if ee == e)
        S = {e: set(rng.sample(pool, rng.randint(p.k, p.t_z - 1)))}
        dec = ProofCheckingDecoder(era, S, random.Random(rng.random()), eps=1.0)
        row = {"coalition": len(S[e])}
        for tag, wp in (("with_proofs", True), ("without_proofs", False)):
            accused, calls, _ = trace(era, dec, 1.0, rng, cap_trials=cap, with_proofs=wp)
            row[tag] = {"accused": len(accused), "honest_accused": sum(1 for (i, ee) in accused if i not in S.get(ee, set())),
                        "calls": calls}
        out.append(row)
    summ = {tag: {"runs": len(out),
                  "caught_at_least_one": sum(1 for o in out if o[tag]["accused"] > 0),
                  "honest_accused": sum(o[tag]["honest_accused"] for o in out),
                  "mean_accused": sum(o[tag]["accused"] for o in out) / max(len(out), 1)}
            for tag in ("with_proofs", "without_proofs")}
    return {"summary": summ, "runs": out}


def framing_demo(era: Era, rng, cap) -> dict:
    """Proposition 2: with c_e >= t_Z the coalition frames an honest member of
    the next epoch."""
    e = era.epoch
    pool = sorted(i for (ee, i) in era.keys if ee == e)
    S = rng.sample(pool, era.p.t_z)
    victim = next(i for i in range(1, era.p.n + 1) if i not in S)
    dec = FramingDecoder(era, e, S, victim)
    accused, calls, _ = trace(era, dec, 1.0, rng, max_traitors=1, cap_trials=cap)
    return {"coalition_size": len(S), "victim": [victim, e + 1],
            "victim_accused": (victim, e + 1) in accused, "accused": sorted(accused)}


def run_functional(cfg: dict, seed: int):
    rng = random.Random(seed)
    p = Params(cfg["n"], cfg["k"], cfg["t_z"], cfg["epochs"])
    era = Era(p, seed=seed)
    era.setup()
    out = {"params": dict(cfg)}
    out["correctness_epoch1"] = correctness(era, rng)
    revoked = 1
    old_ids = sorted(rng.sample(range(1, p.n + 1), p.k))
    old_keys = {i: era.keys[(1, i)][0] for i in old_ids}
    old_pk = G ** rand_scalar(rng)
    old_ct, _ = era.escrow(old_pk)
    full_ids = sorted(rng.sample(range(1, p.n + 1), p.t_z))
    full_keys = {i: era.keys[(1, i)][0] for i in full_ids}
    y_now = {i: era.mpc.y[(1, i)] for i in full_ids}          # reconstructible from t_Z layer shares
    y_next = {i: era.mpc.y[(2, i)] for i in range(1, p.n + 1)}
    era.refresh(excluded=[revoked])
    out["old_coalition"] = old_coalition(era, old_keys, 1, old_ct, old_pk, rng)
    out["full_state_coalition"] = full_state_coalition(era, full_keys, y_now, y_next, rng)
    out["correctness_epoch2"] = correctness(era, rng)
    out["stale_keys"] = stale_keys(era, rng, revoked)
    out["tracing"] = tracing_campaign(era, rng, cfg["trace_runs"], cfg["trace_eps"], cfg["trace_cap"])
    out["tracing_half_eps0"] = tracing_campaign(era, rng, cfg.get("trace_runs_half", 0), cfg["trace_eps"],
                                                cfg["trace_cap"], eps0_factor=0.5)
    out["tracing_checking"] = checking_campaign(era, rng, cfg.get("trace_runs_checking", 0), cfg["trace_cap"])
    # a valid escrow is served; once its period's escrows expire the arbiter posts
    # tau, and a copy with a re-randomised component and a proof made with that tau
    # verifies but is refused, because its validity has ended
    ct_ok, _ = era.escrow(G ** rand_scalar(rng))
    served_before = era.request_ok(ct_ok)
    era.expire(ct_ok["created"])
    forged = dict(ct_ok, c=dict(ct_ok["c"]))
    lt0 = sorted(forged["c"])[0]
    forged["c"][lt0] = G ** rand_scalar(rng)
    forged["proof"] = era.prove_with_trapdoor(forged, era.released[forged["created"]])
    out["expiry_rule"] = {"valid_served": served_before,
                          "trapdoor_copy_verifies": era.verify_escrow(forged),
                          "trapdoor_copy_served": era.request_ok(forged)}
    del era.released[ct_ok["created"]]   # the remaining demos run before expiry
    # rogue part: a party that posts its part after the other, T^C = g^t / T^A, knows
    # only the sum t of the two discrete logarithms; a proof that splits t between the
    # two parts in any way is rejected, because the trapdoor branch needs both
    per = ct_ok["created"]
    saved = era.T[per]
    t = rand_scalar(rng)
    era.T[per] = (saved[0], (G ** t) / saved[0])
    tries = [(t, 0), (0, t), (rand_scalar(rng), None)]
    rejected = []
    for ta, tc in tries:
        tc = (t - ta) % ORDER if tc is None else tc
        bad = dict(ct_ok, c=dict(ct_ok["c"]))
        bad["c"][lt0] = G ** rand_scalar(rng)
        bad["proof"] = era.prove_with_trapdoor(bad, (ta, tc))
        rejected.append(not era.verify_escrow(bad))
    era.T[per] = saved
    out["expiry_rule"]["rogue_sum_rejected"] = all(rejected)
    if era.epoch < p.epochs:
        out["framing_P2"] = framing_demo(era, rng, cfg["trace_cap"])
    out["mpc_ops"] = dict(era.mpc.ops)
    return out, era
