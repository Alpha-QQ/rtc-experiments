"""Micro-benchmarks of the unit operations used by the cost model."""
import random
import statistics
import time

from . import group as grp
from .group import G, rand_scalar, multiexp


def _time(fn, reps):
    xs = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        xs.append(time.perf_counter() - t)
    return statistics.mean(xs), (statistics.stdev(xs) if len(xs) > 1 else 0.0)


def _time_batched(fn, reps, inner=1000):
    """Per-call time of a sub-microsecond operation: each sample times `inner`
    calls, and the median over samples is robust to a single OS interruption,
    which would dominate the mean of individually timed calls."""
    xs = []
    for _ in range(max(5, reps // 20)):
        t = time.perf_counter()
        for _ in range(inner):
            fn()
        xs.append((time.perf_counter() - t) / inner)
    return statistics.median(xs), (statistics.stdev(xs) if len(xs) > 1 else 0.0)


def unit_costs(reps: int, msm_size: int, seed: int = 7):
    rng = random.Random(seed)
    base = [G ** rand_scalar(rng) for _ in range(msm_size)]
    exps = [rand_scalar(rng) for _ in range(msm_size)]
    e = rand_scalar(rng)
    t_exp, sd_exp = _time(lambda: base[0] ** e, reps)
    t_msm, sd_msm = _time(lambda: multiexp(base, exps), max(3, reps // 20))
    a, b = rand_scalar(rng), rand_scalar(rng)
    t_mul, sd_mul = _time_batched(lambda: (a * b) % grp.ORDER, reps)
    import hashlib
    msg = bytes(200)
    t_hash, sd_hash = _time_batched(lambda: hashlib.sha256(msg).digest(), reps)
    t_pair = sd_pair = None
    try:  # pairing cost for the Pointcheval-Sanders proof (BLS12-381 backend only)
        from py_arkworks_bls12381 import G1Point, G2Point, GT, Scalar
        p1, p2 = G1Point() * Scalar(rand_scalar(rng)), G2Point() * Scalar(rand_scalar(rng))
        t_pair, sd_pair = _time(lambda: GT.pairing(p1, p2), max(5, reps // 10))
    except Exception:
        pass
    return {
        "hash": t_hash, "hash_std": sd_hash, "pairing": t_pair, "pairing_std": sd_pair,
        "backend": grp.BACKEND,
        "element_bytes": grp.ELEMENT_BYTES,
        "scalar_bytes": grp.SCALAR_BYTES,
        "exp": t_exp, "exp_std": sd_exp,
        "multiexp_size": msm_size,
        "multiexp_per_elem": t_msm / msm_size, "multiexp_per_elem_std": sd_msm / msm_size,
        "scalar_mul": t_mul, "scalar_mul_std": sd_mul,
    }


def protocol_timings(era, reps: int):
    """Wall-clock timings of the real (non-simulated) steps at the era's size."""
    from .group import G as g0
    out = {}
    pk_P = g0 ** 12345
    t = []
    cts = []
    for _ in range(reps):
        s = time.perf_counter()
        ct, K = era.escrow(pk_P)
        t.append(time.perf_counter() - s)
        cts.append(ct)
    out["escrow_s"] = (statistics.mean(t), statistics.stdev(t) if reps > 1 else 0.0)
    t = []
    for ct in cts:
        s = time.perf_counter()
        assert era.verify_escrow(ct)
        t.append(time.perf_counter() - s)
    out["escrow_verify_s"] = (statistics.mean(t), statistics.stdev(t) if reps > 1 else 0.0)
    e = era.epoch
    t, tv = [], []
    for ct in cts:
        s = time.perf_counter()
        d, pr = era.part_dec(e, 2, ct)
        t.append(time.perf_counter() - s)
        s = time.perf_counter()
        assert era.verify_part(e, 2, ct, d, pr)
        tv.append(time.perf_counter() - s)
    out["partdec_s"] = (statistics.mean(t), statistics.stdev(t) if reps > 1 else 0.0)
    out["partdec_verify_s"] = (statistics.mean(tv), statistics.stdev(tv) if reps > 1 else 0.0)
    return {k: {"mean": v[0], "std": v[1]} for k, v in out.items()}
