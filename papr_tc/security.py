"""Committee-sampling bounds (hypergeometric, log-space double precision) for PAPR, R1 and R2.

A committee of n members is sampled without replacement from a population of
N eligible users, of which round(rho*N) are corrupt. c = number of corrupt
committee members.
"""
from math import lgamma, exp, log2


def _lcomb(a, b):
    if b < 0 or b > a:
        return float("-inf")
    return lgamma(a + 1) - lgamma(b + 1) - lgamma(a - b + 1)


def hyper_pmf(N, K, n):
    """pmf[c] = Pr[c corrupt]; computed in log space (double precision is
    ample for the 2^-40 .. 2^-1000 range used here)."""
    tot = _lcomb(N, n)
    out = []
    for c in range(n + 1):
        l = _lcomb(K, c) + _lcomb(N - K, n - c) - tot
        out.append(exp(l) if l > -745 else 0.0)
    return out


def tail_ge(pmf, a):
    # sum smallest terms first for accuracy
    return sum(sorted(pmf[max(a, 0):]))


def lg(x):
    return float("-inf") if x == 0 else log2(x)


def scheme_bounds(n, k, t_z, pmf):
    """Failure probabilities for the two-level scheme with QTKEM threshold k and
    letter-secret threshold t_z (n >= 2 t_z - 1)."""
    return {
        # G1 privacy when the revoker R is corrupt: k corrupt members + R decrypt
        "privacy_fail_R_corrupt": tail_ge(pmf, k),
        # G1 privacy when R is honest: never fails (R's share is necessary)
        "privacy_fail_R_honest": 0.0,
        # G2/G6 liveness: refresh needs >= t_z honest members
        "liveness_fail": tail_ge(pmf, n - t_z + 1),
        # G4 non-frameability holds iff c < t_z (Proposition 2)
        "frame_risk": tail_ge(pmf, t_z),
        # decoders can exist and are traceable: k <= c < t_z
        "traceable_window": tail_ge(pmf, k) - tail_ge(pmf, t_z),
    }


def papr_bounds(n, pmf):
    t = (n + 1) // 2 + 1        # PAPR reconstructs with ceil(n/2)+1 shares (degree ceil(n/2))
    return {
        "privacy_fail": tail_ge(pmf, t),
        "liveness_fail": tail_ge(pmf, n - t + 1),
    }


def bounds_table(N, n, k_r2, t_z, rhos):
    rows = []
    for rho in rhos:
        K = round(rho * N)
        pmf = hyper_pmf(N, K, n)
        pa = papr_bounds(n, pmf)
        r1 = scheme_bounds(n, t_z, t_z, pmf)
        r2 = scheme_bounds(n, k_r2, t_z, pmf)
        rows.append({
            "rho": rho,
            "PAPR": {k: lg(v) for k, v in pa.items()},
            "R1": {k: lg(v) for k, v in r1.items()},
            "R2": {k: lg(v) for k, v in r2.items()},
        })
    return rows


def min_committee(N, rho, target_log2, k_frac=None, max_n=1200):
    """Smallest n (with t_z = floor((n+1)/2)) whose liveness and frame risks are
    both <= 2^target_log2; also the PAPR n for privacy+liveness."""
    K = round(rho * N)
    res = {"rho": rho}
    for n in range(10, max_n):
        t_z = (n + 1) // 2
        pmf = hyper_pmf(N, K, n)
        b = scheme_bounds(n, t_z, t_z, pmf)
        if lg(b["liveness_fail"]) <= target_log2 and lg(b["frame_risk"]) <= target_log2:
            res["ours_n"] = n
            break
    for n in range(10, max_n):
        pmf = hyper_pmf(N, K, n)
        b = papr_bounds(n, pmf)
        if lg(b["liveness_fail"]) <= target_log2 and lg(b["privacy_fail"]) <= target_log2:
            res["papr_n"] = n
            break
    return res
