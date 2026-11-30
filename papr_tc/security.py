"""Committee-sampling bounds (hypergeometric, log-space double precision) for PAPR, R1 and R2.

A committee of n members is sampled without replacement from a population of
N eligible users, of which round(rho*N) are corrupt. c = number of corrupt
committee members.

n_off is the number of honest members that may be silent in the preprocessing
of a refresh (or offline).  A silent member's preprocessing shares are
reconstructed in public, so it counts in the exposure c_e = |S_e u R_e|; an
offline honest member also does not help liveness.  With n_off = 0 every honest
member is assumed online.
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


def scheme_bounds(n, k, t_z, pmf, n_off=0):
    """Failure probabilities for the two-level scheme with QTKEM threshold k and
    letter-secret threshold t_z (n >= 2 t_z - 1), with up to n_off silent honest
    members per refresh."""
    expo = t_z - n_off              # c_e < t_z needs fewer than t_z - n_off corrupt members
    return {
        # G1 privacy when the revoker R is corrupt: k corrupt members + R decrypt,
        # and exposure c_e >= t_z breaks the refresh
        "privacy_fail_R_corrupt": tail_ge(pmf, min(k, expo)),
        # G1 privacy when R is honest: never fails (R's share is necessary)
        "privacy_fail_R_honest": 0.0,
        # G2/G6 liveness: refresh needs >= t_z honest active members
        "liveness_fail": tail_ge(pmf, n - t_z + 1 - n_off),
        # G4 non-frameability needs c_e < t_z (Proposition 2)
        "frame_risk": tail_ge(pmf, expo),
        # decoders can exist and are traceable: k <= c and c_e < t_z
        "traceable_window": max(tail_ge(pmf, k) - tail_ge(pmf, expo), 0.0),
    }


def papr_bounds(n, pmf, n_off=0):
    t = (n + 1) // 2 + 1        # PAPR reconstructs with ceil(n/2)+1 shares (degree ceil(n/2))
    return {
        # PAPR has no preprocessing, so silent members do not affect its privacy
        "privacy_fail": tail_ge(pmf, t),
        # decryption needs t online honest members
        "liveness_fail": tail_ge(pmf, n - t + 1 - n_off),
    }


def off_budget(n, frac):
    """Silent honest members allowed per refresh: floor(frac * n)."""
    return int(frac * n)


def bounds_table(N, n, k_r2, t_z, rhos, off_frac=0.0):
    n_off = off_budget(n, off_frac)
    rows = []
    for rho in rhos:
        K = round(rho * N)
        pmf = hyper_pmf(N, K, n)
        pa = papr_bounds(n, pmf, n_off)
        r1 = scheme_bounds(n, t_z, t_z, pmf, n_off)
        r2 = scheme_bounds(n, k_r2, t_z, pmf, n_off)
        rows.append({
            "rho": rho, "n_off": n_off,
            "PAPR": {k: lg(v) for k, v in pa.items()},
            "R1": {k: lg(v) for k, v in r1.items()},
            "R2": {k: lg(v) for k, v in r2.items()},
        })
    return rows


def min_committee(N, rho, target_log2, k_frac=None, max_n=1200, off_frac=0.0):
    """Smallest n (with t_z = floor((n+1)/2) and n_off = floor(off_frac * n))
    whose liveness and frame risks are both <= 2^target_log2; also the PAPR n
    for privacy+liveness with the same n_off."""
    K = round(rho * N)
    res = {"rho": rho}
    for n in range(10, max_n):
        t_z = (n + 1) // 2
        n_off = off_budget(n, off_frac)
        pmf = hyper_pmf(N, K, n)
        b = scheme_bounds(n, t_z, t_z, pmf, n_off)
        if lg(b["liveness_fail"]) <= target_log2 and lg(b["frame_risk"]) <= target_log2:
            res["ours_n"] = n
            break
    for n in range(10, max_n):
        pmf = hyper_pmf(N, K, n)
        b = papr_bounds(n, pmf, off_budget(n, off_frac))
        if lg(b["liveness_fail"]) <= target_log2 and lg(b["privacy_fail"]) <= target_log2:
            res["papr_n"] = n
            break
    return res
