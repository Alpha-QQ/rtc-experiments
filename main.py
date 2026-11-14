"""Experiments for "Revocation-Aware, Publicly Traceable Committees for
Publicly Auditable Privacy Revocation".

Edit CONFIG below, then run:   python main.py            (profile "paper")
                         or:   python main.py quick      (small smoke test)
All device-independent settings and results go to ONE file: results.json.
"""
import json
import platform
import sys
import time

from papr_tc import bench, costs, security, experiments
from papr_tc import group as grp

CONFIG = {
    "paper": {
        "seed": 2026,
        # label printed in the paper for timings (edit to your machine)
        "machine_label": "an Intel Core i7-12700H",
        # E1 committee-sampling bounds
        "population_N": 100_000,
        "rhos": [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40],
        "main_n": 100, "main_k_R2": 26, "main_t_z": 50,
        "target_log2": -40,
        "min_committee_rhos": [0.10, 0.15, 0.20, 0.25, 0.30],
        # E2 functional prototype (small parameters; MPC simulated)
        "functional": {"n": 9, "k": 3, "t_z": 5, "epochs": 3, "trace_runs": 20,
                       "trace_eps": [1.0, 0.5], "trace_cap": 600},
        "protocol_timing_reps": 10,
        # E3 cost model at deployment sizes: (n, k, t_z)
        "cost_points": [[25, 7, 13], [50, 13, 25], [100, 26, 50], [200, 51, 100], [400, 101, 200]],
        "epochs": 4,
        "trace_eps": 0.5, "trace_delta_log2": -40,
        # E4 micro-benchmarks
        "bench_reps": 400, "bench_msm_size": 400,
        # escrow timing at real ciphertext size (letters = n * epochs)
        "escrow_timing_letters": 400, "escrow_timing_reps": 5,
    },
}
CONFIG["quick"] = dict(CONFIG["paper"])
CONFIG["quick"].update({
    "rhos": [0.10, 0.25], "min_committee_rhos": [0.20],
    "functional": {"n": 7, "k": 2, "t_z": 4, "epochs": 3, "trace_runs": 4,
                   "trace_eps": [1.0], "trace_cap": 200},
    "protocol_timing_reps": 3, "cost_points": [[100, 26, 50]],
    "bench_reps": 50, "bench_msm_size": 100,
    "escrow_timing_letters": 50, "escrow_timing_reps": 2,
})


def escrow_at_size(letters: int, reps: int, seed: int):
    """Time a ciphertext with `letters` components (independent of a full era)."""
    import random, statistics
    from papr_tc.group import G, rand_scalar, multiexp, hash_to_scalar
    rng = random.Random(seed)
    Y = [G ** rand_scalar(rng) for _ in range(letters)]
    ts, tv = [], []
    for _ in range(reps):
        s = time.perf_counter()
        r = rand_scalar(rng)
        c = [y ** r for y in Y]
        coef = [hash_to_scalar("b", i) for i in range(letters)]
        C, B = multiexp(c, coef), multiexp(Y, coef)
        w = rand_scalar(rng)
        T = B ** w
        ch = hash_to_scalar(C, B, T)
        z = (w + ch * r) % grp.ORDER
        ts.append(time.perf_counter() - s)
        s = time.perf_counter()
        C2, B2 = multiexp(c, coef), multiexp(Y, coef)
        assert (B2 ** z) / (C2 ** ch) == T
        tv.append(time.perf_counter() - s)
    sd = lambda x: statistics.stdev(x) if len(x) > 1 else 0.0
    return {"letters": letters, "escrow_mean_s": statistics.mean(ts), "escrow_std_s": sd(ts),
            "verify_mean_s": statistics.mean(tv), "verify_std_s": sd(tv)}


def main(profile: str):
    cfg = CONFIG[profile]
    t0 = time.time()
    res = {"profile": profile, "config": cfg, "backend": grp.BACKEND,
           "machine_label": cfg.get("machine_label", platform.platform()),
           "python": platform.python_version()}
    print(f"[profile={profile}] backend: {grp.BACKEND}")
    if "fallback" in grp.BACKEND and profile == "paper" and "--allow-fallback" not in sys.argv:
        sys.exit("BLS12-381 package not found: the slow fallback group would take days and its timings are not "
                 "the paper's. Install it first:  py -m pip install -r requirements.txt  "
                 "(needs Python 3.11-3.14, 64-bit), then run  py main.py  again. "
                 "To run anyway, add --allow-fallback.")

    print("E4 micro-benchmarks ...")
    unit = bench.unit_costs(cfg["bench_reps"], cfg["bench_msm_size"], cfg["seed"])
    res["E4_unit_costs"] = unit
    res["E4_escrow_at_size"] = escrow_at_size(cfg["escrow_timing_letters"], cfg["escrow_timing_reps"], cfg["seed"])

    print("E1 committee-sampling bounds ...")
    res["E1_bounds"] = security.bounds_table(cfg["population_N"], cfg["main_n"], cfg["main_k_R2"],
                                             cfg["main_t_z"], cfg["rhos"])
    res["E1_min_committee"] = [security.min_committee(cfg["population_N"], r, cfg["target_log2"])
                               for r in cfg["min_committee_rhos"]]

    print("E2 functional prototype ...")
    func, era = experiments.run_functional(cfg["functional"], cfg["seed"])
    func["timings"] = bench.protocol_timings(era, cfg["protocol_timing_reps"])
    res["E2_functional"] = func

    print("E3 cost model ...")
    res["E3_costs"] = [costs.sizes_and_costs(n, k, tz, cfg["epochs"],
                                             unit["element_bytes"], unit["scalar_bytes"], unit,
                                             cfg["trace_eps"], cfg["trace_delta_log2"])
                       for n, k, tz in cfg["cost_points"]]

    res["paper_numbers"] = paper_numbers(res)
    res["runtime_s"] = time.time() - t0
    res["machine_note"] = f"{platform.system()} {platform.machine()} python {platform.python_version()} (device-dependent: timings only)"
    with open("results.json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    print(json.dumps(res["paper_numbers"], indent=2))
    print(f"done in {res['runtime_s']:.1f} s -> results.json")


def paper_numbers(res):
    """The exact numbers quoted in the paper."""
    pn = {}
    f = res["E2_functional"]
    pn["functional_ok"] = (f["correctness_epoch1"]["recovered"] == f["correctness_epoch1"]["trials"]
                           and f["correctness_epoch2"]["recovered"] == f["correctness_epoch2"]["trials"]
                           and not f["stale_keys"]["stale_share_decrypts"]
                           and f["old_coalition"]["opens_old_escrow"]
                           and not f["old_coalition"]["opens_new_escrow"])
    pn["old_coalition_opens_new_escrow"] = f["old_coalition"]["opens_new_escrow"]
    pn["full_state_tZ_coalition_opens_new_escrow"] = f["full_state_coalition"]["opens_new_escrow"]
    t = f["tracing"]["summary"]
    pn["honest_accusations"] = t["single"]["honest_accused"] + t["mixed"]["honest_accused"]
    pn["single_epoch_caught"] = f"{t['single']['caught_at_least_one']}/{t['single']['runs']}"
    pn["mixed_epoch_caught"] = f"{t['mixed']['caught_at_least_one']}/{t['mixed']['runs']}"
    pn["mean_accused_single"] = t["single"]["mean_accused"]
    pn["mean_accused_mixed"] = t["mixed"]["mean_accused"]
    if "framing_P2" in f:
        pn["P2_victim_framed"] = f["framing_P2"]["victim_accused"]
    for c in res["E3_costs"]:
        pn[f"n{c['n']}"] = {
            "letters": c["letters"],
            "ct_KB": round(c["ct_bytes"] / 1024, 1), "pk_KB": round(c["pk_bytes"] / 1024, 1),
            "L_KB": round(c["L_layer_bytes_per_member_max"] / 1024, 1),
            "L_KB_refresh": round(c["L_layer_bytes_per_member_refresh"] / 1024, 1),
            "escrow_ms": round(c["escrow_s"] * 1e3, 1),
            "escrow_verify_ms": round(c["escrow_verify_s"] * 1e3, 1),
            "refresh_comm_MB": round(c["refresh_comm_bytes_per_member"] / 2**20, 3),
            "refresh_cpu_s_full_verify": round(c["refresh_cpu_s_per_member_full_verify"], 1),
            "refresh_cpu_s_optimistic": round(c["refresh_cpu_s_per_member_optimistic"], 2),
            "trace_fast_calls_per_traitor": c["trace_fast_calls_per_traitor"],
            "trace_fast_T1": c["trace_fast_T1"], "trace_fast_T2": c["trace_fast_T2"],
            "trace_fast_delta_est_log2": round(c["trace_fast_delta_est_log2"], 1),
            "trace_full_single_delta_est_log2": round(c["trace_full_single_delta_est_log2"], 1),
            "trace_full_any_delta_est_log2": round(c["trace_full_any_delta_est_log2"], 1),
            "trace_fast_h_per_traitor": round(c["trace_fast_s_per_traitor"] / 3600, 2),
            "trace_fast_first_calls": c["trace_fast_first_calls"],
            "trace_fast_first_h": round(c["trace_fast_first_s"] / 3600, 2),
            "escrow_fischlin_ms": round(c["escrow_fischlin_s"] * 1e3, 1),
            "escrow_total_ms": round(c["escrow_total_s"] * 1e3, 1),
            "escrow_verify_total_ms": round(c["escrow_verify_total_s"] * 1e3, 1),
            "refresh_preproc_MB": round(c["refresh_preproc_bytes_per_member"] / 2**20, 3),
            "refresh_proof_MB": round(c["refresh_mult_proof_bytes_per_member"] / 2**20, 3),
            "ct_components_KB": round(c["ct_components_bytes"] / 1024, 1),
            "ct_proof_KB": round(c["ct_proof_bytes"] / 1024, 1),
            "escrow_components_ms": round(c["escrow_s"] * 1e3, 1),
            "escrow_measured_ms": round(res["E4_escrow_at_size"]["escrow_mean_s"] * 1e3, 1) if c["letters"] == res["E4_escrow_at_size"]["letters"] else None,
            "recovery_p3_B": c["recovery_p3_bytes_per_dealer_per_failed_member"],
            "recovery_p4_KB": round(c["recovery_p4_bytes_per_failed_dealer"] / 1024, 2),
            "recovery_verify_ms": round(c["recovery_verify_s_per_subshare_pair"] * 1e3, 2),
            "pairing_ms": round((res["E4_unit_costs"].get("pairing") or 0) * 1e3, 3),
            "trace_full_single_calls": c["trace_full_single_calls"],
            "trace_full_single_core_years": round(c["trace_full_single_s"] / (3600 * 24 * 365), 1),
            "trace_full_any_core_years": round(c["trace_full_any_s"] / (3600 * 24 * 365), 1),
        }
    for row in res["E1_bounds"]:
        pn[f"rho{row['rho']:.2f}"] = {
            "PAPR_privacy_log2": round(row["PAPR"]["privacy_fail"], 1),
            "PAPR_liveness_log2": round(row["PAPR"]["liveness_fail"], 1),
            "R1_privRcorrupt_log2": round(row["R1"]["privacy_fail_R_corrupt"], 1),
            "R2_privRcorrupt_log2": round(row["R2"]["privacy_fail_R_corrupt"], 1),
            "ours_liveness_log2": round(row["R2"]["liveness_fail"], 1),
            "ours_frame_log2": round(row["R2"]["frame_risk"], 1),
        }
    pn["min_committee"] = res["E1_min_committee"]
    return pn


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(args[0] if args else "paper")
