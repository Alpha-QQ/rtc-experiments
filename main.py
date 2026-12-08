"""Experiments for "Revocation-Aware, Publicly Traceable Committees for
Publicly Auditable Privacy Revocation".

Edit CONFIG below, then run:   python main.py            (profile "paper")
                         or:   python main.py quick      (small smoke test)
If `python` is not 3.11-3.14, main.py reruns itself with Python 3.12 (else 3.13,
3.11) through the `py` launcher, and installs requirements.txt if needed.
All device-independent settings and results go to ONE file: results.json.
"""
import os
import sys

SUPPORTED = ((3, 12), (3, 13), (3, 11))    # py_arkworks_bls12381 has wheels for these


PY312_INSTALLER = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe"


def _works(cmd, want):
    """True if `cmd` starts a 64-bit Python of version `want`."""
    import subprocess
    try:
        out = subprocess.run(cmd + ["-c", "import sys,struct;print(sys.version_info[0],sys.version_info[1],"
                                          "struct.calcsize('P')*8)"],
                             capture_output=True, text=True, timeout=60).stdout.split()
        return out == [str(want[0]), str(want[1]), "64"]
    except Exception:
        return False


def _find_python(want):
    """Look for Python `want` = (3, x): py launcher, PATH, then the usual install folders."""
    import os
    import shutil
    tag = "%d%d" % want
    cands = []
    local = os.environ.get("LOCALAPPDATA", "")
    for launcher in (shutil.which("py"), os.path.join(local, "Programs", "Python", "Launcher", "py.exe"),
                     os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "py.exe")):
        if launcher and os.path.isfile(launcher):
            cands.append([launcher, "-%d.%d" % want])
    for name in ("python%d.%d" % want, "python%d.%d.exe" % want):
        exe = shutil.which(name)
        if exe:
            cands.append([exe])
    roots = [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Python"),
             os.environ.get("ProgramFiles", r"C:\Program Files"),
             os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
             "C:\\", os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "Local", "Programs", "Python")]
    for root in roots:
        if root:
            cands.append([os.path.join(root, "Python" + tag, "python.exe")])
            cands.append([os.path.join(root, "Python", "Python" + tag, "python.exe")])
    import glob
    cands.append([os.path.join(local, "Microsoft", "WindowsApps", "python%d.%d.exe" % want)])
    cands += [[c] for c in glob.glob(os.path.join(local, "Programs", "Python", "Python" + tag + "*", "python.exe"))]
    seen = set()
    for c in cands:
        key = tuple(c)
        if key in seen:
            continue
        seen.add(key)
        if os.path.isfile(c[0]) and _works(c, want):
            return c
    return None


def _install_python312():
    """Install Python 3.12 for the current user (no admin rights): winget if
    present, else the official python.org installer in quiet mode."""
    import os
    import shutil
    import subprocess
    import tempfile
    if os.name != "nt":
        return
    winget = shutil.which("winget")
    if winget:
        print("installing Python 3.12 with winget (one time) ...", flush=True)
        subprocess.call([winget, "install", "-e", "--id", "Python.Python.3.12", "--scope", "user",
                         "--silent", "--accept-package-agreements", "--accept-source-agreements"])
        if _find_python((3, 12)):
            return
    import urllib.request
    exe = os.path.join(tempfile.gettempdir(), "python-3.12.10-amd64.exe")
    print("downloading the Python 3.12 installer from python.org (one time) ...", flush=True)
    urllib.request.urlretrieve(PY312_INSTALLER, exe)
    print("installing Python 3.12 for this user (one time, about 1-2 minutes) ...", flush=True)
    subprocess.call([exe, "/quiet", "InstallAllUsers=0", "PrependPath=0", "Include_launcher=1",
                     "Include_test=0", "Shortcuts=0"])


def _ensure_python():
    """If started with another Python (for example an older default `python`),
    find Python 3.12 (else 3.13 or 3.11) and rerun this script with it; if none
    is installed, install Python 3.12 first. The child keeps the CPU affinity of
    this process, so the P-core binding stays."""
    import struct
    if sys.version_info[:2] in SUPPORTED + ((3, 14),) and struct.calcsize("P") == 8:
        return
    import subprocess
    here = sys.version_info[:2]
    for want in SUPPORTED:
        cmd = _find_python(want)
        if cmd:
            break
    else:
        try:
            _install_python312()
        except Exception as exc:
            print("automatic installation of Python 3.12 failed: %s" % exc, flush=True)
        cmd, want = _find_python((3, 12)), (3, 12)
    if not cmd:
        sys.exit("Python 3.12 is required, but this is Python %d.%d and Python 3.12 could not be found "
                 "or installed. Install it from %s and run again." % (here + (PY312_INSTALLER,)))
    print("Python %d.%d found (%s); rerunning main.py with it (this Python is %d.%d)."
          % (want + (" ".join(cmd),) + here), flush=True)
    sys.exit(subprocess.call(cmd + [os.path.abspath(sys.argv[0])] + sys.argv[1:]))


def _ensure_packages():
    """Install requirements.txt once if the BLS12-381 package is missing."""
    import importlib
    import os
    import subprocess
    try:
        importlib.import_module("py_arkworks_bls12381")
        return
    except ImportError:
        pass
    req = os.path.join(os.path.dirname(os.path.abspath(__file__)), "requirements.txt")
    print("installing py_arkworks_bls12381 from requirements.txt (one time) ...", flush=True)
    pip = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "-r", req]
    if subprocess.call([sys.executable, "-m", "pip", "--version"], stdout=subprocess.DEVNULL) != 0:
        subprocess.call([sys.executable, "-m", "ensurepip", "--upgrade"])
    if subprocess.call(pip) != 0:
        subprocess.call(pip + ["--user"])
    importlib.invalidate_caches()
    import site
    if site.getusersitepackages() not in sys.path:
        sys.path.append(site.getusersitepackages())


if __name__ == "__main__":
    _ensure_python()
    _ensure_packages()

import json
import platform
import time

from papr_tc import bench, costs, security, experiments, refresh_run
from papr_tc import group as grp

CONFIG = {
    "paper": {
        "seed": 2026,
        # label printed in the paper for timings (edit to your machine)
        "machine_label": "an Intel Core i7-12700H",
        # E1 committee-sampling bounds
        "population_N": 100_000,
        "rhos": [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40],
        "main_n": 100, "main_k_R2": 40, "main_t_z": 50,
        "target_log2": -40,
        # silent (offline) honest members allowed per refresh, as a fraction of n
        "off_frac": 0.05,
        "min_committee_rhos": [0.10, 0.15, 0.20, 0.25, 0.30],
        # E2 functional prototype (small parameters; MPC simulated)
        "functional": {"n": 9, "k": 3, "t_z": 5, "epochs": 3, "trace_runs": 20,
                       "trace_runs_half": 10, "trace_runs_checking": 10, "trace_eps": [1.0, 0.5], "trace_cap": 600},
        "protocol_timing_reps": 10,
        # E3 cost model at deployment sizes: (n, k, t_z)
        "cost_points": [[25, 10, 13], [50, 20, 25], [100, 40, 50], [200, 80, 100], [400, 160, 200]],
        "epochs": 4,
        "trace_eps": 0.5, "trace_delta_log2": -40,
        # E4 micro-benchmarks
        "bench_reps": 400, "bench_msm_size": 400,
        # escrow timing at real ciphertext size (letters = n * epochs)
        "escrow_timing_letters": 400, "escrow_timing_reps": 5,
        # E5 distributed refresh (real messages, no ideal functionality): one
        # measured refresh per (n, k, t_z) with windows of refresh_E epochs, a
        # roll-over run over refreshes > E epochs, and a run with injected faults
        "refresh_E": 4,
        "refresh_points": [[25, 10, 13], [50, 20, 25], [100, 40, 50]],
        "refresh_rollover": {"n": 25, "k": 10, "t_z": 13, "E": 4, "refreshes": 5},
        "refresh_faults": {"n": 9, "k": 3, "t_z": 5, "E": 2},
    },
}
CONFIG["quick"] = dict(CONFIG["paper"])
CONFIG["quick"].update({
    "rhos": [0.10, 0.25], "min_committee_rhos": [0.20],
    "functional": {"n": 7, "k": 2, "t_z": 4, "epochs": 3, "trace_runs": 4, "trace_runs_half": 2,
                   "trace_runs_checking": 2,
                   "trace_eps": [1.0], "trace_cap": 200},
    "protocol_timing_reps": 3, "cost_points": [[100, 40, 50]],
    "bench_reps": 50, "bench_msm_size": 100,
    "escrow_timing_letters": 50, "escrow_timing_reps": 2,
    "refresh_E": 2, "refresh_points": [[9, 3, 5]],
    "refresh_rollover": {"n": 9, "k": 3, "t_z": 5, "E": 2, "refreshes": 3},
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
                 "the paper's, and installing it from requirements.txt failed (see the pip messages above; "
                 "it needs 64-bit Python 3.11-3.14). "
                 "To run anyway, add --allow-fallback.")

    print("E4 micro-benchmarks ...")
    unit = bench.unit_costs(cfg["bench_reps"], cfg["bench_msm_size"], cfg["seed"])
    res["E4_unit_costs"] = unit
    res["E4_escrow_at_size"] = escrow_at_size(cfg["escrow_timing_letters"], cfg["escrow_timing_reps"], cfg["seed"])

    print("E1 committee-sampling bounds ...")
    res["E1_bounds"] = security.bounds_table(cfg["population_N"], cfg["main_n"], cfg["main_k_R2"],
                                             cfg["main_t_z"], cfg["rhos"], cfg.get("off_frac", 0.0))
    res["E1_min_committee"] = [security.min_committee(cfg["population_N"], r, cfg["target_log2"],
                                                      off_frac=cfg.get("off_frac", 0.0))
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

    print("E5 distributed refresh ...")
    import random
    e5 = {"points": [], "E": cfg["refresh_E"]}
    for n, k, tz in cfg["refresh_points"]:
        print(f"   refresh n={n} ...", flush=True)
        e5["points"].append(refresh_run.run_refresh_experiment(n, k, tz, cfg["refresh_E"],
                                                               random.Random(cfg["seed"] + n)))
    ro = cfg["refresh_rollover"]
    print(f"   roll-over n={ro['n']}, {ro['refreshes']} refreshes ...", flush=True)
    e5["rollover"] = refresh_run.run_refresh_experiment(ro["n"], ro["k"], ro["t_z"], ro["E"],
                                                        random.Random(cfg["seed"] + 1), refreshes=ro["refreshes"])
    fd = cfg["refresh_faults"]
    print("   fault-injection run ...", flush=True)
    e5["faults"] = refresh_run.run_fault_demo(fd["n"], fd["k"], fd["t_z"], fd["E"], random.Random(cfg["seed"] + 2))
    print("   attack regression tests ...", flush=True)
    from papr_tc import attack_tests
    e5["attack_tests"] = attack_tests.run_attack_tests()
    res["E5_refresh"] = e5

    res["paper_numbers"] = paper_numbers(res)
    res["runtime_s"] = time.time() - t0
    res["machine_note"] = f"{platform.system()} {platform.machine()} python {platform.python_version()} (device-dependent: timings only)"
    with open("results.json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    print(json.dumps(res["paper_numbers"], indent=2))
    print(f"done in {res['runtime_s']:.1f} s -> results.json")


def e1_numbers(res):
    """The paper numbers of the committee-sampling bounds (E1, machine-independent)."""
    pn = {}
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


def bounds_only(profile: str):
    """Recompute only the machine-independent sampling bounds (E1) -> results-bounds.json."""
    cfg = CONFIG[profile]
    res = {"profile": profile, "config": cfg, "kind": "bounds-only"}
    res["E1_bounds"] = security.bounds_table(cfg["population_N"], cfg["main_n"], cfg["main_k_R2"],
                                             cfg["main_t_z"], cfg["rhos"], cfg.get("off_frac", 0.0))
    res["E1_min_committee"] = [security.min_committee(cfg["population_N"], r, cfg["target_log2"],
                                                      off_frac=cfg.get("off_frac", 0.0))
                               for r in cfg["min_committee_rhos"]]
    res["paper_numbers_E1"] = e1_numbers(res)
    with open("results-bounds.json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    print(json.dumps(res["paper_numbers_E1"], indent=2))
    print("done -> results-bounds.json")


def costs_only(profile: str):
    """Re-measure the unit costs (E4) and recompute the cost model (E3) -> results-costs.json.
    Takes about a minute; the refresh (E5) and the other experiments are not rerun."""
    cfg = CONFIG[profile]
    t0 = time.time()
    res = {"profile": profile, "config": cfg, "kind": "costs-only", "backend": grp.BACKEND,
           "machine_label": cfg.get("machine_label", platform.platform()),
           "python": platform.python_version()}
    if "fallback" in grp.BACKEND:
        sys.exit("BLS12-381 package not found; the cost run needs it.")
    print("E4 micro-benchmarks ...")
    unit = bench.unit_costs(cfg["bench_reps"], cfg["bench_msm_size"], cfg["seed"])
    res["E4_unit_costs"] = unit
    res["E4_escrow_at_size"] = escrow_at_size(cfg["escrow_timing_letters"], cfg["escrow_timing_reps"], cfg["seed"])
    print("E3 cost model ...")
    res["E3_costs"] = [costs.sizes_and_costs(n, k, tz, cfg["epochs"],
                                             unit["element_bytes"], unit["scalar_bytes"], unit,
                                             cfg["trace_eps"], cfg["trace_delta_log2"])
                       for n, k, tz in cfg["cost_points"]]
    res["paper_numbers_costs"] = cost_numbers(res)
    res["runtime_s"] = time.time() - t0
    with open("results-costs.json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    print(json.dumps(res["E4_unit_costs"], indent=2))
    print(f"done in {res['runtime_s']:.1f} s -> results-costs.json")


def recompute_costs(path: str):
    """Recompute the cost model (E3) from the unit costs (E4) stored in an existing
    results-costs file, without new timing; writes <name>-recomputed.json."""
    with open(path, encoding="utf-8") as fh:
        res = json.load(fh)
    cfg = res["config"]
    unit = res["E4_unit_costs"]
    res["E3_costs"] = [costs.sizes_and_costs(n, k, tz, cfg["epochs"],
                                             unit["element_bytes"], unit["scalar_bytes"], unit,
                                             cfg["trace_eps"], cfg["trace_delta_log2"])
                       for n, k, tz in cfg["cost_points"]]
    res["paper_numbers_costs"] = cost_numbers(res)
    res["recomputed_from"] = os.path.basename(path)
    out = path[:-5] + "-recomputed.json" if path.endswith(".json") else path + "-recomputed.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    print(f"done -> {out}")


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
    pn["mixed_format_epoch_counts"] = t["mixed"]["format_epoch_counts"]
    pn["mixed_mean_accused_by_format_epoch"] = t["mixed"]["mean_accused_by_format_epoch"]
    h = f.get("tracing_half_eps0", {}).get("summary", {})
    if h and h["single"]["runs"] + h["mixed"]["runs"] > 0:
        pn["half_eps0_runs"] = h["single"]["runs"] + h["mixed"]["runs"]
        pn["half_eps0_caught"] = h["single"]["caught_at_least_one"] + h["mixed"]["caught_at_least_one"]
        pn["half_eps0_honest_accusations"] = h["single"]["honest_accused"] + h["mixed"]["honest_accused"]
        pn["honest_accusations_all"] = pn["honest_accusations"] + pn["half_eps0_honest_accusations"]
    if "framing_P2" in f:
        pn["P2_victim_framed"] = f["framing_P2"]["victim_accused"]
    c = f.get("tracing_checking", {}).get("summary")
    if c and c["with_proofs"]["runs"] > 0:
        pn["checking_runs"] = c["with_proofs"]["runs"]
        pn["checking_caught_with_proofs"] = c["with_proofs"]["caught_at_least_one"]
        pn["checking_caught_without_proofs"] = c["without_proofs"]["caught_at_least_one"]
        pn["checking_honest_accusations"] = c["with_proofs"]["honest_accused"] + c["without_proofs"]["honest_accused"]
    if "expiry_rule" in f:
        rr = f["expiry_rule"]
        pn["expiry_rule_ok"] = rr["valid_served"] and rr["trapdoor_copy_verifies"] and not rr["trapdoor_copy_served"] and rr.get("rogue_sum_rejected", False)
    pn.update(cost_numbers(res))
    pn.update(e1_numbers(res))
    e5 = res.get("E5_refresh")
    if e5:
        for r in e5["points"]:
            pn[f"refresh_n{r['n']}"] = {
                "checks_pass": r["all_checks_pass"],
                "MB_per_member": round(r["old_member_bytes_mean"] / 2**20, 2),
                "cpu_s_per_member": round(r["old_member_cpu_s_total_mean"], 1),
                "cpu_s_own": round(r["old_member_cpu_s_own_mean"], 2),
                "cpu_s_public": round(r["old_member_cpu_s_public"], 1),
                "public_share_of_cpu": round(r["old_member_cpu_s_public"] / r["old_member_cpu_s_total_mean"], 3),
                "new_member_cpu_s": round(r["new_member_cpu_s_total_mean"], 1),
                "new_member_MB": round(r["new_member_bytes_mean"] / 2**20, 2),
                "wall_s": round(r["wall_s_last_refresh"], 1)}
        pn["refresh_rollover_epochs"] = e5["rollover"]["refreshes"] + 1
        pn["refresh_rollover_checks_pass"] = e5["rollover"]["all_checks_pass"]
        pn["refresh_rollover_tau_opened"] = len(e5["rollover"].get("tau_opened", []))
        pn["refresh_faults"] = e5["faults"]
        pn["refresh_attack_tests_passed"] = e5["attack_tests"]["all_passed"]
        pn["refresh_attack_tests"] = e5["attack_tests"]["attack_count"]
    return pn


def cost_numbers(res):
    """The paper numbers of the cost model (E3, from the E4 unit costs)."""
    pn = {}
    for c in res["E3_costs"]:
        pn[f"n{c['n']}"] = {
            "letters": c["letters"],
            "ct_KB": round(c["ct_bytes"] / 1024, 1), "pk_KB": round(c["pk_bytes"] / 1024, 1),
            "L_KB": round(c["L_layer_bytes_per_member_max"] / 1024, 1),
            "L_KB_refresh": round(c["L_layer_bytes_per_member_refresh"] / 1024, 1),
            "escrow_ms": round(c["escrow_s"] * 1e3, 1),
            "escrow_verify_ms": round(c["escrow_verify_s"] * 1e3, 1),
            "refresh_comm_MB": round(c["refresh_comm_bytes_per_member"] / 2**20, 3),
            "trace_fast_calls_per_traitor": c["trace_fast_calls_per_traitor"],
            "trace_fast_T1": c["trace_fast_T1"], "trace_fast_T2": c["trace_fast_T2"],
            "trace_fast_delta_est_log2": round(c["trace_fast_delta_est_log2"], 1),
            "trace_full_single_delta_est_log2": round(c["trace_full_single_delta_est_log2"], 1),
            "trace_full_any_delta_est_log2": round(c["trace_full_any_delta_est_log2"], 1),
            "trace_fast_h_per_traitor": round(c["trace_fast_s_per_traitor"] / 3600, 2),
            "trace_fast_first_calls": c["trace_fast_first_calls"],
            "trace_fast_first_h": round(c["trace_fast_first_s"] / 3600, 2),
            "trace_fast_first_h_proofs": round(c["trace_fast_first_s_proofs"] / 3600, 2),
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
    return pn


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--bounds-only" in sys.argv:
        bounds_only(args[0] if args else "paper")
    elif "--recompute-costs" in sys.argv:
        recompute_costs(args[0])
    elif "--costs-only" in sys.argv:
        costs_only(args[0] if args else "paper")
    else:
        main(args[0] if args else "paper")
