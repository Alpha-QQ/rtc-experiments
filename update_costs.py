"""Bring a results.json from an earlier code version up to date WITHOUT a full rerun.

It keeps everything that the current code would reproduce unchanged (committee
bounds, functional prototype, tracing runs, unit costs exp/multiexp), measures
only the unit costs added later (pairing, hash: a few seconds), recomputes the
cost model (Fischlin proof, Beaver preprocessing, first-traitor tracing) and the
paper numbers, and writes results.json (the old file is kept as results-old.json).

Usage:   python update_costs.py [results.json] [machine label]
"""
import json
import shutil
import sys

import main as M
from papr_tc import bench, costs, group as grp


def update(path="results.json", label=None):
    res = json.load(open(path, encoding="utf-8"))
    if "fallback" in grp.BACKEND:
        sys.exit("BLS12-381 package not found; activate the .venv first (see README).")
    cfg = res["config"]
    unit = res["E4_unit_costs"]
    if unit.get("pairing") is None or "hash" not in unit:   # measure only what the old run lacks
        fresh = bench.unit_costs(cfg["bench_reps"], cfg["bench_msm_size"], cfg["seed"])
        for key in ("hash", "pairing", "pairing_std"):
            unit[key] = fresh[key]
    res["E3_costs"] = [costs.sizes_and_costs(n, k, tz, cfg["epochs"], unit["element_bytes"],
                                             unit["scalar_bytes"], unit, cfg["trace_eps"],
                                             cfg["trace_delta_log2"])
                       for n, k, tz in cfg["cost_points"]]
    res["paper_numbers"] = M.paper_numbers(res)
    if label:
        res["machine_label"] = cfg["machine_label"] = label
    res["updated_by"] = "update_costs.py (cost model recomputed from the run's own unit costs)"
    shutil.copyfile(path, "results-old.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=str)
    n100 = res["paper_numbers"]["n100"]
    print(f"pairing {unit['pairing'] * 1e3:.3f} ms, escrow {n100['escrow_total_ms']} ms, "
          f"refresh {n100['refresh_comm_MB']} MB -> {path} updated")


if __name__ == "__main__":
    update(sys.argv[1] if len(sys.argv) > 1 else "results.json",
           sys.argv[2] if len(sys.argv) > 2 else None)
