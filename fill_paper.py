"""Copy the numbers of results.json into the paper's main.tex.

Usage (after `python main.py`):   python fill_paper.py results.json path\\to\\main.tex
Optional: --bounds results-bounds.json takes the machine-independent sampling
bounds (E1) from `python main.py --bounds-only` instead of results.json.
Optional: --costs results-costs.json takes the unit costs (E4) and the cost
model (E3) from `python main.py --costs-only` instead of results.json.

Only the regions between the %%...-BEGIN / %%...-END markers are rewritten, so
the script can be run again after every new experiment run.
"""
import json
import math
import platform
import re
import sys


def fmt_log(x):
    if x == float("-inf") or x < -999:
        return r"$<\!-999$"
    if x > -0.05:
        return r"$>\!-0.05$"
    return f"${x:.1f}$"


def years(x):
    if x < 1:
        return f"{x:.2g}"
    return f"{x:,.1f}".replace(",", "{,}")


def sci(x):
    e = len(str(int(x))) - 1
    mant = x / 10 ** e
    if round(mant, 1) >= 10:
        mant, e = mant / 10, e + 1
    return f"{mant:.1f}\\times10^{{{e}}}"


def build(res, machine):
    pn = res["paper_numbers"]
    f = res["E2_functional"]
    t = f["tracing"]["summary"]
    nm = res["config"]["main_n"]                               # the example committee size
    main = pn[f"n{nm}"]
    c100 = next(c for c in res["E3_costs"] if c["n"] == nm)   # unrounded values, so text and tables agree
    rho10 = pn["rho0.10"]
    m = {
        "machine": machine,
        "runMin": f"{res.get('runtime_s', 0) / 60:.0f}",
        "pyVer": ".".join(res.get("python", "3.14").split(".")[:2]),
        "rTwoPrivA": f"{{{rho10['R2_privRcorrupt_log2']:.1f}}}",
        "rOnePrivA": f"{{{rho10['R1_privRcorrupt_log2']:.1f}}}",
        "staleOK": "verified" if not f["stale_keys"]["stale_share_decrypts"] else "FAILED",
        "oldCoalOld": "opened" if f["old_coalition"]["opens_old_escrow"] else "did not open",
        "oldCoalNew": "did not open" if not f["old_coalition"]["opens_new_escrow"] else "OPENED",
        "meanAccMixed": f"{pn['mean_accused_mixed']:.1f}",
        "fullStateNew": "opened" if f["full_state_coalition"]["opens_new_escrow"] else "did not open",
        "TOne": f"{main['trace_fast_T1']:,}".replace(",", "{,}"),
        "TTwo": f"{main['trace_fast_T2']:,}".replace(",", "{,}"),
        "dFast": f"{{{main['trace_fast_delta_est_log2']:.1f}}}",
        "dFullS": f"{{{main['trace_full_single_delta_est_log2']:.1f}}}",
        "dFullA": f"{{{main['trace_full_any_delta_est_log2']:.1f}}}",
        "traceRuns": str(t["single"]["runs"] + t["mixed"]["runs"]),
        "honestAcc": str(pn["honest_accusations"]),
        "singleCaught": pn["single_epoch_caught"].replace("/", " of "),
        "meanAccSingle": f"{pn['mean_accused_single']:.1f}",
        "mixedCaught": pn["mixed_epoch_caught"].replace("/", " of "),
        "framingOK": "verified" if pn.get("P2_victim_framed") else "not observed",
        "traceCap": str(res["config"]["functional"]["trace_cap"]),
        "mixFmtOne": str(pn["mixed_format_epoch_counts"].get("1", 0)),
        "mixFmtTwo": str(pn["mixed_format_epoch_counts"].get("2", 0)),
        "mixAccFmtOne": f"{pn['mixed_mean_accused_by_format_epoch'].get('1', 0):.1f}",
        "mixAccFmtTwo": f"{pn['mixed_mean_accused_by_format_epoch'].get('2', 0):.1f}",
        "halfRuns": str(pn.get("half_eps0_runs", 0)),
        "halfCaught": str(pn.get("half_eps0_caught", 0)),
        "halfHonest": str(pn.get("half_eps0_honest_accusations", 0)),
        "ctKBc": f"{c100['ct_bytes'] / 1024:.1f}",
        "escrowMs": f"{c100['escrow_total_s'] * 1e3:.0f}",
        "fischlinMs": f"{c100['escrow_fischlin_s'] * 1e3:.0f}",
        "fastFirstH": f"{main['trace_fast_first_h']:.1f}",
        "fastFirstHProof": f"{main['trace_fast_first_h_proofs']:.1f}" if "trace_fast_first_h_proofs" in main else "[pending]",
        "fastFirstCalls": f"{main['trace_fast_first_calls']:,}".replace(",", "{,}"),
        "preprocMB": f"{c100['refresh_preproc_bytes_per_member'] / 2**20:.1f}",
        # from the unrounded byte count (the rounded paper number would round twice)
        "proofMB": f"{c100['refresh_mult_proof_bytes_per_member'] / 2**20:.2f}",
        "ctCompKB": f"{main['ct_components_KB']:.1f}",
        "ctProofKB": f"{main['ct_proof_KB']:.1f}",
        "escrowCompMs": f"{c100['escrow_s'] * 1e3:.0f}",
        "escrowMeasMs": f"{main['escrow_measured_ms']:.0f}",
        "decFirstH": f"{main['trace_fast_first_calls'] * 0.02 / 3600:.1f}",
        "escAgreePct": f"{math.ceil(abs(c100['escrow_s'] * 1e3 / main['escrow_measured_ms'] - 1) * 100)}",
        "escAgreeDir": "below" if c100['escrow_s'] * 1e3 < main['escrow_measured_ms'] else "above",
        "escAgreeNote": ("so computed escrow times are likely underestimates"
                         if c100['escrow_s'] * 1e3 < main['escrow_measured_ms']
                         else "so this comparison does not bound the error of the computed escrow times"),
        "recPthreeB": f"{main['recovery_p3_B']}",
        "recPfourKB": f"{main['recovery_p4_KB']:.1f}",
        "recVerMs": f"{main['recovery_verify_ms']:.1f}",
        "pairingMs": f"{main['pairing_ms']:.2f}",
        "LKBc": f"{main['L_KB']:.1f}",
        "LKBr": f"{main['L_KB_refresh']:.1f}",
        "commMB": f"{c100['refresh_comm_bytes_per_member'] / 2**20:.1f}",
        "fastCalls": f"{main['trace_fast_calls_per_traitor']:,}".replace(",", "{,}"),
        "fastH": f"{main['trace_fast_h_per_traitor']:.1f}",
        # proof-checking decoders and the expiry rule; "[pending]" if the results file predates them
        "checkRuns": str(pn.get("checking_runs", "[pending]")),
        "checkCaught": str(pn.get("checking_caught_with_proofs", "[pending]")),
        "checkCaughtNo": str(pn.get("checking_caught_without_proofs", "[pending]")),
        "checkHonest": str(pn.get("checking_honest_accusations", "[pending]")),
        "expiryOK": ("[pending]" if "expiry_rule_ok" not in pn else
                     "verified" if pn["expiry_rule_ok"] else "FAILED"),
        "fullSingleY": years(c100["trace_full_single_s"] / (3600 * 24 * 365)),
        "fullAnyY": years(c100["trace_full_any_s"] / (3600 * 24 * 365)),
        # decoder queries of the full tracer, and its time when every test escrow
        # also carries a trapdoor proof (decoders that check proofs)
        "fullSingleCalls": sci(c100["trace_full_single_calls"]),
        "fullAnyCalls": sci(c100["trace_full_any_calls"]),
        "fullSingleYProof": years((c100["trace_full_single_s"] + c100["trace_full_single_calls"]
                                   * c100["escrow_fischlin_s"]) / (3600 * 24 * 365)),
        "fullAnyYProof": years((c100["trace_full_any_s"] + c100["trace_full_any_calls"]
                                * c100["escrow_fischlin_s"]) / (3600 * 24 * 365)),
    }
    e5 = res.get("E5_refresh")
    if e5:
        by_n = {r["n"]: r for r in e5["points"]}
        r100 = by_n.get(nm, e5["points"][-1])
        ro, fd = e5["rollover"], e5["faults"]
        m.update({
            "rfMBc": f"{r100['old_member_bytes_mean'] / 2**20:.1f}",
            "rfCPUc": f"{r100['old_member_cpu_s_total_mean']:.0f}",
            "rfCPUcMin": f"{r100['old_member_cpu_s_total_mean'] / 60:.1f}",
            "rfOwnc": f"{r100['old_member_cpu_s_own_mean']:.1f}",
            "rfPubc": f"{r100['old_member_cpu_s_public']:.0f}",
            "rfNewc": f"{r100['new_member_cpu_s_total_mean']:.0f}",
            "rfWallc": f"{r100['wall_s_last_refresh'] / 60:.0f}",
            "rfAllOK": "passed" if all(r["all_checks_pass"] for r in e5["points"]) else "FAILED",
            "rfRollN": str(ro["n"]), "rfRollE": str(ro["E"]), "rfRollR": str(ro["refreshes"]),
            "rfRollOK": "passed" if ro["all_checks_pass"] else "FAILED",
            "rfRollTau": str(len(ro.get("tau_opened", []))),
            "rfFaultN": str(fd["n"]), "rfFaultOK": "passed" if fd["all_checks_pass"] else "FAILED",
            "rfFaultCompl": str(fd["complaints"]), "rfFaultRes": str(fd["complaints_resolved"]),
            "rfPubPct": f"{100 * r100['old_member_cpu_s_public'] / r100['old_member_cpu_s_total_mean']:.0f}",
            "rfNewMB": f"{r100['new_member_bytes_mean'] / 2**20:.2f}",
            # everything the refresh posts on BB (all members), from the run's per-kind byte counts
            "rfBBGiB": f"{sum(r100['bytes_by_kind'].values()) / 2**30:.2f}",
            "rfFaultBlamed": str(len(fd["blamed"])),
            "rfFaultPthree": str(len(fd.get("p3_members", []))),
            "rfFaultPfour": str(len(fd.get("p4_dealers", []))),
            "rfFaultLate": str(fd.get("late_complaints", 0)),
            "rfAttackN": str(e5["attack_tests"]["attack_count"]),
            "rfAttackOK": "passed" if e5["attack_tests"]["all_passed"] else "FAILED",
        })
    macros = "\n".join(f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in m.items())

    brows = []
    for row in res["E1_bounds"]:
        brows.append(f"{row['rho']:.2f} & {fmt_log(row['PAPR']['privacy_fail'])} & "
                     f"{fmt_log(row['PAPR']['liveness_fail'])} & "
                     f"{fmt_log(row['R1']['privacy_fail_R_corrupt'])} & "
                     f"{fmt_log(row['R2']['privacy_fail_R_corrupt'])} & "
                     f"{fmt_log(row['R2']['liveness_fail'])} & {fmt_log(row['R2']['frame_risk'])} \\\\")
    mrows = [f"{r['rho']:.2f} & \\multicolumn{{6}}{{l}}{{{r['ours_n']} ({r['papr_n']})}} \\\\"
             for r in res["E1_min_committee"]]

    crows = []
    for c in res["E3_costs"]:
        crows.append(
            f"{c['n']} & {c['k']} & {c['t_z']} & {c['ct_bytes'] / 1024:.1f} & {c['escrow_total_s'] * 1e3:.0f} & "
            f"{c['escrow_verify_total_s'] * 1e3:.0f} & {c['refresh_comm_bytes_per_member'] / 2**20:.2f} & "
            f"{c['trace_fast_first_s'] / 3600:.1f}/{c['trace_fast_s_per_traitor'] / 3600:.1f} & "
            f"{years(c['trace_full_single_s'] / (3600 * 24 * 365))} & "
            f"{years(c['trace_full_any_s'] / (3600 * 24 * 365))} \\\\")
    out = {"NUMBERS": macros, "BOUNDS-ROWS": "\n".join(brows),
           "MINN-ROWS": "\n".join(mrows), "COST-ROWS": "\n".join(crows)}
    e5 = res.get("E5_refresh")
    if e5:
        model = {c["n"]: c for c in res["E3_costs"]}
        rrows = []
        for r in e5["points"]:
            mdl = model.get(r["n"])
            mmb = f"{mdl['refresh_comm_bytes_per_member'] / 2**20:.2f}" if mdl else "--"
            rrows.append(
                f"{r['n']} & {r['k']} & {r['t_z']} & {r['old_member_bytes_mean'] / 2**20:.2f} & {mmb} & "
                f"{r['old_member_cpu_s_own_mean']:.1f} & {r['old_member_cpu_s_public']:.1f} & "
                f"{r['old_member_cpu_s_total_mean']:.1f} & {r['new_member_cpu_s_total_mean']:.1f} & "
                f"{r['wall_s_last_refresh'] / 60:.1f} \\\\")
        out["REFRESH-ROWS"] = "\n".join(rrows)
    return out


def main(res_path, tex_path, machine=None, bounds_path=None, costs_path=None):
    res = json.load(open(res_path, encoding="utf-8"))
    if bounds_path:
        b = json.load(open(bounds_path, encoding="utf-8"))
        res["E1_bounds"], res["E1_min_committee"] = b["E1_bounds"], b["E1_min_committee"]
        res["paper_numbers"].update(b["paper_numbers_E1"])
    if costs_path:
        c = json.load(open(costs_path, encoding="utf-8"))
        for key in ("E4_unit_costs", "E4_escrow_at_size", "E3_costs"):
            res[key] = c[key]
        res["paper_numbers"].update(c["paper_numbers_costs"])
    if res.get("profile") != "paper":
        sys.exit(f"{res_path} comes from the '{res.get('profile')}' profile; the paper needs a results.json "
                 "from the full run (python main.py, profile 'paper').")
    machine = machine or res.get("machine_label") or res.get("machine_note", platform.platform()).split(" (")[0]
    blocks = build(res, machine.replace("_", r"\_"))
    tex = open(tex_path, encoding="utf-8").read()
    for name, body in blocks.items():
        pat = re.compile(rf"%%{name}-BEGIN\n.*?%%{name}-END", re.S)
        if not pat.search(tex):
            sys.exit(f"marker %%{name}-BEGIN/END not found in {tex_path}")
        tex = pat.sub(lambda _: f"%%{name}-BEGIN\n{body}\n%%{name}-END", tex)
    open(tex_path, "w", encoding="utf-8").write(tex)
    print(f"updated {tex_path} from {res_path}")


if __name__ == "__main__":
    argv = sys.argv[1:]
    bounds = None
    if "--bounds" in argv:
        i = argv.index("--bounds")
        bounds = argv[i + 1]
        del argv[i:i + 2]
    costs = None
    if "--costs" in argv:
        i = argv.index("--costs")
        costs = argv[i + 1]
        del argv[i:i + 2]
    if len(argv) < 2:
        sys.exit(__doc__)
    main(argv[0], argv[1], argv[2] if len(argv) > 2 else None, bounds, costs)
