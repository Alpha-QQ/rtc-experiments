"""Copy the numbers of results.json into the paper's main.tex.

Usage (after `python main.py`):   python fill_paper.py results.json path\\to\\main.tex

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
        return f"{x:.2f}"
    return f"{x:,.1f}".replace(",", "{,}")


def build(res, machine):
    pn = res["paper_numbers"]
    f = res["E2_functional"]
    t = f["tracing"]["summary"]
    main = pn["n100"]
    c100 = next(c for c in res["E3_costs"] if c["n"] == 100)   # unrounded values, so text and tables agree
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
        "ctKBc": f"{c100['ct_bytes'] / 1024:.1f}",
        "escrowMs": f"{c100['escrow_total_s'] * 1e3:.0f}",
        "fischlinMs": f"{c100['escrow_fischlin_s'] * 1e3:.0f}",
        "fastFirstH": f"{main['trace_fast_first_h']:.1f}",
        "fastFirstCalls": f"{main['trace_fast_first_calls']:,}".replace(",", "{,}"),
        "preprocMB": f"{c100['refresh_preproc_bytes_per_member'] / 2**20:.1f}",
        "proofMB": f"{main['refresh_proof_MB']:.2f}",
        "ctCompKB": f"{main['ct_components_KB']:.1f}",
        "ctProofKB": f"{main['ct_proof_KB']:.1f}",
        "escrowCompMs": f"{c100['escrow_s'] * 1e3:.0f}",
        "escrowMeasMs": f"{main['escrow_measured_ms']:.0f}",
        "escAgreePct": f"{math.ceil(abs(c100['escrow_s'] * 1e3 / main['escrow_measured_ms'] - 1) * 100)}",
        "recPthreeB": f"{main['recovery_p3_B']}",
        "recPfourKB": f"{main['recovery_p4_KB']:.1f}",
        "recVerMs": f"{main['recovery_verify_ms']:.1f}",
        "pairingMs": f"{main['pairing_ms']:.2f}",
        "LKBc": f"{main['L_KB']:.1f}",
        "LKBr": f"{main['L_KB_refresh']:.1f}",
        "commMB": f"{c100['refresh_comm_bytes_per_member'] / 2**20:.1f}",
        "cpuFull": f"{main['refresh_cpu_s_full_verify']:.0f}",
        "cpuOpt": f"{main['refresh_cpu_s_optimistic']:.1f}",
        "fastCalls": f"{main['trace_fast_calls_per_traitor']:,}".replace(",", "{,}"),
        "fastH": f"{main['trace_fast_h_per_traitor']:.1f}",
        "fullSingleY": years(main["trace_full_single_core_years"]),
        "fullAnyY": years(main["trace_full_any_core_years"]),
    }
    macros = "\n".join(f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in m.items())

    brows = []
    for row in res["E1_bounds"]:
        brows.append(f"{row['rho']:.2f} & {fmt_log(row['PAPR']['privacy_fail'])} & "
                     f"{fmt_log(row['R1']['privacy_fail_R_corrupt'])} & "
                     f"{fmt_log(row['R2']['privacy_fail_R_corrupt'])} & "
                     f"{fmt_log(row['R2']['liveness_fail'])} & {fmt_log(row['R2']['frame_risk'])} \\\\")
    mrows = [f"{r['rho']:.2f} & \\multicolumn{{5}}{{l}}{{{r['ours_n']} ({r['papr_n']})}} \\\\"
             for r in res["E1_min_committee"]]

    crows = []
    for c in res["E3_costs"]:
        crows.append(
            f"{c['n']} & {c['k']} & {c['t_z']} & {c['ct_bytes'] / 1024:.1f} & {c['escrow_total_s'] * 1e3:.0f} & "
            f"{c['escrow_verify_total_s'] * 1e3:.0f} & {c['refresh_comm_bytes_per_member'] / 2**20:.2f} & "
            f"{c['refresh_cpu_s_per_member_optimistic']:.2f}/{c['refresh_cpu_s_per_member_full_verify']:.0f} & "
            f"{c['trace_fast_first_s'] / 3600:.1f}/{c['trace_fast_s_per_traitor'] / 3600:.1f} & "
            f"{years(c['trace_full_single_s'] / (3600 * 24 * 365))} & "
            f"{years(c['trace_full_any_s'] / (3600 * 24 * 365))} \\\\")
    return {"NUMBERS": macros, "BOUNDS-ROWS": "\n".join(brows),
            "MINN-ROWS": "\n".join(mrows), "COST-ROWS": "\n".join(crows)}


def main(res_path, tex_path, machine=None):
    res = json.load(open(res_path, encoding="utf-8"))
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
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
