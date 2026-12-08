"""Analytic size and cost model. Counts follow the normal path of the protocol
in the paper (no recovery, no complaints). Traffic counts t_z commitments per
sharing, the opened values, the private openings of (a, rho) (2 scalars each),
the multiplication proofs and the Feldman commitments of the new tags; it omits
the encryption overhead of private messages and the per-refresh encryption keys
(refresh_run.py measures both). Times multiply counts by micro-benchmarked unit
costs."""
import math


def hoeffding_trials(precision, tests, delta_log2):
    return math.ceil((math.log(2 * tests) - delta_log2 * math.log(2)) / (2 * precision ** 2))


def sizes_and_costs(n, k, t_z, epochs, elem_b, scalar_b, unit, eps=0.5, delta_log2=-40):
    """unit: measured seconds for 'exp' and 'multiexp_per_elem'."""
    L = n * epochs                                  # letters per escrow (validity window of E epochs)
    out = {"n": n, "k": k, "t_z": t_z, "epochs": epochs, "letters": L}

    # ---------------------------------------------------------------- sizes
    out["pk_bytes"] = (L + 2) * elem_b              # Y_l, X, pk_R
    out["ct_bytes"] = (L + 3) * elem_b                 # c_l, C_0, C_R, C_M (proof added below)
    out["member_key_bytes"] = 2 * scalar_b          # a and rho
    out["commitments_per_epoch_bytes"] = n * elem_b
    out["L_layer_bytes_per_member_max"] = L * scalar_b        # between refreshes: nE tag shares
    out["L_layer_bytes_per_member_refresh"] = (L + n) * scalar_b  # during a refresh: + n new tags

    # ------------------------------------------------------- user-side time
    h = unit.get("hash", 0.0)
    # components, C_0 = g^r, C_R, X^r, pk_R^r'; batched multi-exps; batching hashes
    out["escrow_s"] = (L + 4) * unit["exp"] + 2 * L * unit["multiexp_per_elem"] + (L + 1) * h
    out["escrow_verify_s"] = 2 * L * unit["multiexp_per_elem"] + (L + 1) * h
    # Fischlin transform of the escrow proof (Section "Proof relations"): the
    # multi-exponentiations B, C over the nE letters are computed once (included
    # above); each of the r_F repetitions recomputes the first message of the
    # constant-size AND-composed Sigma protocol (6 G1 exponentiations: C_0, C_R,
    # C_M (3), C = B^r; plus 1 pairing for the Pointcheval-Sanders part) and
    # the prover searches 2^b challenges per repetition (one hash each).
    rF, bF = unit.get("fischlin_r", 16), unit.get("fischlin_b", 8)
    t_pair = unit.get("pairing") or 0.0
    out["fischlin_r"], out["fischlin_b"] = rF, bF
    # The proof is an OR with knowledge of both parts of the trapdoor tau_e (Section
    # "Escrow"): per repetition the prover simulates that branch (g^z T^-c for T^A and
    # T^C, 4 exponentiations) and the verifier recomputes it (4 exponentiations).
    out["escrow_fischlin_s"] = rF * (10 * unit["exp"] + t_pair) + rF * 2 ** bF * unit.get("hash", 0.0)
    out["escrow_fischlin_verify_s"] = 4 * t_pair + rF * (14 * unit["exp"] + t_pair + unit.get("hash", 0.0))  # 4 pairings for the re-randomised PS signature
    out["escrow_total_s"] = out["escrow_s"] + out["escrow_fischlin_s"]
    out["ct_components_bytes"] = (L + 3) * elem_b
    # per repetition: challenge + responses for r, r', sk_P and the PS randomiser (5 scalars),
    # plus the challenge share and the two responses of the trapdoor branch (3 scalars)
    out["ct_proof_bytes"] = rF * 8 * scalar_b + 2 * elem_b  # + re-randomised PS signature
    out["escrow_verify_total_s"] = out["escrow_verify_s"] + out["escrow_fischlin_verify_s"]
    out["ct_bytes"] += rF * 8 * scalar_b + 2 * elem_b  # r_F transcripts + re-randomised PS signature
    out["partdec_s"] = 5 * unit["exp"]
    out["partdec_verify_s"] = 6 * unit["exp"]
    out["combine_s"] = k * unit["multiexp_per_elem"] + 2 * unit["exp"]

    # ---------------------------------------------------- refresh (per epoch)
    # n old keys reshared (VSS) and unscaled (1 mult each); n new keys need an
    # inversion (1 mult + 1 opening) and a rescaling mult; the letter-secret
    # layer of the remaining epochs is proactively reshared.
    # Every multiplication uses a Beaver triple (Section "Blame"): the triple is
    # generated in a preprocessing phase (each dealer deals a random sharing
    # for a and for b and one sharing of its local product: 3 sharings per
    # triple), and the online step opens d = u-a and e = v-b (2 scalars).
    mults = 3 * n
    # tag sharings moved to C_{e+1}: n(E-1) still in use + n new tags of epoch e+E,
    # and the committee parts tau^C of the trapdoors not yet posted: E (one of them
    # is opened in the first round of the next period) + the new one
    l_secrets = L + epochs + 1
    # sharings each party deals: 3 per triple (preprocessing), 1 for its own key
    # (unscale), 1 per tag secret moved, n for the new tags of epoch e+E (GJKR),
    # n random masks u for the n inversions, k-1 random coefficients of f_{e+1},
    # and n Pedersen sharings of (0, 0) that re-randomise each new key's sharing
    # before its private opening (the key commitment A_{e+1,i'} is derived from
    # the Pedersen commitments of the key's sharing, so no extra blinding sharing)
    # (+1: the GJKR sharing of tau^C of the next period)
    deal_count = 3 * mults + 1 + l_secrets + 3 * n + 1 + (k - 1)
    # Pedersen VSS: each of the n recipients receives its share s_i AND its
    # blinding share rho_i (2 scalars), plus t_z public commitments.
    per_sharing_bytes = 2 * n * scalar_b + t_z * elem_b
    out["refresh_mults"] = mults
    out["refresh_L_secrets"] = l_secrets
    out["refresh_preproc_bytes_per_member"] = 3 * mults * per_sharing_bytes
    # Proof of correct multiplication for each triple a member deals in
    # preprocessing: Sigma protocol on Pedersen commitments made non-interactive
    # with Fischlin's transform (r_F repetitions, each with first message T1, T2,
    # a 16-bit challenge and responses z1, z2, z3; 4 exponentiations and 2^b
    # hashes in expectation to prove; to verify, r_F hashes and 2 r_F + 3
    # multi-exponentiation elements in the batched check). The constant-term
    # commitment C0 is counted with the sharing. Opened shares carry
    # their Pedersen randomness and are checked against the commitments (one
    # extra scalar each, verified homomorphically with the share check).
    rF_m, bF_m = unit.get("fischlin_r", 16), unit.get("fischlin_b", 8)
    mproof_b = rF_m * (2 * elem_b + 3 * scalar_b + 2)    # per repetition T1, T2, c, z1, z2, z3 (refresh_run.py)
    out["refresh_mult_proof_bytes_per_member"] = mults * mproof_b
    # openings: d, f per multiplication and one per inversion (share + randomness),
    # and the private opening of each new key's re-randomised sharing (2 scalars)
    # and the opening of tau^C of the period whose escrows expire (share + randomness)
    out["refresh_open_bytes_per_member"] = (2 * mults + n) * 2 * scalar_b + n * 2 * scalar_b + 2 * scalar_b
    # GJKR second phase for the n new tag secrets: each dealer also publishes
    # t_z Feldman commitments per new tag sharing (public value extraction)
    out["refresh_gjkr_extract_bytes_per_member"] = (n + 1) * t_z * elem_b   # + tau^C of the next period
    out["refresh_comm_bytes_per_member"] = (deal_count * per_sharing_bytes + out["refresh_open_bytes_per_member"]
                                            + out["refresh_mult_proof_bytes_per_member"]
                                            + out["refresh_gjkr_extract_bytes_per_member"])
    # Recovery path (not in the normal-path totals above), per event:
    #  P3: each dealer publishes alpha_m(i), beta_m(i) with their randomness for a
    #      failed member i (4 scalars); every verifier evaluates 2 commitment
    #      vectors at i (2 multi-exps of size t_z) per dealer.
    #  P4: for a dealer that fails P3, t_z holders publish their subshares of
    #      alpha_m, beta_m with randomness (4 scalars each); verification as P3.
    out["recovery_p3_bytes_per_dealer_per_failed_member"] = mults * 4 * scalar_b  # all triples of the event
    out["recovery_p4_bytes_per_failed_dealer"] = mults * t_z * 4 * scalar_b
    out["recovery_verify_s_per_subshare_pair"] = 2 * t_z * unit["multiexp_per_elem"]  # per triple
    commit_elems = deal_count * t_z
    verify_elems = n * deal_count * t_z             # verify every received share
    prove_s = mults * rF_m * (4 * unit["exp"] + 2 ** bF_m * h)
    # check every dealer's multiplication proofs (hashes, then one batched check)
    verify_proofs_s = n * mults * (rF_m * h + (2 * rF_m + 3) * unit["multiexp_per_elem"])
    out["refresh_cpu_s_per_member_full_verify"] = (commit_elems + verify_elems) * unit["multiexp_per_elem"] + prove_s + verify_proofs_s
    out["refresh_cpu_s_per_member_optimistic"] = commit_elems * unit["multiexp_per_elem"] + prove_s

    # --------------------------------------------------------------- tracing
    # delta_log2 is the FINAL framing budget of Theorem G4: every estimate gets
    # error delta / (1 + 4L/Delta) with Delta = gamma (fast) or eps/c_max (full).
    gamma = eps / 4
    tests = (3 + math.ceil(math.log2(L))) * L + epochs + 1  # per accusation: p0, binary search, 2 checks; final p0; epoch search
    d_fast = delta_log2 - math.log2(1 + 4 * L / gamma)
    T1 = hoeffding_trials(eps / 16, tests, d_fast)
    T2 = hoeffding_trials(gamma / 8, tests, d_fast)
    # per accused member; plus a one-off search over the E possible creation epochs
    calls_fast = T1 * (1 + math.ceil(math.log2(L))) + 2 * T2
    out["trace_fast_format_search_calls"] = epochs * T1
    per_call_s = (L + 4) * unit["exp"]               # tracer builds one ciphertext (components, C_0, C_R, X^r, pk_R^r')
    out["trace_fast_T1"], out["trace_fast_T2"] = T1, T2
    out["trace_fast_delta_est_log2"] = d_fast
    out["trace_fast_calls_per_traitor"] = calls_fast
    out["trace_fast_s_per_traitor"] = calls_fast * per_call_s
    # first traitor: test-epoch search (E estimates) and the run's final re-estimate of p0
    out["trace_fast_first_calls"] = calls_fast + (epochs + 1) * T1
    out["trace_fast_first_s"] = (calls_fast + (epochs + 1) * T1) * per_call_s
    # against decoders that check proofs every test escrow also carries a Fischlin
    # proof made with the trapdoor (costed as the escrow proof)
    out["trace_fast_first_s_proofs"] = (calls_fast + (epochs + 1) * T1) * (per_call_s + out["escrow_fischlin_s"])
    # full tracer (Theorem 4): estimate all L+1 hybrids to precision
    # eps/(8 c_max); c_max = t_z-1 covers decoders built from keys of one epoch
    # (Theorem 4(ii)), c_max = epochs*(t_z-1) covers every decoder.
    for tag, cmax in (("single", t_z - 1), ("any", epochs * (t_z - 1))):
        d_full = delta_log2 - math.log2(1 + 4 * L * cmax / eps)
        Tf = hoeffding_trials(eps / (8 * cmax), L + 1 + epochs, d_full)
        out[f"trace_full_{tag}_calls"] = (L + 1) * Tf + epochs * T1  # hybrids + test-epoch search
        out[f"trace_full_{tag}_T"] = Tf
        # the test-epoch search reuses T1, whose per-estimate error is 2^d_fast / tests
        out[f"trace_full_{tag}_delta_est_log2"] = math.log2(2 ** d_full + epochs * 2 ** d_fast / tests)
        out[f"trace_full_{tag}_s"] = ((L + 1) * Tf + epochs * T1) * per_call_s
    return out
