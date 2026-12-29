# RTC experiments (revocation-aware, publicly traceable PAPR committees)

All settings live in `main.py` (CONFIG). All device-independent settings and
results (parameters, means, standard deviations, the exact numbers quoted in
the paper) are written to ONE file: `results.json`.

## Version 2026-12-24

- Late complaints (`papr_tc/refresh_run.py`): a member of C_{e+1} that was
  offline in the complaint round of the tag-layer resharing complains when it
  comes back, before the handover; the dealer answers as usual. If the dealing
  is discarded, the combined set (the first t_Z verified dealers not
  discarded) is determined again in public and every receiver recomputes its
  shares from the subshares it holds. A confirmation states that all
  subshares of every verified dealer verified, so it stays valid. Nothing is
  run again.
- The fault-injection run adds one such receiver (member 7) and a dealer that
  leaves its late complaint unanswered.
- New test `late_complaint_test` (in the attack tests): one corrupted dealer
  and five offline receivers stall the handover; their late complaints end the
  stall with no rerun and correct states.
- `fill_paper.py` fills `\rfFaultLate`. Timing and cost code is unchanged.
- `results-laptop-2026-12-24.json`: full laptop run of this version.

## Version 2026-12-15b

- The example committee is now n = 99 (t_Z = 50, k = 40), so that
  n = 2 t_Z - 1. CONFIG: `main_n`, the cost point and the refresh point
  (99, 40, 50), and `escrow_timing_letters` = 99 * 4 = 396. The other cost
  points are unchanged.
- `results-bounds.json` holds the sampling bounds for n = 99
  (`python main.py --bounds-only`); the bounds for n = 100 used with the
  earlier results files are kept in `results-bounds-n100.json`.
- `fill_paper.py` takes the example size from `config.main_n`.

## Version 2026-12-15

- `fill_paper.py` also fills the full tracer's decoder queries and its time
  against decoders that check proofs (every test escrow then carries a
  trapdoor proof, costed as the escrow's Fischlin proof). No experiment code
  changed; the results files of 2026-12-08 stay valid.

## Version 2026-12-07b

- The trapdoor of period j is the pair (tau_j^A, tau_j^C) with public
  (T_j^A, T_j^C), and the trapdoor branch of the escrow proof proves knowledge
  of both discrete logarithms (AND of two Schnorr proofs). Knowing only their
  sum gives no proof, so a part posted after the other cannot cancel it. E2
  `expiry_rule.rogue_sum_rejected` checks that proofs which split the sum in
  any way are rejected; `expiry_rule_ok` now includes it.
- tau_j^C is opened in the first round of period j+E, after the escrows of
  period j have expired, by the committee in charge then; until then it moves
  with the tag layer (E+1 sharings per refresh in steady state).
- The prototype deals tau^C of the next period in the GJKR round of the
  refresh; the protocol runs it separately, so that a repeated refresh run
  does not change it. The costs are the same.
- Cost model: one more response scalar per repetition of the escrow proof,
  2 more exponentiations per repetition to prove and to verify.
  The escrow proof and the refresh changed, so the full run must be repeated.

## Version 2026-12-07

- The tracing trapdoor of period j is tau_j = tau_j^A + tau_j^C: the arbiter
  holds tau_j^A, and the committee generates tau_j^C with GJKR (one extra GJKR
  sharing in the online round of each refresh, for the next period), reshares
  it with the tag layer, and opens it when the escrows of period j expire.
  E5 checks that every live tau^C reconstructs to its public T^C and that
  every opened tau^C matches it (`trapdoor_part`; rollover `tau_opened`).
  The cost model adds the E tau^C sharings, the extra GJKR sharing and the
  opening. The refresh changed, so the full run must be repeated.

## Version 2026-12-03

- Tracing trapdoors are per period and the arbiter posts tau of a period only
  when every escrow created in it has expired. Issuers no longer record
  escrows; members and R serve a request only if the escrow proof verifies and
  the escrow has not expired, so a proof made with a posted tau is never
  served. E2 `expiry_rule` checks this (replaces `record_rule`).
- Cost model: the full tracer against keys of one epoch uses c_max = t_Z - 1
  (column "single"); `trace_fast_first_s_proofs` adds the trapdoor proof of
  every test escrow, for decoders that check proofs.
- `--recompute-costs` also accepts a full results.json.

## Version 2026-12-01

- Stop rule: a run that stops when P2 ends no longer adds its failed members
  to R_e (nothing was reconstructed), so it can be repeated. No reported
  number changes; the 2026-11-30 results remain valid.

## Version 2026-11-30b (unit-cost fix)

- The hash and scalar-multiplication unit costs are now timed in batches of
  1000 calls and the median is taken. Timing each sub-microsecond call alone
  let one OS interruption dominate the mean (the 2026-11-30 laptop run gave
  7.3 us per SHA-256 hash, against 0.64 us on 2026-11-20).
- `python main.py --recompute-costs <results-costs file>` recomputes the cost
  model (E3) from the unit costs (E4) already stored in that file, without new
  timing, and writes `<name>-recomputed.json`.
- Escrow proofs are OR-proofs: the escrow relation or knowledge of the
  per-epoch trapdoor tau_e, which the arbiter posts after epoch e ends. Issuers
  record accepted escrows; requests are served only for recorded escrows. The
  tracer proves its test escrows with tau_e, so decoders that check proofs are
  traced too (E2 `tracing_checking`, with a control tracer without proofs).
- `python main.py --costs-only` re-measures only the unit costs (E4) and
  recomputes the cost model (E3) into `results-costs.json` (about a minute);
  `fill_paper.py ... --costs results-costs.json` takes E3/E4 from that file.
- The refresh code (E5) is unchanged from 2026-11-30, so its laptop results
  (`results-laptop-2026-11-30.json`) remain valid.

## Version 2026-11-30

New compared with 2026-11-27 (the distributed refresh changed, so E5 must be rerun):
- The multiplication proofs of P2 use Fischlin's transform (r_F = 16
  repetitions, b = 8, challenges of t_F = 16 bits). Per repetition the proof
  posts T1, T2, a 2-byte challenge and z1, z2, z3; the prover restarts if a
  search finds no zero hash. Verifiers check every hash first and then run one
  batched check, with a per-proof fallback. Refresh traffic and CPU grow
  accordingly (about +0.83 MB per member for n = 100, MB = 2^20 bytes; the
  model gives 0.89 MB of multiplication proofs and 14.9 MB in total).
- Confirmations: after step 5 every member of C_{e+1} posts a confirmation
  once its key matches A_{e+1,i}; erasure and the switch to the new epoch
  happen only after t_z confirmations. With missing confirmations nothing is
  run again and C_e keeps serving.
- Stop rule: a refresh stops when P2 ends if |R_e| >= t_z.
- E5 also reports `stop_rule_test` and `delayed_handover_test`; the attack
  count stays 49.
- costs.py uses the Fischlin proof size and prover/verifier cost.
- Table 2 (sampling bounds) comes from `results-bounds.json`
  (`python main.py --bounds-only`); all other numbers come from `results.json`.

## Version 2026-11-27

New compared with 2026-11-20b (timing experiments unchanged, no rerun needed):
- E1 sampling bounds allow `off_frac` = 0.05 of the committee (n_off =
  floor(n/20), five for n = 100) honest members that are offline or silent in
  preprocessing. They count in the exposure (R1 privacy and framing need fewer
  than t_z - n_off corrupt members) and do not help liveness; PAPR's liveness
  uses the same n_off. Set `off_frac` to 0.0 for the previous figures.
- `python main.py --bounds-only` recomputes only these machine-independent
  bounds (a few seconds) into `results-bounds.json`;
  `python fill_paper.py results.json main.tex --bounds results-bounds.json`
  takes Table 2 from that file and everything else from `results.json`.
- fill_paper.py computes the multiplication-proof traffic from the unrounded
  byte count (0.05 MB for n = 100).

## Version 2026-11-20b

New compared with 2026-11-19 (experiment code unchanged, only the start-up):
- If `python` is not Python 3.11-3.14 (for example Python 3.9), `main.py`
  looks for Python 3.12 (else 3.13, then 3.11): first through the `py`
  launcher, then on PATH, then in the usual install folders
  (`%LOCALAPPDATA%\Programs\Python\Python312`, `C:\Program Files\Python312`,
  `C:\Python312`). If none is found, it installs Python 3.12 for the current
  user (winget, else the official python.org installer in quiet mode; no admin
  rights needed) and reruns itself with it. The rerun keeps the CPU affinity,
  so the P-core binding stays.
- If `py_arkworks_bls12381` is missing, `main.py` installs `requirements.txt`
  once by itself. No virtual environment or manual pip step is needed.

## Version 2026-11-19

New compared with 2026-11-18e:
- Every private message is bound to its context (committee/epoch, round,
  sender, recipient): the context enters the key derivation and the HMAC, so a
  ciphertext copied into another member's post does not decrypt. The context is
  taken from the board's attribution of the post, never from the post itself.
  Two new regression tests: a dealer that reposts an honest dealer's P1 dealing,
  with or without claiming the honest dealer as sender, is blamed.
- The key derivation, the batching coefficients and the multiplication-proof
  challenges carry domain-separation prefixes (the challenge also hashes the
  committee label).
- Posted bytes are unchanged (checked for n = 25: identical to 2026-11-18e).

New in 2026-11-18e compared with 2026-11-12c:
- Setting R2 now uses k = 0.4 n (main example n = 100, k = 40, t_z = 50) in
  E1, E3 and E5.
- New experiment E5 (`papr_tc/refresh_run.py`): preprocessing and refresh run
  as a distributed protocol, with no trusted party. Every member of the old and
  the new committee is a separate object that holds only its own shares and
  keys; messages go through an in-process bulletin board; private messages are
  encrypted (ElGamal KEM on G1, SHAKE-256, HMAC-SHA256) under fresh per-refresh
  keys that are erased afterwards; every share is checked against Pedersen
  commitments.
- Batching coefficients are drawn only after all posts of the round (the
  recipient of a private opening uses its own random coefficients); a failed
  batch is checked item by item and the culprit is blamed.
- Complaints follow the paper's rule everywhere: the accused party publishes
  the share and is blamed only if that share is invalid (also for several wrong
  shares in one dealing, private openings and undecryptable messages). An
  invalid P3 value goes to P4. A Feldman complaint is first checked against the
  dealer's Pedersen commitments; a dealer with a bad Feldman commitment has its
  tag secrets reconstructed in public from verified shares only.
- The number, names and public constant terms of the sharings in every dealing
  round are fixed by the protocol, not by the dealer; constant-term commitments
  that a dealer does not post are taken from the public record. Posts of the
  wrong shape or type (dealings, proofs, openings, complaints, including a
  complaint that repeats an index) are rejected and their senders blamed. Each
  dealing's format is checked once and the result reused.
- The run stops with a clear error (instead of a wrong result) if fewer than t
  valid shares or dealers remain in an opening, a public or private
  reconstruction, P4 or the tag-layer
  resharing, which can happen only if honest participation fails.
- The fault-injection run covers 12 kinds of wrong messages and 3 silent
  members (list in `FAULT_PLAN`); after every refresh the harness checks every
  tag of the window and that expired tags are gone.
- `papr_tc/attack_tests.py`: 49 attack regression tests (n = 9), run as part of
  E5; results.json records each test and `all_passed`.
- The prototype's decoders copy their keys when they are built; the tracing
  campaign adds 10 runs with eps0 = eps/2.

Time and memory of the paper profile on the Intel Core i7-12700H laptop: the
2026-11-20b version took about 51 minutes; the Fischlin proofs add roughly 30 to
60 minutes, mostly in the refresh at n = 100, so expect 1.5 to 2 hours and up
to about 5 GB of RAM. Close other programs.

The paper's numbers come from `results-laptop-2026-12-24.json` (full laptop
run of version 2026-12-24, 96 minutes, all checks and attack tests passed),
which also contains the sampling bounds of `results-bounds.json`. The older
`results-*.json` files are the runs of earlier versions, kept for reference. A
new run writes `results.json`.

## Windows (PowerShell), step by step

1. Unzip into a NEW folder. Open PowerShell in the folder that contains `main.py`.
   Any `python` works (even 3.9): `main.py` finds or installs Python 3.12 by
   itself. An internet connection is needed on the first run.
2. `main.py` line 20 has `"machine_label": "an Intel Core i7-12700H"`; change it only on another machine.
   Laptop: charger plugged in, Windows power mode "Best performance", lid open, sleep disabled.
3. Smoke test (a few minutes): `python main.py quick`
4. Paper run, restricted to the performance cores of the i7-12700H:
   ```
   cmd /c start /affinity FFF /wait /b python main.py
   ```
   It writes `results.json`. Send that file back.

## Layout

- `main.py` – parameters (profiles `paper` and `quick`) and the run order E4, E1, E2, E3, E5 (with the attack tests).
- `papr_tc/group.py` – group backend (BLS12-381 G1 via arkworks, MODP fallback).
- `papr_tc/shamir.py` – Shamir sharing helpers.
- `papr_tc/protocol.py` – escrow, partial decryption, combine, functional refresh (MPC as an ideal functionality), decoders, public tracer.
- `papr_tc/refresh_run.py` – E5 distributed preprocessing and refresh with real messages.
- `papr_tc/attack_tests.py` – E5 attack regression tests (n = 9).
- `papr_tc/experiments.py` – E2 functional tests (correctness, stale keys, tracing campaign, Proposition 2 framing demo).
- `papr_tc/security.py` – E1 exact hypergeometric committee-sampling bounds.
- `papr_tc/costs.py` – E3 analytic size and cost model at deployment sizes.
- `papr_tc/bench.py` – E4 micro-benchmarks.
- `fill_paper.py` – writes results.json numbers into main.tex.
