# RTC experiments (revocation-aware, publicly traceable PAPR committees)

All settings live in `main.py` (CONFIG). All device-independent settings and
results (parameters, means, standard deviations, the exact numbers quoted in
the paper) are written to ONE file: `results.json`.

## Version 2026-11-20b (use this version; do not reuse an older folder)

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

Time and memory of the paper profile on the Intel Core i7-12700H laptop: about
51 minutes (the refresh at n = 100 alone takes about 19 minutes) and up to about
5 GB of RAM. Close other programs.

The numbers in the paper come from `results-laptop-2026-11-20.json` (the run of
this version on that laptop); a new run writes `results.json`.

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
