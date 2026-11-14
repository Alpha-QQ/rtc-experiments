# RTC experiments (revocation-aware, publicly traceable PAPR committees)

All settings live in `main.py` (CONFIG). All device-independent settings and
results (parameters, means, standard deviations, the exact numbers quoted in
the paper) are written to ONE file: `results.json`.

## Version 2026-11-12c (use this version; do not reuse an older folder)

2026-11-12c: adds `results-laptop-2026-11-12.json`, the paper run on the Intel Core i7-12700H laptop (runtime 14 min, Python 3.12.10); `fill_paper.py` also fills the agreement between computed and measured escrow time. No change to the measurement code.

2026-11-12b: `main.py` defaults `machine_label` to the Intel Core i7-12700H laptop and records the Python version; `fill_paper.py` also fills the run time and Python version into the paper. No change to the measurements.

Changes since 2026-11-08:
- `papr_tc/protocol.py`: the batching coefficients of the escrow proof now hash the whole ciphertext (all components, C_0, C_R, C_M); the tracer's estimate count includes the re-estimate of p0 per accusation.
- `papr_tc/costs.py`: refresh traffic counts every sharing a member deals (also the n new tag secrets, the n inversion masks and the k-1 coefficients of the new polynomial), the inversion openings and the partial key commitments; recovery costs are summed over all 3n triples; the escrow proof includes the re-randomised Pointcheval-Sanders signature and the verifier's 4 pairings; batching hashes are counted; the full tracer includes the test-epoch search (also in its statistical error); the tag-layer storage during a refresh (n(E+1) shares) is reported.
- `papr_tc/security.py`: PAPR's threshold is ceil(n/2)+1 (was floor(n/2)+1, which differs for odd n and changed the smallest PAPR committees in Table 3).
- the escrow carries C_0 = g^r, which fixes r before the batching coefficients (it is hashed into them and proven in the escrow proof); verifiers reject B = 1, C_R = 1 or C_0 = 1; the tracer gives decoders only the components, C_0 and C_R. Cost model: one element more, the 3 legacy prototype proof scalars removed (the Fischlin proof covers all relations, 5 scalars per repetition), 6/10 G1 exponentiations per Fischlin repetition for prover/verifier, L+4 exponentiations per tracer query.
- tracer estimate count includes the final re-estimate of p0 (protocol.py and costs.py).
- `results-ryzen-2026-11-11.json`: the run on the AMD Ryzen 7 7700 (2026-11-08) with the cost model and the committee-sampling bounds recomputed by the code above (no timing was re-measured; the functional runs and the escrow measurement are those of the 2026-11-08 code, before the batching change). Superseded by the laptop run.

Machine of the paper run: laptop with an Intel Core i7-12700H (6 performance + 8 efficiency cores, 20 threads), 16 GB RAM, Windows 11 Home 25H2 (build 26200) x64, Python 3.12; all timings single-threaded, process restricted to the performance cores (logical processors 0-11, affinity mask FFF). The paper's numbers are taken from `results-laptop-2026-11-12.json`, the results.json of that run.
Earlier run kept for reference (results-ryzen-2026-11-11.json): AMD Ryzen 7 7700 (8 cores, 16 threads), 32 GB RAM, Windows 11, Python 3.14.
A rerun of the paper profile (same seed) with the code in this folder reproduced every functional outcome and every tracing run of that file.

## Windows (PowerShell), step by step

1. Install Python 3.11, 3.12, 3.13 or 3.14 (64-bit) from https://www.python.org/downloads/ (tick "Add python.exe to PATH").
2. Open PowerShell in this folder (the folder that contains `main.py`).
3. Create and activate a virtual environment:
   ```
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   If activation is blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then retry.
4. Install the BLS12-381 backend:
   ```
   pip install -r requirements.txt
   ```
   Check it: `python -c "import py_arkworks_bls12381"` must print nothing. Without it, `python main.py` now stops at once (the MODP-2048 fallback would take days and is not what the paper reports); `python main.py --allow-fallback` forces it.
5. `main.py` line 20 already has `"machine_label": "an Intel Core i7-12700H"`; change it only on another machine.
   Laptop: plug in the charger, set Windows power mode to "Best performance", close other programs, keep the lid open and disable sleep during the run.
6. Smoke test (about a minute): `python main.py quick`
7. Full run (the paper profile; the tracing campaign takes the longest), restricted to the performance cores of an i7-12700H:
   ```
   cmd /c start /affinity FFF /wait /b .\.venv\Scripts\python.exe main.py
   ```
   (On a CPU without efficiency cores: `python main.py`.)
7b. (Optional) A results file of your own from an older code version can be updated without a full rerun: `python update_costs.py <your results file> "an Intel Core i7-12700H"` (about a minute). This recomputes only the cost model; the functional runs and timings stay those of the older run.
8. Copy the numbers into the paper:
   ```
   python fill_paper.py results-laptop-2026-11-12.json ..\paper\main.tex   (after your own rerun: results.json)
   ```
   Only the blocks between the `%%...-BEGIN` / `%%...-END` markers in `main.tex` are rewritten.

## Layout

- `main.py` – parameters (profiles `paper` and `quick`) and the run order E4, E1, E2, E3.
- `papr_tc/group.py` – group backend (BLS12-381 G1 via arkworks, MODP fallback).
- `papr_tc/shamir.py` – Shamir sharing helpers.
- `papr_tc/protocol.py` – escrow, partial decryption, combine, refresh (MPC as an ideal functionality), decoders, public tracer.
- `papr_tc/experiments.py` – E2 functional tests (correctness, stale keys, tracing campaign, Proposition 2 framing demo).
- `papr_tc/security.py` – E1 exact hypergeometric committee-sampling bounds.
- `papr_tc/costs.py` – E3 analytic size and cost model at deployment sizes.
- `papr_tc/bench.py` – E4 micro-benchmarks.
- `fill_paper.py` – writes results.json numbers into main.tex.
