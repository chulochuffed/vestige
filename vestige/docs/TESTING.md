# Testing

Run: `python3 -m unittest discover -s tests` and `python3 bench/simulate.py`.

Results below are from an Ubuntu 24.04 container, not Kali and not the target
laptop.

## Unit and end-to-end tests

44 tests, all passing on Python 3.10.20 and 3.13.18. The CLI tests replace
`socket.socket` so that any network use fails them.

## Other checks

- `examples/demo.sh` completed inside a network namespace with no usable
  interface (`unshare -rn`).
- Real captures from `nmap`, `dig` (local BIND zone), `curl` and `openssl`
  against throwaway loopback services imported cleanly. A stopped service was
  reported as disputed after one rescan; a scan that skipped its port did not
  change it.
- `pip install .` in a fresh virtual environment.

## Load

254 hosts, ports 1-1000, four scans (synthetic XML):

```
import 4 scans: 0.37 s, peak 30 MB
claims: 0.75 s, peak 116 MB
16074 claims
```

## Synthetic benchmark

```
trials=20000 seed=1 window=60d checks=0..6 per claim
Brier score (lower is better) / accuracy at 0.5

matched
  union (ever seen)  0.369   0.631
  latest wins        0.234   0.731
  cgef               0.173   0.731
volatile world (half-life 3d)
  union (ever seen)  0.474   0.526
  latest wins        0.378   0.588
  cgef               0.253   0.587
stable world (half-life 90d)
  union (ever seen)  0.171   0.829
  latest wins        0.098   0.868
  cgef               0.119   0.868
noisy sensor
  union (ever seen)  0.401   0.599
  latest wins        0.296   0.670
  cgef               0.209   0.671
```

Reading it honestly: CGEF's classification accuracy is about the same as
"latest result wins". Its gain is in calibration (Brier score): it says how
unsure it is. In the stable world it is **worse** than "latest wins" because its
14-day half-life forgets things that have not changed. Set half-lives to match
the environment. The simulation says nothing about accuracy on real targets.
It also does not exercise coverage gating, which the unit tests cover.

## Bugs found during testing and fixed

- A closed port left its service claim confirmed.
- `diff` mislabelled a contradicted claim and omitted unre-examined ones.
- The planner ignored contested claims that no rule depended on.
- A malformed date in a JSONL row broke every later command.
- An invalid pattern in a user rule passed validation.
- An Nmap port element without a number produced a traceback.
