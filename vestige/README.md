# Vestige

Coverage-aware evidence engine for penetration test reconnaissance. It reads the
output of tools you already run and answers: **what is still true, what really
went away, and what should I check again?**

Vestige is offline. It parses captured files and never sends a packet. Use it
only on systems you own or are authorised in writing to test.

## The problem

Recon results pile up over days and weeks, from scans with different port lists,
failed requests and filtered ports. Merging them naively goes wrong both ways:

- "everything ever seen" keeps reporting services that are gone;
- "latest report wins" treats *not mentioned* as *fixed*.

DefectDojo's reimport, for example, can close findings that are missing from the
new report, and ndiff compares exactly two Nmap files. Neither is meant to carry
a belief about each fact across many tools and dates.

## Method

1. **Coverage-gated absence.** A capture only counts against a claim if it
   actually examined it: that port, that record type, a 2xx response. Filtered
   ports, SERVFAIL, error pages and hosts that were down prove nothing.
2. **Decaying belief.** Each claim is a two-state Markov chain observed through
   noisy collectors. Without new evidence, belief drifts back towards "unknown".
3. **Repeat discount.** Running the same tool again a minute later adds little.
4. **Hypotheses** are built from claims by rules, with confidence derived from
   the claims' belief.
5. **Re-check planner** ranks checks by expected information gain, weighted by
   the impact of what depends on them, divided by cost.

Formulas and limits: [docs/ALGORITHM.md](docs/ALGORITHM.md).

### What is original and what is not

Established: hidden Markov filtering, decay in trust models, log-likelihood
evidence combination, value of information. Specific to this project: deriving
negative evidence from each tool's real coverage (including Nmap's collapsed
port lists, DNS rcode placement in CNAME chains and HTTP status), the
family-based repeat discount, and tying both to a re-check planner and a diff
that separates *removed* from *not looked at*. A short literature and tool search
found no tool doing this combination; that is not proof none exists.

## Install on Kali

Needs Python 3.10+. No third-party packages.

Run from the source tree, nothing to install, works offline:

    unzip vestige.zip && cd vestige
    python3 -m vestige --help

Or install the `vestige` command in a virtual environment (Kali blocks
system-wide pip). pip fetches the `setuptools` build backend, so this step needs
a connection once:

    python3 -m venv ~/.venvs/vestige
    ~/.venvs/vestige/bin/pip install .
    ~/.venvs/vestige/bin/vestige --version

## Quick start

    ./examples/demo.sh            # fictional target, two assessments, no traffic

Real engagement:

    vestige init acme && export VESTIGE_PROJECT=$PWD/acme
    vestige scope add example.com 203.0.113.0/24
    vestige scope exclude mail.example.com

Capture with the usual tools (these do send traffic, so stay in scope):

    nmap -sV -oX scan.xml 203.0.113.10
    dig www.example.com A > dns.dig
    curl -sS -D www.headers -o /dev/null https://www.example.com/
    openssl s_client -connect www.example.com:443 -servername www.example.com </dev/null 2>/dev/null |
        openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 \
        -ext subjectAltName > www.x509

Analyse:

    vestige import nmap scan.xml
    vestige import dig dns.dig --at 2026-12-31T09:00:00+07:00
    vestige import http www.headers --url https://www.example.com/
    vestige import x509 www.x509 --endpoint www.example.com:443 --at 2026-12-31T09:05:00+07:00
    vestige hypotheses
    vestige next
    vestige snapshot week1
    vestige report -o report.html

Pass `--at` when the file has no timestamp of its own (dig, openssl, name lists,
JSONL). Otherwise the file's modification time is used, which copying can change.

## Command reference

Global options: `-p DIR` (or `$VESTIGE_PROJECT`, default: current directory),
`--debug`, `--version`. Times are ISO 8601; without an offset they are UTC.

| Command | Purpose |
|---|---|
| `init DIR` | Create a project (SQLite database) |
| `scope add\|exclude\|remove\|list [VALUES]` | Domains, IPs, CIDRs. Exclusion wins |
| `import TYPE FILES... [--at T] [--url U] [--endpoint H:P]` | TYPE: `nmap dig http x509 names jsonl` |
| `captures [--remove ID]` | List or delete evidence sources |
| `claims [--status S] [--subject TEXT] [--as-of T] [--json]` | Claims with belief and status |
| `explain ID [--as-of T]` | Every observation behind a claim and its weight |
| `hypotheses [--as-of T] [--json]` | Ranked leads and peer divergence |
| `next [--limit N] [--as-of T] [--json]` | Ranked re-checks with commands (needs scope) |
| `diff --from T\|@N [--to T\|@N] [--json]` | appeared, removed, disputed, decayed, unexamined, persisting |
| `graph [--format dot\|json] [-o FILE]` | Relationship graph |
| `report -o FILE [--format html\|json] [--title T] [--as-of T]` | Report |
| `snapshot LABEL [--as-of T]` | Save an assessment |
| `history` | List snapshots |
| `verify N` | Recompute snapshot N and confirm it matches |
| `config show` / `config set KEY VALUE` | Half-lives, reliabilities, thresholds |
| `rules` | Validate and list rules |

Exit status: 0 success; 1 a file failed to import, `verify` mismatch or `next`
without scope; 2 other errors.

Status values: `confirmed`, `likely`, `unknown`, `doubtful`, `refuted`, `stale`
(was confirmed, has aged), `contested` (recent observations disagree).

### JSONL input

One object per line, to feed in manual checks or other tools:

    {"subject": "203.0.113.10", "predicate": "port", "object": "tcp/8443", "present": false}

`method` is optional (default `manual`) and must be one listed in the config.

### Custom rules

Add `rules.json` to the project directory, same format as
`vestige/data/rules.json`. A rule needs `id`, `title`, `impact` (1-5), `prior`
(0-1], `when` and `verify`.

## Layout

    vestige/
      cli.py          commands, logging (<project>/vestige.log)
      config.py       defaults, validation
      normalize.py    canonical forms, input rejection
      scope.py        authorised targets
      db.py           SQLite storage
      collectors/     nmap, dig, http, x509, names/jsonl parsers
      algorithm.py    CGEF filter and information gain
      engine.py       observations + coverage -> claims
      hypotheses.py   rule matching      data/rules.json
      correlate.py    graph, clusters, peer divergence
      risk.py         confidence x impact x exposure
      planner.py      re-check ranking
      history.py      comparison of two moments
      assess.py       one evaluation pipeline shared by all commands
      report.py       HTML report
    tests/  examples/  bench/  docs/

Data flow: capture file -> collector (observations + coverage) -> SQLite ->
engine/filter -> claims -> hypotheses, correlation -> risk, planner, diff, report.
Beliefs are never stored as truth; they are recomputed from evidence for any
`--as-of` time.

## Known limitations

- Reliabilities, half-lives and rule priors are reasoned defaults, **not
  calibrated against field data**. Treat beliefs as rankings, not frequencies.
- Claims are treated as independent; noisy-AND overstates or understates
  confidence when preconditions are correlated.
- A claim just contradicted by one fresh check reads `contested`, not refuted.
  That is deliberate, and it means confirming a removal can take a second look
  later or by another method.
- Behind load balancers, CDNs or split DNS, different answers can all be true.
- Nmap collapsed ports are only used when the XML says which were closed.
- HTTP coverage assumes the captured URL returned the application's own page.
- dig's `WHEN` line is not parsed (time zone abbreviations are ambiguous).
- Parsers cover the formats above; no Nessus, Burp or testssl import.
- Every claim is re-evaluated on each command. Fine at tens of thousands of
  claims, not designed for millions.
- Tested on Ubuntu 24.04 with Python 3.10 and 3.13, not on a Kali install.

## Roadmap

1. Fit half-lives and error rates from a project's own repeated observations.
2. Vantage points, so internal and external views do not contradict each other.
3. testssl.sh, httpx and Masscan collectors.
4. Joint inference for dependent claims (host up -> port -> service).
5. Signed evidence manifest for client hand-over.

## License

Apache-2.0 (see LICENSE): permissive, with an explicit patent grant.
