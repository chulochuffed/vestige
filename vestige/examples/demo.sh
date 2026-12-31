#!/usr/bin/env bash
# Two assessments of a fictional target, two weeks apart. Sends no traffic.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${1:-$(mktemp -d)/demo}"
export PYTHONPATH="$here/.."
v() { python3 -m vestige -p "$work" "$@"; }

v init "$work"
v scope add example.test 203.0.113.0/24
week1=2026-11-02T09:00:00Z
v import dig "$here/week1.dig" --at $week1
for site in www shop admin api; do
    v import http "$here/$site.headers" --url "https://$site.example.test/" --at $week1
done
v import x509 "$here/www.x509" --endpoint www.example.test:443 --at $week1
v import nmap "$here/week1.xml"
v hypotheses --as-of 2026-11-02T12:00:00Z
v snapshot week1 --as-of 2026-11-02T12:00:00Z

echo; echo "== two weeks later, a rescan of ports 22, 443 and 6379 only =="
v import nmap "$here/week3.xml"
v diff --from @1 --to 2026-11-16T12:00:00Z
echo
v next --as-of 2026-11-16T12:00:00Z --limit 5
v report -o "$work/report.html" --as-of 2026-11-16T12:00:00Z
echo "project: $work"
