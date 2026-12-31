# Example output

Captured from `./examples/demo.sh`. All targets and captures are fictional.

```
created project in demo-project
add: example.test
add: 203.0.113.0/24
[1/1] examples/week1.dig: capture 1, 6 observations, 16 coverage records
[1/1] examples/www.headers: capture 2, 4 observations, 4 coverage records
[1/1] examples/shop.headers: capture 3, 5 observations, 4 coverage records
[1/1] examples/admin.headers: capture 4, 2 observations, 4 coverage records
[1/1] examples/api.headers: capture 5, 3 observations, 4 coverage records
[1/1] examples/www.x509: capture 6, 4 observations, 4 coverage records
[1/1] examples/week1.xml: capture 7, 8 observations, 6 coverage records
risk  conf  title                                                         subject                      scope  claims
----  ----  ------------------------------------------------------------  ---------------------------  -----  ---------------------
46.7  0.58  CNAME points at a name that does not exist (possible takeover)  old.example.test             in     b2e8f599c2,feac997751
27.6  0.69  Data store reachable over the network                         203.0.113.10                 in     4371123409
20.8  0.69  Cookie set without Secure on HTTPS                            https://shop.example.test/   in     9105531a0d
17.4  0.87  HTTPS site without Strict-Transport-Security                  https://admin.example.test/  in     b8d52db66a
11.6  0.58  No Content-Security-Policy                                    https://admin.example.test/  in     2ff205fb4d
11.6  0.58  No Content-Security-Policy                                    https://api.example.test/    in     7a61dbaba8
11.6  0.58  No Content-Security-Policy                                    https://shop.example.test/   in     f5d721f1f1
9.9   0.49  Cookie readable by script                                     https://shop.example.test/   in     67588a6fd9
8.9   0.89  Server header discloses a version                             https://admin.example.test/  in     bfee7c9f42
8.9   0.89  Server header discloses a version                             https://api.example.test/    in     4aecca374a
8.9   0.89  Server header discloses a version                             https://shop.example.test/   in     6f36c8081a
8.9   0.89  Server header discloses a version                             https://www.example.test/    in     d5b36d0d06
divergence: https://admin.example.test/ lacks strict-transport-security, set by 3 peers
snapshot @1 saved (36 claims, 12 hypotheses)

== two weeks later, a rescan of ports 22, 443 and 6379 only ==
[1/1] examples/week3.xml: capture 8, 4 observations, 4 coverage records
2026-11-02T12:00:00Z -> 2026-11-16T12:00:00Z

appeared (0)

removed (2)
  4371123409  203.0.113.10  port=tcp/6379  0.06
  5eb644d068  203.0.113.10  service=tcp/6379 Redis key-value store 7.0.11  0.09

disputed (0)

decayed (7)
  ee69c95995  203.0.113.10  port=tcp/8080  0.74
  8ba10a689a  203.0.113.10  service=tcp/8080 Jetty 9.4.51  0.83
  f3935a65d6  admin.example.test  resolves=203.0.113.10  0.62
  cda0af63a8  api.example.test  resolves=203.0.113.10  0.62
  feac997751  retired-app.hosting.example.net  nxdomain=yes  0.62
  1d8abebcdc  shop.example.test  resolves=203.0.113.10  0.62
  83c5d57a2b  www.example.test  resolves=203.0.113.10  0.62

unexamined (19)
  4005df088c  https://admin.example.test/  header=x-content-type-options  0.85
  bfee7c9f42  https://admin.example.test/  server=nginx/1.22.1  0.89
  24665bde38  https://api.example.test/  header=strict-transport-security  0.85
  0ac0e6be6d  https://api.example.test/  header=x-content-type-options  0.85
  4aecca374a  https://api.example.test/  server=nginx/1.22.1  0.89
  67588a6fd9  https://shop.example.test/  cookie-no-httponly=cart  0.85
  9105531a0d  https://shop.example.test/  cookie-no-secure=cart  0.85
  6aa409b11e  https://shop.example.test/  header=strict-transport-security  0.85
  0908ec6161  https://shop.example.test/  header=x-content-type-options  0.85
  6f36c8081a  https://shop.example.test/  server=nginx/1.22.1  0.89
  57e7d6c419  https://www.example.test/  header=content-security-policy  0.85
  cde00b7678  https://www.example.test/  header=strict-transport-security  0.85
  01825ae70e  https://www.example.test/  header=x-content-type-options  0.85
  d5b36d0d06  https://www.example.test/  server=nginx/1.22.1  0.89
  b2e8f599c2  old.example.test  cname=retired-app.hosting.example.net  0.85
  39ab57a487  www.example.test:443  cert-expires=2026-11-30T23:59:59Z  0.94
  b44377f58d  www.example.test:443  cert-fp=ababababababababababababababababababababababababab  0.94
  098196c8af  www.example.test:443  cert-san=shop.example.test  0.94
  3265381282  www.example.test:443  cert-san=www.example.test  0.94

persisting (4)
  b2457ec699  203.0.113.10  port=tcp/22  0.99
  ecddb61a23  203.0.113.10  port=tcp/443  0.99
  9150c27b8d  203.0.113.10  service=tcp/22 OpenSSH 9.2p1  0.98
  240eb250ea  203.0.113.10  service=tcp/443 nginx 1.22.1  0.98

1. old.example.test cname=retired-app.hosting.example.net [confirmed 0.85] gain 0.51 bit, score 1.52
   $ dig old.example.test A > recheck.dig
   for: dangling-cname @ old.example.test
2. https://shop.example.test/ cookie-no-secure=cart [confirmed 0.85] gain 0.48 bit, score 1.01
   $ curl -sS -D recheck.headers -o /dev/null https://shop.example.test/
   for: cookie-no-secure @ https://shop.example.test/
3. https://admin.example.test/ header=strict-transport-security [doubtful 0.16] gain 0.54 bit, score 0.98
   $ curl -sS -D recheck.headers -o /dev/null https://admin.example.test/
   for: missing-hsts @ https://admin.example.test/
4. https://admin.example.test/ header=content-security-policy [doubtful 0.16] gain 0.54 bit, score 0.65
   $ curl -sS -D recheck.headers -o /dev/null https://admin.example.test/
   for: missing-csp @ https://admin.example.test/
5. https://api.example.test/ header=content-security-policy [doubtful 0.16] gain 0.54 bit, score 0.65
   $ curl -sS -D recheck.headers -o /dev/null https://api.example.test/
   for: missing-csp @ https://api.example.test/
(1 claims outside scope were left out)
wrote demo-project/report.html
project: demo-project
```

Why a claim reads the way it does:

```
$ vestige explain 4371 --as-of 2026-11-16T12:00:00Z
203.0.113.10  port = tcp/6379
belief 0.058 (refuted) as of 2026-11-16T12:00:00Z, conflict 0.74

observed              result   method    capture  before  weight  after
--------------------  -------  --------  -------  ------  ------  -----
2026-11-02T09:00:00Z  present  nmap-syn  7        0.500   +4.58   0.990
2026-11-16T09:00:00Z  absent   nmap-syn  8        0.745   -3.90   0.056
```
