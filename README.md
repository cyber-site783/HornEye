# HornEye — Advanced Information Gathering and Reconnaissance Tool

HornEye is an advanced, beginner-friendly **open-source reconnaissance (OSINT)**
tool for websites. Give it a domain and it gathers everything that is publicly
visible about it — basic information, HTTP headers, Geo IP location, DNS
records, SSL/TLS certificate details, common open ports, WHOIS data, and
subdomains — then prints a clean report and saves it to a file.

It is inspired by the terminal style of
[GRIM](https://github.com/nandydark) (Information Gathering and Vulnerability
Fetching Tool), but it goes much further: GRIM covers basic info, headers and
Geo IP; HornEye adds DNS, SSL, ports, WHOIS, subdomains, security-header
checks, JSON output and a saved report. The banner is a **Markhor** — two
spiral horns — instead of a skull.

```
    /\                            /\
   /  \                          /  \
  |    |                        |    |
   \  /                          \  /
    \/                            \/
    /\                            /\
   /  \                          /  \
  |    |                        |    |
   \  /                          \  /
    \/                            \/
     \                          /
      \                        /
       \     (o)      (o)     /
        \       \    /       /
         \       \  /       /
          \       \/       /
           \      /\      /
            \    /  \    /
             \  /    \  /
              \ \/  \/ /
               \  \/  /
                \    /
                 \/
```

> **Safe by design.** HornEye only *reads* public information. It never tries
> to log in, exploit, brute force, or flood a target. Scan only sites you own,
> or public sites that are meant to be scanned. The safe demo target used
> everywhere in this README is `https://example.com`.

## Features

| # | Check | What it does |
|---|-------|--------------|
| 1 | **Basic Info** | Site title, resolved IP address, web server, CMS detection (WordPress, Joomla, Drupal, Ghost, Shopify, Wix), Cloudflare detection, robots.txt (with Disallow count) and sitemap.xml (with URL count) |
| 2 | **HTTP Headers** | Full response-header table, HTTP status, plus a missing-security-headers check: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| 3 | **Geo IP Lookup** | Country, state/region, city, latitude, longitude, ISP, organisation and timezone via the free public ip-api.com JSON API (no key needed) |
| 4 | **DNS Records** | A and AAAA via the system resolver, reverse DNS (PTR), MX / NS / TXT via `dig` (or `nslookup` as a fallback) |
| 5 | **SSL / TLS Certificate** | Protocol version, subject, issuer, expiry date and days left, via a direct TLS handshake |
| 6 | **Open Ports** | Quick, non-intrusive TCP connect check on 10 common ports: 21 FTP, 22 SSH, 25 SMTP, 53 DNS, 80 HTTP, 110 POP3, 143 IMAP, 443 HTTPS, 3306 MySQL, 8080 HTTP-Alt |
| 7 | **WHOIS Lookup** | Registrar and expiry date via a raw socket to port 43, following the IANA referral to the right registrar WHOIS server |
| 8 | **Subdomains** | Subdomain enumeration from the public certificate-transparency log at crt.sh (first 20 shown, total counted) |
| 9 | **Report** | Plain-text report saved to a file, plus a `--json` option for machine-readable output |

## Requirements

- Python 3.8 or newer. **No pip installs, no third-party libraries** — the
  tool uses only the Python standard library (`urllib`, `socket`, `ssl`,
  `argparse`, `json`, `re`, `datetime`, `subprocess`).
- `dig` or `nslookup` on the system for the MX/NS/TXT part of the DNS check
  (optional — the rest of the tool works without them).
- A network connection. Some checks (WHOIS on port 43, direct TLS, crt.sh)
  need direct internet access; see Troubleshooting if you are behind a proxy.

## Quick start

```bash
git clone https://github.com/cyber-site783/horneye.git
cd horneye

# One-command demo against the safe target:
bash demo.sh

# Or scan a site directly:
python3 horneye.py example.com
```

## Interactive menu (GRIM-style)

Run the tool with no arguments and you get the menu:

```text
[?] Enter a site to scan (e.g. example.com): example.com

[A] FOR STARTING THE SCANNING
[B] GO BACK FOR SELECTING OTHER SITE
[Q] QUIT!

[#] CHOOSE AND PUT ANY ONE OPTION: A
```

- **A** — start the scan of the site you entered. The full report prints
  on screen and is saved to `horneye-report.txt`. After the scan you return
  to the menu, so you can scan another site.
- **B** — go back and enter a different site.
- **Q** — quit.

## Non-interactive use

```bash
# Scan one site and save the text report (default: horneye-report.txt)
python3 horneye.py example.com

# Scan a site given as a full URL -- scheme and path are stripped
python3 horneye.py https://example.com/some/page

# Machine-readable output (pure JSON on stdout, saved to report file)
python3 horneye.py example.com --json --output report.json

# Save the report somewhere else
python3 horneye.py example.com --output my-report.txt

# Longer timeouts on a slow network
python3 horneye.py example.com --timeout 15

# Plain output, no ANSI colours (useful when piping to a file)
python3 horneye.py example.com --no-color

# Version
python3 horneye.py --version
```

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `target` | — | Site to scan. Omit it for the interactive menu. |
| `-o`, `--output` | `horneye-report.txt` | Report file to save. |
| `--json` | off | Print and save the report as JSON. |
| `--timeout` | `8` | HTTP timeout in seconds. |
| `--no-color` | off | Disable ANSI colours. Colours are already off when output is piped or saved. |
| `--version` | — | Print the version and exit. |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed (even if some sections fell back gracefully). |
| `1` | Target did not answer HTTP, or the report could not be saved. |
| `2` | Usage error (for example, an invalid domain name). |

## Example output

Real output from `python3 horneye.py example.com`, captured on 2026-11-29
(trimmed). This run happened in a **sandboxed network behind an egress
proxy**, so several sections honestly show their fallbacks instead of faked
values — on a normal network (for example Kali with direct internet) the same
sections return the target's real Geo location, SSL certificate, open ports,
WHOIS data and DNS records. See Troubleshooting for what each fallback means.

```text
[+] Scanning Begins ...
[i] Scanning Site: https://example.com/

BASIC INFO
------------>
[+] Site Title: Example Domain
[+] IP address: 198.18.62.136
[i] IP Note: Private/reserved range -- socket checks may reflect a local proxy, not the target
[+] Web Server: cloudflare
[+] CMS: Could Not Detect
[+] Cloudflare: Detected
[+] Robots File: Could NOT Find robots.txt!
[+] Sitemap File: Could NOT Find sitemap.xml!

HTTP HEADERS
-------------->
[+] Status: HTTP 200
[i] Server: cloudflare
[i] Content-Type: text/html; charset=utf-8
[i] CF-RAY: a6231bbfde82f153-ORD
[i] cf-cache-status: HIT
...
[+] Security Headers Check:
    Strict-Transport-Security: MISSING
    Content-Security-Policy: MISSING
    X-Frame-Options: MISSING
    X-Content-Type-Options: MISSING
    Referrer-Policy: MISSING
    Permissions-Policy: MISSING
    6 of 6 security headers missing.

GEO IP LOOKUP
--------------->
[+] Geo Lookup: Geo lookup failed (reserved range)

DNS RECORDS
------------->
[+] A Records: 198.18.62.136
[+] AAAA Records: None found
[+] MX Records: None found
[+] NS Records: None found
[+] TXT Records: None found
[+] Reverse DNS (PTR): example.com
[i] Note: No MX/NS/TXT records returned -- outbound DNS queries may be
limited in this environment (sandbox/proxy). On a normal network these
records are usually returned.

SSL / TLS CERTIFICATE
----------------------->
[+] Certificate: Not available -- SSLError: [SSL: WRONG_VERSION_NUMBER]
wrong version number

OPEN PORTS (COMMON SERVICES)
------------------------------>
[+] Open Ports: Port check skipped -- 198.18.62.136 is a private/reserved
address (sandbox/proxy network). Here every TCP connect succeeds, so the
result would be meaningless. On a normal network this check runs against
the target's real public IP.

WHOIS LOOKUP
-------------->
[+] WHOIS: WHOIS port 43 unreachable (blocked in this environment, or no
network to whois servers).

SUBDOMAINS (crt.sh)
--------------------->
[+] Total Found: 8
    *.example.com
    dev.example.com
    emudhra-lab.example.com
    example.com
    m.example.com
    products.example.com
    support.example.com
    www.example.com
```

(The IP above is the sandbox resolver's address, not example.com's real
public IP. The Geo API itself was verified working separately — a lookup of
example.com's real public IP returned country United Kingdom, city London.)

## How each check works

- **Basic Info** — the homepage is fetched with `urllib` (HTTPS first, then
  HTTP). The title comes from the `<title>` tag, the server from the `Server`
  header, the CMS from fingerprints such as `wp-content` (WordPress),
  `/media/jui/` (Joomla) or `sites/default/files` (Drupal), and Cloudflare
  from the `Server` header or any `CF-*` header.
- **Security headers** — the six headers above are looked up in the homepage
  response. A missing header is a finding, not an error: it means the site
  does not ask browsers for that protection.
- **Geo IP** — a single GET to `http://ip-api.com/json/<ip>` (free, no key).
  If the API refuses the IP (for example a reserved range) the section says
  so instead of inventing a location.
- **DNS** — A/AAAA come from the system resolver; MX/NS/TXT come from `dig`
  (or `nslookup`). If the resolver returns nothing at all, the report says
  the queries may be limited in that environment.
- **SSL** — a direct TLS handshake with the target on port 443, reading the
  certificate with `ssl.getpeercert()`. Behind a proxy that intercepts TLS
  this fails honestly with the real error.
- **Open ports** — a short (1 second) TCP connect to each common port. If the
  target resolves to a private/reserved address, the check is **skipped** on
  purpose: in proxied networks every connect succeeds, so the result would be
  meaningless.
- **WHOIS** — a raw socket to `whois.iana.org:43`, then the referral server
  it names, parsing registrar and expiry date.
- **Subdomains** — `https://crt.sh/?q=%.example.com&output=json`, unique
  names only, first 20 shown.

## Project structure

```text
horneye/
├── horneye.py            # the whole tool (stdlib only)
├── README.md             # this file
├── LICENSE               # MIT
├── .gitignore
├── demo.sh               # one-command demo against example.com
└── examples/
    └── sample-report.txt # real report from the demo run
```

## Legal and ethical use

HornEye is a **defensive, learning** tool. It only reads information that a
site already publishes to the public internet. It does not log in, exploit,
brute force, or overload anything.

- Scan **your own** sites, your own lab, or public demo sites such as
  `example.com`.
- Do **not** scan other people's systems without their written permission.
  Unauthorised scanning can be illegal — in Pakistan, see the Prevention of
  Electronic Crimes Act 2016 (PECA).
- If a site's `robots.txt` asks not to be scanned, respect it.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `Geo lookup failed (reserved range)` | The IP the target resolved to is a private/reserved address (common behind a sandbox proxy). The lookup itself works — try it with a public IP. |
| `Certificate: Not available -- SSLError: WRONG_VERSION_NUMBER` | Direct TLS is intercepted in this environment (proxy). On a normal network the certificate section works. |
| `Port check skipped -- ... private/reserved address` | Deliberate: in proxied networks every TCP connect succeeds, so the check would lie. On a normal network it runs. |
| `WHOIS port 43 unreachable` | Outbound port 43 is blocked in this environment. On a normal network WHOIS works. |
| `crt.sh lookup failed` | crt.sh was unreachable at that moment (it is sometimes slow). Wait and re-run; nothing is cached or faked. |
| `No MX/NS/TXT records returned` | The local resolver is limited (sandbox/proxy). Install or use `dig` on a normal network for full DNS results. |
| No colours in the output | Colours are on only in a real terminal. Piping, `--no-color`, or `NO_COLOR=1` turns them off. |
| `error: file not found` / `python3: can't open file` | Run the command from inside the `horneye` folder (`cd horneye` first). |

## Credits

- Interface style inspired by
  [GRIM](https://github.com/nandydark) by nandydark — Information Gathering
  and Vulnerability Fetching Tool.
- Banner: a Markhor (Pakistan's national animal), drawn from the Markhor
  head logo, in place of GRIM's skull.
- Built by Muhammad Zohaib as a learning project for bug bounty and
  defensive security.

## License

MIT — see `LICENSE`.
