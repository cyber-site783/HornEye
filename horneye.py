#!/usr/bin/env python3
"""
HornEye -- Advanced Information Gathering and Reconnaissance Tool
==================================================================

HornEye performs safe, public, open-source reconnaissance on a website:
basic information, HTTP headers and security-header checks, Geo IP lookup,
DNS records, SSL/TLS certificate details, common open-port checks, WHOIS
lookup, subdomain enumeration via crt.sh, and a saved report.

It only reads public information. It never tries to log in, exploit, brute
force, or flood a target. Scan only sites you own, or sites that are public
and meant to be scanned (for example https://example.com). Unauthorised
scanning of other people's systems may be illegal -- in Pakistan, see the
Prevention of Electronic Crimes Act 2016 (PECA).

Usage:
    python3 horneye.py                 # interactive GRIM-style menu
    python3 horneye.py example.com     # scan one site, non-interactive
    python3 horneye.py example.com --json --output report.json

Author: Muhammad Zohaib (https://github.com/cyber-site783)
Version: 1.0.0
License: MIT
"""

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
AUTHOR = "Muhammad Zohaib"
GITHUB = "https://github.com/cyber-site783/horneye"
USER_AGENT = "HornEye/1.0 (Advanced Reconnaissance; https://github.com/cyber-site783/horneye)"

# ---------------------------------------------------------------------------
# Colours (GRIM-style terminal look). Disabled when output is not a terminal,
# when --no-color is passed, or when NO_COLOR is set -- so report files and
# piped output stay plain text.
# ---------------------------------------------------------------------------

COLOURS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "orange": "\033[38;5;208m",
    "cyan": "\033[96m",
    "white": "\033[97m",
    "grey": "\033[90m",
}


def use_colour(no_color_flag):
    """Return True when ANSI colours should be used."""
    if no_color_flag:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


class Paint:
    """Tiny colour helper; every method returns plain text when colours are off."""

    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, colour):
        if not self.enabled:
            return text
        code = COLOURS.get(colour, "")
        return code + text + COLOURS["reset"]


# ---------------------------------------------------------------------------
# Banner -- a Markhor head: two tall spiral horns, narrow face, small eyes
# and nose. No skull. Drawn to sit beside the HORN EYE title, GRIM-style.
# ---------------------------------------------------------------------------

MARKHOR_ART = [
    r"    /\                            /\    ",
    r"   /  \                          /  \   ",
    r"  |    |                        |    |  ",
    r"  |    |                        |    |  ",
    r"   \  /                          \  /   ",
    r"    \/                            \/    ",
    r"    /\                            /\    ",
    r"   /  \                          /  \   ",
    r"  |    |                        |    |  ",
    r"  |    |                        |    |  ",
    r"   \  /                          \  /   ",
    r"    \/                            \/    ",
    r"     \                          /       ",
    r"      \                        /        ",
    r"       \     (o)      (o)     /         ",
    r"        \       \    /       /          ",
    r"         \       \  /       /           ",
    r"          \       \/       /            ",
    r"           \      /\      /             ",
    r"            \    /  \    /              ",
    r"             \  /    \  /               ",
    r"              \ \/  \/ /                ",
    r"               \  \/  /                 ",
    r"                \    /                  ",
    r"                 \/                     ",
]

TITLE_HORN = [
    r"██╗  ██╗ ██████╗ ██████╗ ███╗   ██╗",
    r"██║  ██║██╔═══██╗██╔══██╗████╗  ██║",
    r"███████║██║   ██║██████╔╝██╔██╗ ██║",
    r"██╔══██║██║   ██║██╔══██╗██║╚██╗██║",
    r"██║  ██║╚██████╔╝██║  ██║██║ ╚████║",
    r"╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝",
]

TITLE_EYE = [
    r"███████╗██╗   ██╗███████╗",
    r"██╔════╝╚██╗ ██╔╝██╔════╝",
    r"█████╗   ╚████╔╝ █████╗  ",
    r"██╔══╝    ╚██╔╝  ██╔══╝  ",
    r"███████╗   ██║   ███████╗",
    r"╚══════╝   ╚═╝   ╚══════╝",
]

SUBTITLE = [
    "ADVANCED INFORMATION GATHERING AND RECONNAISSANCE TOOL",
    "------X-BY HORNEYE-X------",
    "",
    "Markhor horns. Open-source intel. No exploitation.",
    "https://github.com/cyber-site783/horneye",
]


def banner_lines(paint):
    """Build the banner as plain text lines (art left, title right)."""
    art_width = max(len(line) for line in MARKHOR_ART)
    title = TITLE_HORN + [""] + TITLE_EYE + [""] + SUBTITLE
    lines = []
    for i in range(max(len(MARKHOR_ART), len(title))):
        left = MARKHOR_ART[i] if i < len(MARKHOR_ART) else ""
        right = title[i] if i < len(title) else ""
        lines.append(left.ljust(art_width) + "   " + right)
    return lines


def print_banner(paint):
    """Print the Markhor banner with the HornEye title, GRIM-style."""
    lines = banner_lines(paint)
    for i, line in enumerate(lines):
        if i < len(MARKHOR_ART):
            # Art in orange, title in yellow -- like GRIM's orange skull
            # and yellow title. Split at the art width.
            art_width = max(len(a) for a in MARKHOR_ART)
            left, right = line[:art_width], line[art_width:]
            print(paint(left, "orange") + paint(right, "yellow"))
        else:
            print(paint(line, "yellow"))
    print()


# ---------------------------------------------------------------------------
# Target handling
# ---------------------------------------------------------------------------

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63}(?<!-))*\.?[A-Za-z]{2,}$"
)


def normalize_target(raw):
    """Turn user input into a clean (domain, base_url) pair.

    Accepts 'example.com', 'https://example.com', 'http://example.com/path',
    'www.example.com'. Returns (domain, None) on invalid input.
    """
    if not raw:
        return None
    target = raw.strip().lower()
    target = re.sub(r"^[a-z][a-z0-9+.-]*://", "", target)  # strip scheme
    target = target.split("/")[0]                          # strip path
    target = target.split(":")[0]                          # strip port
    target = target.rstrip(".")
    if target.startswith("www."):
        target = target[4:]
    if not target or not DOMAIN_RE.match(target):
        return None
    return target


def fetch(url, timeout=8):
    """GET a URL with urllib. Returns (status, headers_dict, body_bytes).

    On any error returns (None, {}, b"") and stores the error message in
    fetch.last_error.
    """
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        except Exception:
            body = b""
        fetch.last_error = "HTTP %s" % exc.code
        return exc.code, dict(exc.headers.items()), body
    except Exception as exc:  # timeout, DNS failure, proxy error, ...
        fetch.last_error = "%s: %s" % (type(exc).__name__, exc)
        return None, {}, b""


fetch.last_error = ""


def fetch_json(url, timeout=8):
    """GET a URL and parse the body as JSON. Returns (data, error)."""
    status, _headers, body = fetch(url, timeout=timeout)
    if status is None:
        return None, fetch.last_error
    try:
        return json.loads(body.decode("utf-8", "replace")), ""
    except Exception as exc:
        return None, "Bad JSON from server (%s)" % exc

# ---------------------------------------------------------------------------
# Check 1 -- Basic Info
# ---------------------------------------------------------------------------

CMS_FINGERPRINTS = [
    ("WordPress", ["wp-content", "wp-includes", "wp-json", "WordPress"]),
    ("Joomla", ["media/jui", "Joomla!", "/components/com_"]),
    ("Drupal", ["Drupal.settings", "sites/default/files", "Drupal 7", "Drupal 8",
                "Drupal 9", "Drupal 10", "Drupal 11"]),
    ("Ghost", ["ghost", "Ghost"]),
    ("Shopify", ["cdn.shopify.com", "Shopify"]),
    ("Wix", ["wix.com", "Wix.com"]),
]


def detect_cms(html, headers):
    """Detect a CMS from homepage HTML and headers. Returns a name or ''."""
    text = html or ""
    for name, markers in CMS_FINGERPRINTS:
        for marker in markers:
            if marker in text:
                return name
    generator = ""
    match = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
        text, re.IGNORECASE)
    if match:
        generator = match.group(1).strip()
    powered = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    return generator or powered or ""


def is_cloudflare(headers):
    """True when the response shows Cloudflare in front of the site."""
    server = headers.get("Server", "") or headers.get("server", "")
    if "cloudflare" in server.lower():
        return True
    for key in headers:
        if key.lower().startswith("cf-"):
            return True
    return False


def check_basic_info(domain, timeout):
    """Fetch the homepage and gather title, IP, server, CMS, Cloudflare,
    robots.txt and sitemap.xml."""
    result = {
        "domain": domain, "url": "", "scheme": "", "http_status": None,
        "site_title": "", "ip_address": "", "ip_note": "",
        "web_server": "", "cms": "", "cloudflare": "",
        "robots_txt": "", "robots_disallow_count": 0, "robots_sample": [],
        "sitemap_xml": "", "sitemap_url_count": 0,
    }

    # Resolve the IP first (plain DNS, no HTTP needed).
    try:
        result["ip_address"] = socket.gethostbyname(domain)
        result["ip_note"] = ip_note(result["ip_address"])
    except Exception as exc:
        result["ip_note"] = "DNS resolution failed (%s)" % exc

    # Try HTTPS first, then plain HTTP.
    html = ""
    headers = {}
    for scheme in ("https", "http"):
        url = "%s://%s/" % (scheme, domain)
        status, headers, body = fetch(url, timeout=timeout)
        if status is not None:
            result["scheme"] = scheme
            result["url"] = url
            result["http_status"] = status
            try:
                html = body.decode("utf-8", "replace")
            except Exception:
                html = ""
            break
        result["ip_note"] = result["ip_note"] or fetch.last_error
    if result["http_status"] is None:
        result["site_title"] = "Could not fetch homepage (%s)" % fetch.last_error
        return result, html, headers

    title = re.search(r"<title[^>]*>(.*?)</title>", html,
                      re.IGNORECASE | re.DOTALL)
    result["site_title"] = re.sub(r"\s+", " ", title.group(1)).strip() \
        if title else "No <title> tag found"
    result["web_server"] = headers.get("Server", "") or headers.get("server", "") \
        or "Not disclosed by server"
    result["cms"] = detect_cms(html, headers) or "Could Not Detect"
    result["cloudflare"] = "Detected" if is_cloudflare(headers) else "Not Detected"

    # robots.txt
    robots_status, _rh, robots_body = fetch(
        "%s://%s/robots.txt" % (result["scheme"], domain), timeout=timeout)
    if robots_status == 200 and robots_body:
        text = robots_body.decode("utf-8", "replace")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        disallow = [ln for ln in lines
                    if ln.lower().startswith("disallow:")]
        result["robots_txt"] = "Found (%d lines, %d Disallow rules)" % (
            len(lines), len(disallow))
        result["robots_disallow_count"] = len(disallow)
        result["robots_sample"] = disallow[:5]
    else:
        result["robots_txt"] = "Could NOT Find robots.txt!"

    # sitemap.xml
    sm_status, _sh, sm_body = fetch(
        "%s://%s/sitemap.xml" % (result["scheme"], domain), timeout=timeout)
    if sm_status == 200 and sm_body:
        text = sm_body.decode("utf-8", "replace")
        count = len(re.findall(r"<loc>", text))
        result["sitemap_xml"] = "Found (%d URLs listed)" % count
        result["sitemap_url_count"] = count
    else:
        result["sitemap_xml"] = "Could NOT Find sitemap.xml!"

    return result, html, headers


def ip_note(ip):
    """Short note for an IP address (private/reserved ranges are flagged)."""
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_reserved or addr.is_loopback:
            return "Private/reserved range -- socket checks may reflect " \
                   "a local proxy, not the target"
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Check 2 -- HTTP Headers + missing security headers
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    ("Strict-Transport-Security",
     "Forces HTTPS; missing means the site can be downgraded to HTTP."),
    ("Content-Security-Policy",
     "Limits where content can load from; missing makes XSS easier."),
    ("X-Frame-Options",
     "Stops the page being framed; missing allows clickjacking."),
    ("X-Content-Type-Options",
     "Stops MIME sniffing; missing lets browsers guess content types."),
    ("Referrer-Policy",
     "Controls what the Referer header leaks to other sites."),
    ("Permissions-Policy",
     "Controls access to browser features like camera and microphone."),
]


def check_headers(headers, status):
    """Return (all_headers, security_check) for the homepage response."""
    all_headers = sorted(headers.items())
    security = []
    lower = {k.lower(): v for k, v in headers.items()}
    for name, why in SECURITY_HEADERS:
        value = lower.get(name.lower())
        security.append({
            "header": name,
            "present": value is not None,
            "value": value or "",
            "why_it_matters": why,
        })
    return all_headers, security


# ---------------------------------------------------------------------------
# Check 3 -- Geo IP Lookup (free ip-api.com, no key)
# ---------------------------------------------------------------------------

def check_geo(ip):
    """Look up an IP on ip-api.com. Returns a dict or {'error': ...}."""
    if not ip:
        return {"error": "No IP address to look up."}
    url = ("http://ip-api.com/json/%s?fields=status,message,country,"
           "regionName,city,lat,lon,isp,org,timezone,query" % ip)
    data, error = fetch_json(url, timeout=6)
    if data is None:
        return {"error": "Geo lookup failed (%s)" % error}
    if data.get("status") != "success":
        return {"error": "Geo lookup failed (%s)" % data.get(
            "message", "unknown error")}
    return {
        "ip": data.get("query", ip),
        "country": data.get("country", ""),
        "state": data.get("regionName", ""),
        "city": data.get("city", ""),
        "latitude": data.get("lat", ""),
        "longitude": data.get("lon", ""),
        "isp": data.get("isp", ""),
        "org": data.get("org", ""),
        "timezone": data.get("timezone", ""),
    }


# ---------------------------------------------------------------------------
# Check 4 -- DNS records
# ---------------------------------------------------------------------------

def run_command(cmd, timeout=6):
    """Run a command and return its stdout, or '' on any failure."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        return proc.stdout or ""
    except Exception:
        return ""


def check_dns(domain):
    """A/AAAA via the system resolver, MX/NS/TXT via dig or nslookup."""
    result = {"a_records": [], "aaaa_records": [], "mx_records": [],
              "ns_records": [], "txt_records": [], "ptr": "",
              "tool": "", "note": ""}
    try:
        _name, _aliases, addrs = socket.gethostbyname_ex(domain)
        result["a_records"] = sorted(set(addrs))
    except Exception as exc:
        result["note"] = "A lookup failed (%s)" % exc
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET6)
        result["aaaa_records"] = sorted(
            {info[4][0] for info in infos})
    except Exception:
        pass

    # Reverse DNS for the first A record.
    if result["a_records"]:
        try:
            result["ptr"] = socket.gethostbyaddr(result["a_records"][0])[0]
        except Exception:
            result["ptr"] = ""

    # MX / NS / TXT need a DNS tool; dig is preferred, nslookup is fallback.
    dig = shutil.which("dig")
    nslookup = shutil.which("nslookup")
    if dig:
        result["tool"] = "dig"
        for qtype, key in (("MX", "mx_records"), ("NS", "ns_records"),
                           ("TXT", "txt_records")):
            out = run_command([dig, "+short", domain, qtype])
            result[key] = [ln.strip() for ln in out.splitlines() if ln.strip()]
    elif nslookup:
        result["tool"] = "nslookup"
        out = run_command([nslookup, "-type=MX", domain])
        result["mx_records"] = re.findall(
            r"mail exchanger = (\S+)", out)
        out = run_command([nslookup, "-type=NS", domain])
        result["ns_records"] = re.findall(
            r"nameserver = (\S+)", out)
        out = run_command([nslookup, "-type=TXT", domain])
        result["txt_records"] = [ln.strip() for ln in out.splitlines()
                                 if "text =" in ln]
    else:
        result["tool"] = "none"
        result["note"] = (result["note"] + " | " if result["note"] else "") + \
            "No dig/nslookup on this system -- MX/NS/TXT not checked."
    # A resolver that answers A queries but returns nothing at all for
    # MX/NS/TXT is usually a limited sandbox/proxy resolver, not a domain
    # with no records -- say so instead of silently claiming "none found".
    if result["tool"] in ("dig", "nslookup") and not result["mx_records"] \
            and not result["ns_records"] and not result["txt_records"]:
        result["note"] = (result["note"] + " | " if result["note"] else "") + \
            "No MX/NS/TXT records returned -- outbound DNS queries may be " \
            "limited in this environment (sandbox/proxy). On a normal " \
            "network these records are usually returned."
    return result


# ---------------------------------------------------------------------------
# Check 5 -- SSL/TLS certificate
# ---------------------------------------------------------------------------

def check_ssl(domain, timeout=6):
    """Connect with TLS and read the certificate. Returns a dict."""
    result = {"available": False, "protocol": "", "issuer": "",
              "subject": "", "expiry": "", "days_left": None, "error": ""}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                result["protocol"] = tls.version() or ""
                cert = tls.getpeercert()
                result["available"] = True
                result["issuer"] = ", ".join(
                    "%s=%s" % (k, v)
                    for part in cert.get("issuer", []) for k, v in part)
                result["subject"] = ", ".join(
                    "%s=%s" % (k, v)
                    for part in cert.get("subject", []) for k, v in part)
                expiry = cert.get("notAfter", "")
                result["expiry"] = expiry
                try:
                    exp = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z")
                    exp = exp.replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    result["days_left"] = (exp - now).days
                except Exception:
                    result["days_left"] = None
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
    return result


# ---------------------------------------------------------------------------
# Check 6 -- Common open ports (quick, non-intrusive connect check)
# ---------------------------------------------------------------------------

COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (25, "SMTP"), (53, "DNS"),
    (80, "HTTP"), (110, "POP3"), (143, "IMAP"), (443, "HTTPS"),
    (3306, "MySQL"), (8080, "HTTP-Alt"),
]


def check_ports(ip, timeout=1.0):
    """Try a short TCP connect to each common port. Returns a list of dicts."""
    results = []
    if not ip:
        return results
    for port, service in COMMON_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((ip, port))
            results.append({
                "port": port, "service": service,
                "state": "open" if code == 0 else "closed",
            })
        except Exception:
            results.append({"port": port, "service": service,
                            "state": "error"})
        finally:
            sock.close()
    return results


# ---------------------------------------------------------------------------
# Check 7 -- WHOIS (raw socket, port 43, with IANA referral)
# ---------------------------------------------------------------------------

def whois_query(server, query, timeout=6):
    """Send one WHOIS query and return the raw text, or '' on failure."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall((query + "\r\n").encode("utf-8", "replace"))
            sock.settimeout(timeout)
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 65536:
                    break
            return data.decode("utf-8", "replace")
    except Exception:
        return ""


def check_whois(domain, timeout=6):
    """WHOIS via IANA referral. Returns a dict with registrar/expiry."""
    result = {"registrar": "", "expiry": "", "raw_lines": [], "error": ""}
    text = whois_query("whois.iana.org", domain, timeout=timeout)
    if not text:
        result["error"] = "WHOIS port 43 unreachable (blocked in this " \
                          "environment, or no network to whois servers)."
        return result
    refer = re.search(r"whois:\s*(\S+)", text, re.IGNORECASE)
    if refer:
        detail = whois_query(refer.group(1), domain, timeout=timeout)
        if detail:
            text = detail
    registrar = re.search(r"Registrar:\s*(.+)", text, re.IGNORECASE)
    expiry = re.search(
        r"(?:Registry Expiry Date|Registrar Registration Expiration Date)"
        r":\s*(.+)", text, re.IGNORECASE)
    result["registrar"] = registrar.group(1).strip() if registrar else ""
    result["expiry"] = expiry.group(1).strip() if expiry else ""
    useful = [ln.strip() for ln in text.splitlines()
              if ln.strip() and not ln.strip().startswith("%")
              and not ln.strip().startswith("#")]
    result["raw_lines"] = useful[:12]
    if not result["registrar"] and not result["expiry"]:
        result["error"] = "WHOIS answered but no registrar/expiry found."
    return result


# ---------------------------------------------------------------------------
# Check 8 -- Subdomains via crt.sh (public certificate transparency log)
# ---------------------------------------------------------------------------

def check_subdomains(domain, timeout=12, cap=20):
    """Query crt.sh for certificates of the domain. Returns a dict."""
    result = {"total": 0, "shown": [], "capped": False, "error": ""}
    url = "https://crt.sh/?q=%%25.%s&output=json" % domain
    data, error = fetch_json(url, timeout=timeout)
    if data is None:
        result["error"] = "crt.sh lookup failed (%s)" % error
        return result
    names = set()
    for entry in data:
        value = entry.get("name_value", "")
        for name in value.split("\n"):
            name = name.strip().lower()
            if name and (name == domain or name.endswith("." + domain)):
                names.add(name)
    ordered = sorted(names)
    result["total"] = len(ordered)
    result["shown"] = ordered[:cap]
    result["capped"] = len(ordered) > cap
    return result

# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------

def scan(domain, timeout=8):
    """Run every check and return an ordered results dict."""
    results = {"target": domain, "tool": "HornEye", "version": VERSION,
               "scanned_at_utc": datetime.now(timezone.utc).isoformat()}

    basic, _html, headers = check_basic_info(domain, timeout=timeout)
    results["basic_info"] = basic
    all_headers, security = check_headers(headers, basic.get("http_status"))
    results["http_headers"] = {
        "status": basic.get("http_status"),
        "headers": [{"name": k, "value": v} for k, v in all_headers],
        "security_headers": security,
    }
    results["geo_ip"] = check_geo(basic.get("ip_address", ""))
    results["dns"] = check_dns(domain)
    results["ssl"] = check_ssl(domain)
    # Port check: when the target resolves to a private/reserved address
    # (sandbox/proxy networks), every TCP connect succeeds and the result
    # would be meaningless -- skip it honestly instead of reporting all
    # ports open. On a normal network the check runs against the real IP.
    ip = basic.get("ip_address", "")
    ports_skipped = ""
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_reserved or addr.is_loopback:
            ports_skipped = (
                "Port check skipped -- %s is a private/reserved address "
                "(sandbox/proxy network). Here every TCP connect succeeds, "
                "so the result would be meaningless. On a normal network "
                "this check runs against the target's real public IP." % ip)
    except Exception:
        pass
    results["ports"] = {
        "skipped": ports_skipped,
        "checks": [] if ports_skipped else check_ports(ip),
    }
    results["whois"] = check_whois(domain)
    results["subdomains"] = check_subdomains(domain)
    results["reachable"] = basic.get("http_status") is not None
    return results


# ---------------------------------------------------------------------------
# Terminal output (GRIM-style)
# ---------------------------------------------------------------------------

def section(paint, title):
    """Print a cyan GRIM-style section header."""
    print()
    print(paint(title, "cyan"))
    print(paint("-" * len(title) + "-->", "cyan"))


def line(paint, label, value, marker="+"):
    """Print one '[+] Label: value' line, GRIM-style."""
    print("%s %s: %s" % (paint("[%s]" % marker, "green"), label, value))


def print_report(results, paint):
    """Print the full scan in the GRIM terminal layout."""
    basic = results["basic_info"]
    print(paint("[+] Scanning Begins ...", "green"))
    print("%s Scanning Site: %s" % (
        paint("[i]", "cyan"), basic.get("url") or basic["domain"]))

    # -- 1. Basic Info ------------------------------------------------------
    section(paint, "BASIC INFO")
    line(paint, "Site Title", basic["site_title"])
    line(paint, "IP address", basic["ip_address"] or "Could Not Resolve")
    if basic.get("ip_note"):
        line(paint, "IP Note", basic["ip_note"], marker="i")
    line(paint, "Web Server", basic["web_server"])
    line(paint, "CMS", basic["cms"])
    line(paint, "Cloudflare", basic["cloudflare"])
    line(paint, "Robots File", basic["robots_txt"])
    for rule in basic.get("robots_sample", []):
        print("      %s" % rule)
    line(paint, "Sitemap File", basic["sitemap_xml"])

    # -- 2. HTTP Headers ----------------------------------------------------
    section(paint, "HTTP HEADERS")
    headers = results["http_headers"]
    if headers["status"] is not None:
        line(paint, "Status", "HTTP %s" % headers["status"])
    for item in headers["headers"]:
        print("%s %s: %s" % (paint("[i]", "cyan"), item["name"],
                             item["value"]))
    missing = [s for s in headers["security_headers"] if not s["present"]]
    print()
    print(paint("[+] Security Headers Check:", "green"))
    for item in headers["security_headers"]:
        state = paint("PRESENT", "green") if item["present"] \
            else paint("MISSING", "red")
        value = (" -- " + item["value"]) if item["present"] else ""
        print("    %s: %s%s" % (item["header"], state, value))
    if missing:
        print(paint("    %d of %d security headers missing." % (
            len(missing), len(headers["security_headers"])), "yellow"))

    # -- 3. Geo IP Lookup ---------------------------------------------------
    section(paint, "GEO IP LOOKUP")
    geo = results["geo_ip"]
    if "error" in geo:
        line(paint, "Geo Lookup", geo["error"])
    else:
        line(paint, "IP", geo["ip"])
        line(paint, "Country", geo["country"])
        line(paint, "State", geo["state"])
        line(paint, "City", geo["city"])
        line(paint, "Latitude", str(geo["latitude"]))
        line(paint, "Longitude", str(geo["longitude"]))
        line(paint, "ISP", geo["isp"])
        line(paint, "Organisation", geo["org"])
        line(paint, "Timezone", geo["timezone"])

    # -- 4. DNS Records -----------------------------------------------------
    section(paint, "DNS RECORDS")
    dns = results["dns"]
    line(paint, "A Records",
         ", ".join(dns["a_records"]) or "None found")
    line(paint, "AAAA Records",
         ", ".join(dns["aaaa_records"]) or "None found")
    line(paint, "MX Records",
         ", ".join(dns["mx_records"]) or "None found")
    line(paint, "NS Records",
         ", ".join(dns["ns_records"]) or "None found")
    if dns["txt_records"]:
        for txt in dns["txt_records"][:5]:
            line(paint, "TXT Record", txt)
    else:
        line(paint, "TXT Records", "None found")
    if dns["ptr"]:
        line(paint, "Reverse DNS (PTR)", dns["ptr"])
    if dns.get("note"):
        line(paint, "Note", dns["note"], marker="i")

    # -- 5. SSL / TLS Certificate -------------------------------------------
    section(paint, "SSL / TLS CERTIFICATE")
    cert = results["ssl"]
    if cert["available"]:
        line(paint, "Protocol", cert["protocol"])
        line(paint, "Subject", cert["subject"])
        line(paint, "Issuer", cert["issuer"])
        line(paint, "Expiry Date", cert["expiry"])
        if cert["days_left"] is not None:
            state = "OK" if cert["days_left"] > 30 else "EXPIRING SOON"
            line(paint, "Days Left", "%d (%s)" % (cert["days_left"], state))
    else:
        line(paint, "Certificate", "Not available -- %s" % cert["error"])

    # -- 6. Open Ports ------------------------------------------------------
    section(paint, "OPEN PORTS (COMMON SERVICES)")
    ports = results["ports"]
    if ports.get("skipped"):
        line(paint, "Open Ports", ports["skipped"])
    else:
        checks = ports["checks"]
        open_ports = [p for p in checks if p["state"] == "open"]
        if open_ports:
            for item in checks:
                state = paint("OPEN", "green") if item["state"] == "open" \
                    else paint("closed", "grey")
                print("    %s/%s (%s): %s" % (
                    item["port"], "tcp", item["service"], state))
        else:
            line(paint, "Open Ports",
                 "None of the checked common ports responded")
            for item in checks:
                print("    %s/tcp (%s): closed" % (item["port"], item["service"]))

    # -- 7. WHOIS -----------------------------------------------------------
    section(paint, "WHOIS LOOKUP")
    whois = results["whois"]
    if whois.get("error"):
        line(paint, "WHOIS", whois["error"])
    else:
        line(paint, "Registrar", whois["registrar"] or "Not shown")
        line(paint, "Expiry Date", whois["expiry"] or "Not shown")
        for raw in whois.get("raw_lines", [])[:6]:
            print("      %s" % raw)

    # -- 8. Subdomains ------------------------------------------------------
    section(paint, "SUBDOMAINS (crt.sh)")
    subs = results["subdomains"]
    if subs.get("error"):
        line(paint, "Subdomains", subs["error"])
    else:
        line(paint, "Total Found", str(subs["total"]))
        for name in subs["shown"]:
            print("    %s" % name)
        if subs["capped"]:
            line(paint, "Note",
                 "Showing first %d of %d (see JSON output for all)." % (
                     len(subs["shown"]), subs["total"]), marker="i")

    print()
    print(paint("[+] Scan complete.", "green"))


# ---------------------------------------------------------------------------
# Report files
# ---------------------------------------------------------------------------

def text_report(results):
    """Build the plain-text report (no colours, no ASCII art)."""
    basic = results["basic_info"]
    out = []
    out.append("HornEye -- Advanced Information Gathering Report")
    out.append("=" * 55)
    out.append("Target:        %s" % basic["domain"])
    out.append("Scanned (UTC): %s" % results["scanned_at_utc"])
    out.append("Tool:          HornEye v%s (%s)" % (VERSION, GITHUB))
    out.append("")
    out.append("[1] BASIC INFO")
    out.append("  Site Title:   %s" % basic["site_title"])
    out.append("  URL:          %s" % (basic.get("url") or "n/a"))
    out.append("  HTTP Status:  %s" % basic.get("http_status"))
    out.append("  IP address:   %s" % (basic["ip_address"] or "n/a"))
    if basic.get("ip_note"):
        out.append("  IP Note:      %s" % basic["ip_note"])
    out.append("  Web Server:   %s" % basic["web_server"])
    out.append("  CMS:          %s" % basic["cms"])
    out.append("  Cloudflare:   %s" % basic["cloudflare"])
    out.append("  Robots File:  %s" % basic["robots_txt"])
    for rule in basic.get("robots_sample", []):
        out.append("    %s" % rule)
    out.append("  Sitemap File: %s" % basic["sitemap_xml"])
    out.append("")
    out.append("[2] HTTP HEADERS")
    headers = results["http_headers"]
    for item in headers["headers"]:
        out.append("  %s: %s" % (item["name"], item["value"]))
    out.append("  Security headers:")
    for item in headers["security_headers"]:
        state = "PRESENT" if item["present"] else "MISSING"
        value = (" -- " + item["value"]) if item["present"] else ""
        out.append("    %s: %s%s" % (item["header"], state, value))
    out.append("")
    out.append("[3] GEO IP LOOKUP")
    geo = results["geo_ip"]
    if "error" in geo:
        out.append("  Error: %s" % geo["error"])
    else:
        for key in ("ip", "country", "state", "city", "latitude",
                    "longitude", "isp", "org", "timezone"):
            out.append("  %-10s: %s" % (key.capitalize(), geo[key]))
    out.append("")
    out.append("[4] DNS RECORDS")
    dns = results["dns"]
    out.append("  A:     %s" % (", ".join(dns["a_records"]) or "None found"))
    out.append("  AAAA:  %s" % (", ".join(dns["aaaa_records"]) or "None found"))
    out.append("  MX:    %s" % (", ".join(dns["mx_records"]) or "None found"))
    out.append("  NS:    %s" % (", ".join(dns["ns_records"]) or "None found"))
    out.append("  TXT:   %s" % ("; ".join(dns["txt_records"]) or "None found"))
    if dns["ptr"]:
        out.append("  PTR:   %s" % dns["ptr"])
    if dns.get("note"):
        out.append("  Note:  %s" % dns["note"])
    out.append("")
    out.append("[5] SSL / TLS CERTIFICATE")
    cert = results["ssl"]
    if cert["available"]:
        out.append("  Protocol:   %s" % cert["protocol"])
        out.append("  Subject:    %s" % cert["subject"])
        out.append("  Issuer:     %s" % cert["issuer"])
        out.append("  Expiry:     %s" % cert["expiry"])
        out.append("  Days left:  %s" % cert["days_left"])
    else:
        out.append("  Not available -- %s" % cert["error"])
    out.append("")
    out.append("[6] OPEN PORTS (COMMON SERVICES)")
    ports = results["ports"]
    if ports.get("skipped"):
        out.append("  %s" % ports["skipped"])
    else:
        for item in ports["checks"]:
            out.append("  %s/tcp (%s): %s" % (
                item["port"], item["service"], item["state"]))
    out.append("")
    out.append("[7] WHOIS LOOKUP")
    whois = results["whois"]
    if whois.get("error"):
        out.append("  %s" % whois["error"])
    else:
        out.append("  Registrar:   %s" % (whois["registrar"] or "Not shown"))
        out.append("  Expiry Date: %s" % (whois["expiry"] or "Not shown"))
        for raw in whois.get("raw_lines", [])[:6]:
            out.append("  %s" % raw)
    out.append("")
    out.append("[8] SUBDOMAINS (crt.sh)")
    subs = results["subdomains"]
    if subs.get("error"):
        out.append("  %s" % subs["error"])
    else:
        out.append("  Total found: %d" % subs["total"])
        for name in subs["shown"]:
            out.append("  %s" % name)
        if subs["capped"]:
            out.append("  (Showing first %d of %d; see JSON output for all.)"
                       % (len(subs["shown"]), subs["total"]))
    out.append("")
    out.append("End of report. Generated by HornEye v%s." % VERSION)
    return "\n".join(out) + "\n"


def save_report(results, path, as_json):
    """Save the report to disk. Returns (path, error)."""
    try:
        if as_json:
            content = json.dumps(results, indent=2)
        else:
            content = text_report(results)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path, ""
    except Exception as exc:
        return "", "%s: %s" % (type(exc).__name__, exc)


# ---------------------------------------------------------------------------
# Interactive menu (GRIM-style)
# ---------------------------------------------------------------------------

def interactive(paint, timeout, output, as_json):
    """Banner, ask for a site, then the [A]/[B]/[Q] menu loop."""
    print_banner(paint)
    target = None
    while True:
        if target is None:
            try:
                raw = input(paint("[?] Enter a site to scan "
                                  "(e.g. example.com): ", "cyan"))
            except (EOFError, KeyboardInterrupt):
                print()
                print(paint("Goodbye.", "yellow"))
                return 0
            target = normalize_target(raw)
            if target is None:
                print(paint("[!] That does not look like a valid domain. "
                            "Try again (e.g. example.com).", "red"))
                continue
        print()
        print(paint("[A] FOR STARTING THE SCANNING", "green"))
        print(paint("[B] GO BACK FOR SELECTING OTHER SITE", "white"))
        print(paint("[Q] QUIT!", "red"))
        print()
        try:
            choice = input("[#] CHOOSE AND PUT ANY ONE OPTION: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            print(paint("Goodbye.", "yellow"))
            return 0
        if choice == "a":
            results = scan(target, timeout=timeout)
            print()
            print_report(results, paint)
            path, error = save_report(results, output, as_json)
            if error:
                print(paint("[!] Could not save report: %s" % error, "red"))
            else:
                print(paint("[+] Report saved to %s" % path, "green"))
            print()
        elif choice == "b":
            target = None
            print()
        elif choice == "q":
            print(paint("Goodbye.", "yellow"))
            return 0
        else:
            print(paint("[!] Invalid option. Choose A, B or Q.", "red"))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="horneye",
        description="HornEye -- Advanced Information Gathering and "
                    "Reconnaissance Tool (safe public recon only).")
    parser.add_argument("target", nargs="?",
                        help="site to scan, e.g. example.com "
                             "(no target = interactive menu)")
    parser.add_argument("-o", "--output", default="horneye-report.txt",
                        help="report file to save (default: "
                             "horneye-report.txt)")
    parser.add_argument("--json", action="store_true",
                        help="print and save the report as JSON")
    parser.add_argument("--timeout", type=float, default=8,
                        help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version="HornEye %s" % VERSION)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    paint = Paint(use_colour(args.no_color))

    if not args.target:
        return interactive(paint, args.timeout, args.output, args.json)

    domain = normalize_target(args.target)
    if domain is None:
        print(paint("[!] '%s' does not look like a valid domain." % (
            args.target), "red"), file=sys.stderr)
        return 2

    if args.json:
        # Machine-readable mode: stdout must be pure JSON, so no banner
        # and no status lines on stdout (they go to stderr instead).
        results = scan(domain, timeout=args.timeout)
        print(json.dumps(results, indent=2))
        path, error = save_report(results, args.output, args.json)
        if error:
            print(paint("[!] Could not save report: %s" % error, "red"),
                  file=sys.stderr)
            return 1
        print("[+] Report saved to %s" % path, file=sys.stderr)
        if not results["reachable"]:
            print("[!] Target did not answer HTTP -- some sections are "
                  "empty.", file=sys.stderr)
            return 1
        return 0

    print_banner(paint)
    results = scan(domain, timeout=args.timeout)
    print_report(results, paint)
    path, error = save_report(results, args.output, args.json)
    if error:
        print(paint("[!] Could not save report: %s" % error, "red"),
              file=sys.stderr)
        return 1
    print(paint("[+] Report saved to %s" % path, "green"))
    if not results["reachable"]:
        print(paint("[!] Target did not answer HTTP -- some sections are "
                    "empty.", "yellow"))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
