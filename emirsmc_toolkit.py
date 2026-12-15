#!/usr/bin/env python3
"""
EMIRSMC // All-in-One Security Toolkit
Pure Python 3 (standard library only). Built for Kali Linux.

For systems you OWN or have WRITTEN PERMISSION to test. Active tools
(port scan, banner grab, header check) ask you to confirm first.
"""
import base64, binascii, hashlib, ipaddress, json, os, re, secrets, socket
import ssl, string, sys, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

G, DG, R, C, Y, W, X = "\033[92m", "\033[32m", "\033[91m", "\033[96m", "\033[93m", "\033[97m", "\033[0m"

BANNER = f"""{G}
 ███████╗███╗   ███╗██╗██████╗ ███████╗███╗   ███╗ ██████╗
 ██╔════╝████╗ ████║██║██╔══██╗██╔════╝████╗ ████║██╔════╝
 █████╗  ██╔████╔██║██║██████╔╝███████╗██╔████╔██║██║
 ██╔══╝  ██║╚██╔╝██║██║██╔══██╗╚════██║██║╚██╔╝██║██║
 ███████╗██║ ╚═╝ ██║██║██║  ██║███████║██║ ╚═╝ ██║╚██████╗
 ╚══════╝╚═╝     ╚═╝╚═╝╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝ ╚═════╝
{DG}   all-in-one security toolkit  //  "My crime is that of curiosity."{X}
"""

COMMON_PORTS = {21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",110:"pop3",
    111:"rpcbind",135:"msrpc",139:"netbios",143:"imap",443:"https",445:"smb",993:"imaps",
    995:"pop3s",1433:"mssql",1723:"pptp",3306:"mysql",3389:"rdp",5432:"postgres",
    5900:"vnc",6379:"redis",8000:"http-alt",8080:"http-proxy",8443:"https-alt",27017:"mongodb"}

def ask(p, default=None):
    try:
        v = input(f"{G}{p}{X}{f' [{default}]' if default else ''}: ").strip()
    except EOFError:
        return default or ""
    return v or (default or "")

def info(m): print(f"{C}[*]{X} {m}")
def good(m): print(f"{G}[+]{X} {m}")
def bad(m):  print(f"{R}[-]{X} {m}")

def authorized(target):
    print(f"{Y}[!] Only scan systems you own or have written permission to test.{X}")
    return ask(f"Do you have permission to test {target}? (yes/no)", "no").lower() in ("yes", "y")

def resolve(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        bad(f"Cannot resolve {host}"); return None

# ---------- 1. Port scanner ----------
def parse_ports(s):
    if s in ("", "common"): return sorted(COMMON_PORTS)
    if s == "top1000": return list(range(1, 1001))
    ports = set()
    for part in s.split(","):
        if "-" in part:
            a, b = part.split("-", 1); ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)

def check_port(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except OSError:
        return None

def port_scan():
    host = ask("Target host/IP")
    if not host or not authorized(host): return
    ip = resolve(host)
    if not ip: return
    try:
        ports = parse_ports(ask("Ports (common / top1000 / 1-1024 / 22,80,443)", "common"))
    except ValueError:
        bad("Invalid port list"); return
    info(f"Scanning {host} ({ip}) - {len(ports)} ports")
    with ThreadPoolExecutor(max_workers=200) as ex:
        res = [p for p in ex.map(lambda p: check_port(ip, p, 1.0), ports) if p]
    print(f"\n{G}PORT      STATE   SERVICE{X}")
    for p in res:
        try: svc = COMMON_PORTS.get(p) or socket.getservbyport(p)
        except OSError: svc = "unknown"
        print(f"{p}/tcp".ljust(10) + f"{G}open{X}".ljust(17) + svc)
    good(f"{len(res)} open port(s)") if res else bad("No open ports found")

# ---------- 2. Banner grab ----------
def banner_grab():
    host = ask("Target host/IP")
    if not host or not authorized(host): return
    try: port = int(ask("Port", "80"))
    except ValueError: bad("Invalid port"); return
    try:
        s = socket.create_connection((host, port), timeout=4)
        if port in (443, 8443):
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        if port in (80, 8080, 8000, 443, 8443):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        s.settimeout(3)
        try: data = s.recv(1024).decode(errors="replace").strip()
        except socket.timeout: data = ""
        s.close()
        print(data or "(no banner received)")
    except Exception as e:
        bad(f"Failed: {e}")

# ---------- 3. DNS / IP lookup ----------
def dns_lookup():
    host = ask("Domain or IP")
    if not host: return
    try:
        ipaddress.ip_address(host)
        try: good(f"Reverse: {socket.gethostbyaddr(host)[0]}")
        except OSError: bad("No reverse record")
        return
    except ValueError:
        pass
    try:
        name, alias, ips = socket.gethostbyname_ex(host)
        good(f"Canonical: {name}")
        for a in alias: info(f"Alias: {a}")
        for i in ips: good(f"A: {i}")
        for fam, *_, sa in socket.getaddrinfo(host, None, socket.AF_INET6):
            good(f"AAAA: {sa[0]}")
    except socket.gaierror:
        bad("Lookup failed (no IPv6 or unresolvable)")

# ---------- 4. HTTP header / security check ----------
SEC_HEADERS = ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options",
               "X-Content-Type-Options","Referrer-Policy","Permissions-Policy"]

def header_check():
    url = ask("URL (e.g. https://example.com)")
    if not url: return
    if not url.startswith("http"): url = "https://" + url
    if not authorized(urllib.parse.urlparse(url).netloc): return
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "emirsmc-toolkit"})
        with urllib.request.urlopen(req, timeout=8) as r:
            h = {k.lower(): v for k, v in r.headers.items()}
            good(f"Status: {r.status}")
    except Exception as e:
        bad(f"Failed: {e}"); return
    for k in ("server", "x-powered-by"):
        if k in h: info(f"{k}: {h[k]}")
    print(f"\n{G}Security headers:{X}")
    for s in SEC_HEADERS:
        (good if s.lower() in h else bad)(f"{s}: {'present' if s.lower() in h else 'MISSING'}")

# ---------- 5. Hashing & hash identifier ----------
def hash_text():
    t = ask("Text to hash")
    for a in ("md5", "sha1", "sha256", "sha512", "blake2b"):
        print(f"{C}{a.ljust(8)}{X} {hashlib.new(a, t.encode()).hexdigest()}")

def hash_file():
    p = ask("File path")
    try:
        data = open(os.path.expanduser(p), "rb").read()
    except OSError as e:
        bad(e); return
    for a in ("md5", "sha1", "sha256"):
        print(f"{C}{a.ljust(8)}{X} {hashlib.new(a, data).hexdigest()}")

def hash_id():
    h = ask("Hash to identify").strip()
    types = {32:"MD5 / NTLM / MD4", 40:"SHA-1", 56:"SHA-224", 64:"SHA-256 / BLAKE2s",
             96:"SHA-384", 128:"SHA-512 / BLAKE2b"}
    if re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) in types:
        good(f"Possible: {types[len(h)]}")
    elif h.startswith(("$2a$", "$2b$", "$2y$")): good("bcrypt")
    elif h.startswith("$6$"): good("SHA-512 crypt (Linux shadow)")
    elif h.startswith("$5$"): good("SHA-256 crypt")
    elif h.startswith("$1$"): good("MD5 crypt")
    elif h.startswith("$argon2"): good("Argon2")
    else: bad("Unknown hash format")

# ---------- 6. Encoder / decoder ----------
def codec():
    print("1 base64 enc  2 base64 dec  3 hex enc  4 hex dec  5 URL enc  6 URL dec  7 ROT13  8 binary enc  9 binary dec")
    c, t = ask("Choose"), ask("Input")
    try:
        out = {"1": lambda: base64.b64encode(t.encode()).decode(),
               "2": lambda: base64.b64decode(t).decode(errors="replace"),
               "3": lambda: t.encode().hex(),
               "4": lambda: bytes.fromhex(t).decode(errors="replace"),
               "5": lambda: urllib.parse.quote(t, safe=""),
               "6": lambda: urllib.parse.unquote(t),
               "7": lambda: t.translate(str.maketrans(
                    string.ascii_lowercase + string.ascii_uppercase,
                    string.ascii_lowercase[13:] + string.ascii_lowercase[:13] +
                    string.ascii_uppercase[13:] + string.ascii_uppercase[:13])),
               "8": lambda: " ".join(f"{b:08b}" for b in t.encode()),
               "9": lambda: bytes(int(x, 2) for x in t.split()).decode(errors="replace")}[c]()
        good(out)
    except (KeyError, binascii.Error, ValueError) as e:
        bad(f"Failed: {e}")

# ---------- 7. Password generator & strength ----------
def pw_gen():
    try: n = max(8, int(ask("Length", "20")))
    except ValueError: n = 20
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    good("".join(secrets.choice(chars) for _ in range(n)))

def pw_strength():
    import getpass, math
    p = getpass.getpass(f"{G}Password (hidden): {X}")
    pool = (26 if re.search("[a-z]", p) else 0) + (26 if re.search("[A-Z]", p) else 0) + \
           (10 if re.search(r"\d", p) else 0) + (32 if re.search(r"[^\w]", p) else 0)
    bits = len(p) * math.log2(pool) if pool else 0
    lvl = ("VERY WEAK", R) if bits < 40 else ("WEAK", Y) if bits < 60 else ("GOOD", C) if bits < 80 else ("STRONG", G)
    print(f"{lvl[1]}{lvl[0]}{X} - about {bits:.0f} bits of entropy")
    if bits < 60: info("Use 14+ characters or a 4+ word passphrase.")

# ---------- 8. Local network info ----------
def net_info():
    info(f"Hostname: {socket.gethostname()}")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1))
        good(f"Local IP: {s.getsockname()[0]}"); s.close()
    except OSError: bad("Local IP unavailable")
    if ask("Look up public IP? (y/n)", "n").lower() == "y":
        try:
            with urllib.request.urlopen("https://api.ipify.org", timeout=6) as r:
                good(f"Public IP: {r.read().decode()}")
        except Exception as e: bad(f"Failed: {e}")

# ---------- 9. Subnet calculator ----------
def subnet_calc():
    try:
        n = ipaddress.ip_network(ask("CIDR (e.g. 192.168.1.0/24)"), strict=False)
    except ValueError as e:
        bad(e); return
    good(f"Network: {n.network_address}  Netmask: {n.netmask}  Broadcast: {n.broadcast_address}")
    good(f"Usable hosts: {max(n.num_addresses - 2, 0)}")

# =====================  ADVANCED RECON MODULES  =====================
import struct, time, random, contextlib, io, datetime

QTYPES = {"A":1,"NS":2,"CNAME":5,"SOA":6,"MX":15,"TXT":16,"AAAA":28}
QNAMES = {v:k for k,v in QTYPES.items()}

def _read_name(buf, off):
    labels, jumped, end = [], False, off
    while True:
        l = buf[off]
        if l == 0:
            off += 1; break
        if l & 0xC0 == 0xC0:
            ptr = ((l & 0x3F) << 8) | buf[off + 1]
            if not jumped: end = off + 2
            jumped, off = True, ptr; continue
        labels.append(buf[off + 1:off + 1 + l].decode(errors="replace")); off += 1 + l
    return ".".join(labels), (end if jumped else off)

def dns_query(name, qtype, server="1.1.1.1", timeout=3):
    """Raw UDP DNS query (stdlib only). Returns list of (type, text)."""
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"
    q += struct.pack(">HH", QTYPES[qtype], 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53)); data, _ = s.recvfrom(4096)
    except OSError:
        return None
    finally:
        s.close()
    an = struct.unpack(">H", data[6:8])[0]
    off = 12
    _, off = _read_name(data, off); off += 4
    out = []
    for _ in range(an):
        _, off = _read_name(data, off)
        t, _, _, rl = struct.unpack(">HHIH", data[off:off + 10]); off += 10
        rd = data[off:off + rl]
        if t == 1: txt = socket.inet_ntoa(rd)
        elif t == 28: txt = str(ipaddress.IPv6Address(rd))
        elif t in (2, 5): txt = _read_name(data, off)[0]
        elif t == 15: txt = f"{struct.unpack('>H', rd[:2])[0]} {_read_name(data, off + 2)[0]}"
        elif t == 16:
            parts, i = [], 0
            while i < len(rd): n = rd[i]; parts.append(rd[i + 1:i + 1 + n].decode(errors="replace")); i += 1 + n
            txt = "".join(parts)
        else: txt = rd.hex()
        out.append((QNAMES.get(t, str(t)), txt)); off += rl
    return out

def get_target(target, prompt="Domain"):
    return target or ask(prompt)

def dns_records(target=None, interactive=True):
    d = get_target(target)
    if not d: return
    for t in ("A", "AAAA", "NS", "MX", "TXT", "SOA"):
        r = dns_query(d, t)
        if r is None: bad(f"{t}: query failed (network/DNS blocked?)"); continue
        for typ, v in r: good(f"{typ.ljust(5)} {v}")
    # email security
    info("Email security checks")
    txt = [v for _, v in (dns_query(d, "TXT") or [])]
    spf = [v for v in txt if v.lower().startswith("v=spf1")]
    (good if spf else bad)(f"SPF: {spf[0] if spf else 'MISSING (anyone can spoof your mail)'}")
    if spf and spf[0].rstrip().endswith("+all"): bad("SPF ends with +all, allows everyone to send!")
    dm = [v for _, v in (dns_query("_dmarc." + d, "TXT") or [])]
    (good if dm else bad)(f"DMARC: {dm[0] if dm else 'MISSING'}")
    caa = dns_query(d, "A") is not None
    if dm and "p=none" in dm[0]: info("DMARC policy is 'none' (monitor only, not enforcing)")

SUBS = """www mail remote blog webmail server ns1 ns2 smtp secure vpn m shop ftp api dev staging test portal admin
cpanel app beta cdn static assets img media docs support status git gitlab jenkins ci db mysql sql intranet
internal office login sso auth dashboard panel demo old new v2 mx pop imap autodiscover owa cloud s3 backup
monitor grafana kibana wiki jira forum store pay payments billing crm erp""".split()

def subdomains(target=None):
    d = get_target(target)
    if not d: return
    wl = SUBS
    if target is None:
        p = ask("Wordlist file (Enter = built-in)", "")
        if p:
            try: wl = [l.strip() for l in open(os.path.expanduser(p)) if l.strip()]
            except OSError as e: bad(e); return
    def res(sub):
        h = f"{sub}.{d}"
        try: return h, socket.gethostbyname(h)
        except OSError: return None
    wild = res("zz" + secrets.token_hex(6))
    if wild: info(f"Wildcard DNS detected ({wild[1]}); results may include false positives")
    info(f"Testing {len(wl)} names on {d}")
    with ThreadPoolExecutor(max_workers=50) as ex:
        found = [r for r in ex.map(res, wl) if r and (not wild or r[1] != wild[1])]
    for h, ip in found: good(f"{h.ljust(40)} {ip}")
    info(f"{len(found)} subdomain(s) found")

def whois(target=None):
    d = get_target(target)
    if not d: return
    def q(server, query):
        with socket.create_connection((server, 43), timeout=8) as s:
            s.sendall((query + "\r\n").encode()); buf = b""
            while True:
                c = s.recv(4096)
                if not c: break
                buf += c
        return buf.decode(errors="replace")
    try:
        r = q("whois.iana.org", d.split(".")[-1])
        m = re.search(r"refer:\s*(\S+)", r, re.I)
        r = q(m.group(1), d) if m else r
    except OSError as e:
        bad(f"WHOIS failed: {e}"); return
    keys = ("domain name", "registrar", "creation", "updated", "expir", "name server", "status", "dnssec", "registrant org", "country")
    for l in r.splitlines():
        if any(k in l.lower() for k in keys) and ":" in l and "redacted" not in l.lower():
            print(f"{C}{l.strip()}{X}")

def tls_inspect(target=None):
    h = get_target(target, "Host (e.g. example.com)")
    if not h: return
    port = 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((h, port), timeout=6) as s, ctx.wrap_socket(s, server_hostname=h) as t:
            cert, ver, cipher = t.getpeercert(), t.version(), t.cipher()
        good("Certificate chain verified OK")
    except ssl.SSLCertVerificationError as e:
        bad(f"Certificate verification FAILED: {e.verify_message}")
        return
    except OSError as e:
        bad(f"Connection failed: {e}"); return
    fmt = lambda x: ", ".join(f"{k}={v}" for rdn in x for k, v in rdn)
    info(f"Subject : {fmt(cert['subject'])}"); info(f"Issuer  : {fmt(cert['issuer'])}")
    exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    days = (exp - datetime.datetime.utcnow()).days
    (good if days > 30 else bad)(f"Expires : {cert['notAfter']} ({days} days left)")
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    info(f"SANs    : {', '.join(sans[:10])}{' ...' if len(sans) > 10 else ''}")
    info(f"Protocol: {ver}   Cipher: {cipher[0]} ({cipher[2]} bit)")
    for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            c2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c2.check_hostname = False; c2.verify_mode = ssl.CERT_NONE
            c2.minimum_version = c2.maximum_version = v
            with socket.create_connection((h, port), timeout=4) as s, c2.wrap_socket(s, server_hostname=h):
                bad(f"{name} accepted (deprecated, should be disabled)")
        except (ssl.SSLError, OSError, ValueError):
            good(f"{name} rejected")

def web_audit(target=None):
    url = get_target(target, "URL")
    if not url: return
    if not url.startswith("http"): url = "https://" + url
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "emirsmc-toolkit"})
        with urllib.request.urlopen(req, timeout=8) as r:
            hdr = r.headers; body = r.read(200000).decode(errors="replace")
    except Exception as e:
        bad(f"Failed: {e}"); return
    info("Fingerprint")
    for k in ("Server", "X-Powered-By", "X-Generator", "Via", "CF-RAY", "X-AspNet-Version"):
        if hdr.get(k): print(f"   {k}: {hdr[k]}")
    for pat, name in [(r'<meta name="generator" content="([^"]+)"', "Generator"), (r"wp-content", "WordPress"),
                      (r"/_next/", "Next.js"), (r"react", "React"), (r"cdn\.shopify", "Shopify"), (r"jquery", "jQuery")]:
        m = re.search(pat, body, re.I)
        if m: print(f"   {name}: {m.group(1) if m.groups() else 'detected'}")
    info("Cookies")
    cookies = hdr.get_all("Set-Cookie") or []
    if not cookies: print("   (none set)")
    for c in cookies:
        lc = c.lower(); name = c.split("=")[0]
        flags = [f for f, ok in (("Secure", "secure" in lc), ("HttpOnly", "httponly" in lc), ("SameSite", "samesite" in lc)) if not ok]
        (bad if flags else good)(f"{name}: {'missing ' + ', '.join(flags) if flags else 'all flags set'}")
    info("CORS test (Origin: https://evil.example)")
    try:
        req = urllib.request.Request(url, headers={"Origin": "https://evil.example", "User-Agent": "emirsmc-toolkit"})
        with urllib.request.urlopen(req, timeout=8) as r:
            ao, ac = r.headers.get("Access-Control-Allow-Origin"), r.headers.get("Access-Control-Allow-Credentials")
        if ao == "https://evil.example" and ac == "true": bad("Reflects arbitrary origin WITH credentials (serious)")
        elif ao == "*": info("Allows any origin (*), fine for public data only")
        else: good(f"No risky CORS (ACAO: {ao})")
    except Exception as e: info(f"CORS test skipped: {e}")
    info("HTTP methods")
    try:
        req = urllib.request.Request(url, method="OPTIONS", headers={"User-Agent": "emirsmc-toolkit"})
        with urllib.request.urlopen(req, timeout=8) as r: allow = r.headers.get("Allow", "")
        print(f"   Allow: {allow or '(not disclosed)'}")
        if any(m in allow.upper() for m in ("TRACE", "PUT", "DELETE")): bad("Risky methods enabled")
    except Exception: print("   OPTIONS not supported")

PATHS = """robots.txt sitemap.xml .well-known/security.txt admin login wp-login.php administrator phpmyadmin
.git/HEAD .env .DS_Store backup.zip backup.sql config.php web.config server-status api swagger.json
api/docs docs console dashboard uploads test .htaccess crossdomain.xml""".split()
SENSITIVE = (".git/HEAD", ".env", "backup.zip", "backup.sql", "config.php", ".DS_Store", "phpmyadmin", "server-status")

def content_discovery(target=None):
    base = get_target(target, "Base URL")
    if not base: return
    if not base.startswith("http"): base = "https://" + base
    base = base.rstrip("/")
    info(f"Checking {len(PATHS)} common paths (low rate)")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    op = urllib.request.build_opener(NoRedirect)
    def chk(p):
        time.sleep(0.15)
        try:
            with op.open(urllib.request.Request(f"{base}/{p}", headers={"User-Agent": "emirsmc-toolkit"}), timeout=6) as r:
                return p, r.status
        except urllib.error.HTTPError as e: return p, e.code
        except Exception: return p, None
    with ThreadPoolExecutor(max_workers=5) as ex: res = list(ex.map(chk, PATHS))
    for p, c in res:
        if c in (200, 301, 302, 401, 403):
            if c == 200 and p in SENSITIVE: bad(f"/{p} [200] EXPOSED, fix this immediately")
            else: (good if c == 200 else info)(f"/{p} [{c}]")
    if not any(c in (200, 301, 302, 401, 403) for _, c in res): info("Nothing interesting found")

def jwt_decode():
    t = ask("JWT").strip()
    try:
        h, p, *_ = t.split(".")
        dec = lambda s: json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
        hd, pl = dec(h), dec(p)
    except Exception:
        bad("Not a valid JWT"); return
    print(f"{C}Header :{X} {json.dumps(hd)}\n{C}Payload:{X} {json.dumps(pl, indent=2)}")
    alg = str(hd.get("alg", "")).lower()
    if alg == "none": bad("alg=none: tokens are unsigned, servers must reject these")
    elif alg.startswith("hs"): info("HMAC-signed: security depends entirely on a long random secret")
    if "exp" in pl:
        e = datetime.datetime.utcfromtimestamp(pl["exp"])
        (bad if e < datetime.datetime.utcnow() else good)(f"exp: {e} UTC ({'EXPIRED' if e < datetime.datetime.utcnow() else 'valid'})")
    else: bad("No 'exp' claim, token never expires")
    info("Decode only: this does not verify or forge signatures.")

def full_report():
    d = ask("Domain (e.g. example.com)")
    if not d or not authorized(d): return
    buf, ansi = io.StringIO(), re.compile(r"\x1b\[[0-9;]*m")
    steps = [("DNS & EMAIL SECURITY", lambda: dns_records(d)), ("WHOIS", lambda: whois(d)),
             ("TLS / CERTIFICATE", lambda: tls_inspect(d)), ("WEB AUDIT", lambda: web_audit(d)),
             ("SUBDOMAINS", lambda: subdomains(d)), ("COMMON PATHS", lambda: content_discovery(d))]
    with contextlib.redirect_stdout(buf):
        print(f"EMIRSMC RECON REPORT: {d}\nGenerated: {datetime.datetime.now():%Y-%m-%d %H:%M}\n")
        for title, fn in steps:
            print(f"\n=== {title} ===")
            try: fn()
            except Exception as e: print(f"[-] error: {e}")
    text = ansi.sub("", buf.getvalue())
    path = os.path.expanduser(f"~/emirsmc_report_{d}.txt")
    open(path, "w").write(text)
    print(text); good(f"Report saved to {path}")

# =====================  DIRECTORY / PATH FINDER  =====================
import hashlib as _hl, threading

FINDINGS = {
    ".git": "Exposed Git repo: source code and secrets can be downloaded. Block access to dotfolders at the web server.",
    ".env": "Environment file exposed: may leak API keys and DB passwords. Move it outside the web root and rotate every secret in it.",
    ".htpasswd": "Password file exposed. Deny access to .ht* files and change those passwords.",
    ".svn": "Exposed SVN metadata leaks source code. Block it.",
    ".ssh": "SSH folder reachable from the web. Remove immediately.",
    ".aws": "AWS credentials folder reachable. Remove and rotate keys immediately.",
    ".bash_history": "Shell history exposed. Remove it.",
    "phpinfo": "phpinfo() page leaks server and config details. Delete it.",
    "phpmyadmin": "Database admin panel public. Restrict by IP or VPN.",
    "adminer": "Database admin tool public. Restrict or remove.",
    "backup": "Possible backup file/folder public. Remove it from the web root.",
    ".sql": "Database dump possibly downloadable. Remove it.",
    "dump": "Possible database dump. Remove it.",
    "wp-config": "WordPress config backup exposed. Remove and rotate DB credentials.",
    "config": "Config file/folder reachable. Verify it contains no secrets.",
    "server-status": "Apache status page public. Restrict to localhost.",
    "actuator": "Spring Boot actuator exposed. Disable or protect it.",
    "swagger": "API docs public. Fine if intended; otherwise restrict.",
    "graphiql": "GraphQL IDE public. Disable in production.",
    "composer.lock": "Dependency list exposed. Helps attackers pick known vulnerabilities.",
    "package.json": "Dependency list exposed. Consider hiding it.",
    "admin": "Admin area discovered. Make sure it has MFA, rate limiting and ideally an IP allowlist.",
    "login": "Login page found (normal). Make sure it has rate limiting.",
}

def _sig(body):
    return len(body), _hl.md5(body).hexdigest()

def dir_finder(target=None):
    base = get_target(target, "Base URL (e.g. https://example.com)")
    if not base: return
    if not base.startswith("http"): base = "https://" + base
    base = base.rstrip("/")
    host = urllib.parse.urlparse(base).netloc
    if target is None and not authorized(host): return
    # wordlist
    here = os.path.dirname(os.path.abspath(__file__))
    default_wl = next((p for p in (os.path.join(here, "emirsmc_paths.txt"), os.path.expanduser("~/emirsmc_paths.txt")) if os.path.exists(p)), "")
    wl_path = ask("Wordlist file (Enter = default)", default_wl) if target is None else default_wl
    try:
        words = [l.strip().lstrip("/") for l in open(wl_path) if l.strip() and not l.startswith("#")] if wl_path else list(PATHS)
    except OSError as e:
        bad(e); return
    if not wl_path: info("Wordlist file not found, using built-in short list")
    exts = [] if target else [e.strip().lstrip(".") for e in ask("Extra extensions, comma separated (e.g. php,bak,zip)", "").split(",") if e.strip()]
    try: threads = min(30, max(1, int(ask("Threads", "10") if target is None else 8)))
    except ValueError: threads = 10
    try: delay = float(ask("Delay per request in seconds", "0.05") if target is None else 0.05)
    except ValueError: delay = 0.05
    keep = {200, 204, 301, 302, 307, 308, 401, 403}
    cands = []
    for w in words:
        cands.append(w)
        if exts and "." not in w and not w.endswith("/"):
            cands += [f"{w}.{e}" for e in exts]
    cands = list(dict.fromkeys(cands))

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    opener = urllib.request.build_opener(NoRedirect)
    def fetch(path):
        req = urllib.request.Request(f"{base}/{path}", headers={"User-Agent": "Mozilla/5.0 (emirsmc-toolkit)"})
        try:
            with opener.open(req, timeout=7) as r:
                return r.status, r.read(60000), r.headers.get("Location", "")
        except urllib.error.HTTPError as e:
            try: b = e.read(60000)
            except Exception: b = b""
            return e.code, b, e.headers.get("Location", "")
        except Exception:
            return None, b"", ""

    # soft-404 calibration
    info("Calibrating (soft-404 detection)")
    fake_sigs, fake_status = set(), set()
    for _ in range(3):
        st, body, loc = fetch("zz" + secrets.token_hex(8))
        if st is None: bad("Target unreachable"); return
        fake_status.add(st)
        if st == 200: fake_sigs.add(_sig(body))
        if st in (301, 302, 307, 308): fake_sigs.add(("redir", loc))
    if fake_sigs: info("Site answers fake pages with success/redirect; filtering those out")
    lens = [s[0] for s in fake_sigs if s[0] != "redir"]

    stop, lock = threading.Event(), threading.Lock()
    results, counters = [], {"done": 0, "429": 0}
    def worker(path):
        if stop.is_set(): return
        time.sleep(delay)
        st, body, loc = fetch(path)
        with lock:
            counters["done"] += 1
            if counters["done"] % 500 == 0: info(f"{counters['done']}/{len(cands)} checked")
        if st == 429:
            with lock: counters["429"] += 1
            if counters["429"] >= 10: stop.set()
            time.sleep(2); return
        if st not in keep: return
        if st == 200 and (_sig(body) in fake_sigs or any(abs(len(body) - l) < 40 for l in lens)): return
        if st in (301, 302, 307, 308) and ("redir", loc) in fake_sigs: return
        with lock: results.append((path, st, len(body), loc))
    info(f"Testing {len(cands)} paths on {host} with {threads} threads")
    try:
        with ThreadPoolExecutor(max_workers=threads) as ex: list(ex.map(worker, cands))
    except KeyboardInterrupt:
        stop.set(); bad("Interrupted")
    if counters["429"] >= 10: bad("Server is rate limiting us (429). Re-run with fewer threads and a bigger delay.")
    results.sort()
    lines = []
    print(f"\n{G}{'PATH'.ljust(38)}{'STATUS'.ljust(8)}SIZE{X}")
    for p, st, ln, loc in results:
        col = G if st == 200 else Y if st in (301, 302, 307, 308) else C
        extra = f" -> {loc}" if loc else ""
        print(f"{col}/{p.ljust(37)}{str(st).ljust(8)}{ln}{X}{extra}"); lines.append(f"/{p} [{st}] {ln}{extra}")
    shown = set()
    print()
    for p, st, ln, loc in results:
        if st != 200 and not (p in (".git", "admin") and st == 403) and st != 401 and st not in (301, 302): continue
        for k, advice in FINDINGS.items():
            if k in p.lower() and k not in shown and (st == 200 or k in ("admin", "login")):
                shown.add(k); bad(f"/{p}: {advice}")
    info(f"{len(results)} result(s)") if results else bad("Nothing found")
    if results and target is None:
        out = os.path.expanduser(f"~/emirsmc_dirs_{host.replace(':', '_')}.txt")
        try: open(out, "w").write("\n".join(lines) + "\n"); good(f"Saved to {out}")
        except OSError: pass

MENU = [("Port scanner", port_scan), ("Banner grabber", banner_grab), ("DNS / reverse lookup", dns_lookup),
        ("HTTP security header check", header_check), ("Hash text", hash_text), ("Hash file", hash_file),
        ("Hash identifier", hash_id), ("Encoder / decoder", codec), ("Password generator", pw_gen),
        ("Password strength", pw_strength), ("Network info", net_info), ("Subnet calculator", subnet_calc),
        ("DNS records + SPF/DMARC audit", dns_records), ("Subdomain finder", subdomains), ("WHOIS lookup", whois),
        ("TLS/SSL certificate inspector", tls_inspect), ("Web audit (fingerprint, cookies, CORS, methods)", web_audit),
        ("Common path / exposure discovery", content_discovery), ("JWT decoder & audit", jwt_decode),
        ("Directory / path finder (wordlist, extensions, soft-404 filter)", dir_finder),
        ("FULL RECON REPORT (saves to file)", full_report)]

def main():
    os.system("clear")
    print(BANNER)
    while True:
        print(f"{G}┌─[ MENU ]{X}")
        for i, (n, _) in enumerate(MENU, 1): print(f"{G}│{X} {C}{i:>2}{X}  {n}")
        print(f"{G}│{X} {C} 0{X}  Exit\n{G}└─{X}")
        c = ask("emirsmc@kali:~#")
        if c in ("0", "q", "exit"): print(f"{DG}Stay curious. Stay legal.{X}"); break
        if c.isdigit() and 1 <= int(c) <= len(MENU):
            print()
            try: MENU[int(c) - 1][1]()
            except KeyboardInterrupt: print()
            print()
        else: bad("Invalid choice")

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: print(f"\n{DG}Bye.{X}")

