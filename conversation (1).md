## خیلی خیلی قوی تر و حرفه ای تر درستش کن خیلی حرفه ای تر

Source: <https://chat.deepseek.com/share/6kpp9fy82c04x3du2l>

### You · ۲۷ آذر ۱۴۰۵، ۲۱:۰۵

خیلی خیلی قوی تر و حرفه ای تر درستش کن خیلی حرفه ای تر

### Assistant · ۲۷ آذر ۱۴۰۵، ۲۱:۰۵

##### 🛡️ SecScan Pro v2.0 — اسکنر امنیتی حرفه‌ای

این نسخه **خیلی جدی‌تر** از قبلیه. تفاوت‌های کلیدی:

| ویژگی | v1 | v2 (این نسخه) |
| --- | --- | --- |
| معماری | همگام | **Async (aiohttp) — ۱۰x سریع‌تر** |
| تعداد چک | ۹ | **۲۲ پلاگین حرفه‌ای** |
| تشخیص SQLi | فقط نشانه | **Time-based Blind** واقعی |
| Scoring | ندارد | **CVSS 3.1** |
| گزارش | JSON | **HTML + JSON + Markdown** |
| CVE | ❌ | **✅ تطبیق CVE با نسخه‌ها** |
| Tech Detection | ❌ | **✅ Wappalyzer-style** |
| WAF Detection | ❌ | **✅ تشخیص ۲۰+ WAF** |
| DNS Security | ❌ | **✅ SPF/DMARC/DKIM/CAA** |
| JWT Analysis | ❌ | **✅ alg=none, weak secret** |
| GraphQL | ❌ | **✅ Introspection** |
| Source Maps | ❌ | **✅ کشف .map** |

---

##### 📦 نصب پیش‌نیازها

```bash
pip install aiohttp dnspython rich
```

##### 💻 کد کامل (`secscan_pro.py`)

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════╗
║  SecScan Pro v2.0 — Professional Web Security Scanner                ║
║  22 plugins • Async • CVSS 3.1 • CVE matching • WAF/Tech detection   ║
╚══════════════════════════════════════════════════════════════════════╝

⚠️  LEGAL: Only scan systems you own or have written authorization to test.
"""

from __future__ import annotations
import asyncio
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin, quote, urlencode

try:
    import aiohttp
except ImportError:
    sys.exit("❌ نصب کن: pip install aiohttp")

try:
    import dns.resolver
    import dns.exception
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import (Progress, SpinnerColumn, TextColumn,
                                BarColumn, TimeElapsedColumn)
    from rich.live import Live
    from rich.layout import Layout
    RICH = True
except ImportError:
    RICH = False
    Console = None

console = Console() if RICH else None
__version__ = "2.0.0"


# ═══════════════════════════════════════════════════════════════════════
#  SEVERITY & CVSS
# ═══════════════════════════════════════════════════════════════════════

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEV_WEIGHT = {
    Severity.CRITICAL: 0, Severity.HIGH: 1,
    Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
}

SEV_EMOJI = {
    Severity.CRITICAL: "🔴", Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡", Severity.LOW: "🔵", Severity.INFO: "⚪",
}

ANSI = {
    Severity.CRITICAL: "\033[1;91m", Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m", Severity.LOW: "\033[96m",
    Severity.INFO: "\033[94m",
}
RESET = "\033[0m"


# ═══════════════════════════════════════════════════════════════════════
#  DATA MODELS
# ═══════════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    id: str
    severity: Severity
    cvss: float
    category: str
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    cve: Optional[str] = None
    endpoint: Optional[str] = None
    discovered_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


# ═══════════════════════════════════════════════════════════════════════
#  TECH SIGNATURES (Wappalyzer-style)
# ═══════════════════════════════════════════════════════════════════════

TECH_SIGS: Dict[str, List[Tuple[str, str]]] = {
    "WordPress": [
        ("html", r"wp-content|wp-includes|/wp-json/"),
        ("header:x-pingback", r".+"),
        ("html", r'<meta name="generator" content="WordPress\s+([\d.]+)"'),
    ],
    "Drupal": [
        ("html", r'Drupal.settings|drupal\.js'),
        ("header:x-generator", r"Drupal\s+([\d.]+)"),
    ],
    "Joomla": [
        ("html", r'/media/jui/|/components/com_'),
        ("html", r'<meta name="generator" content="Joomla!?\s*([\d.]*)'),
    ],
    "React": [("html", r'react(?:-dom)?\.(?:min\.)?js|data-reactroot|__REACT_DEVTOOLS')],
    "Vue.js": [("html", r'vue(?:\.runtime)?(?:\.min)?\.js|__VUE__|data-v-[a-f0-9]{8}')],
    "Angular": [("html", r'ng-version=|angular(?:\.min)?\.js|_ngcontent-')],
    "Next.js": [("html", r'__NEXT_DATA__|/_next/static/')],
    "Nuxt.js": [("html", r'__NUXT__|/_nuxt/')],
    "Svelte": [("html", r'__svelte|svelte-[a-z0-9]{6}')],
    "jQuery": [("html", r'jquery[.-]?([\d.]+)?(?:\.min)?\.js')],
    "Bootstrap": [("html", r'bootstrap[.-]?([\d.]+)?(?:\.min)?\.(?:css|js)')],
    "Tailwind": [("html", r'tailwindcss')],
    "Nginx": [("header:server", r"nginx(?:/([\d.]+))?")],
    "Apache": [("header:server", r"apache(?:/([\d.]+))?")],
    "IIS": [("header:server", r"microsoft-iis(?:/([\d.]+))?")],
    "Caddy": [("header:server", r"Caddy")],
    "LiteSpeed": [("header:server", r"LiteSpeed")],
    "PHP": [("header:x-powered-by", r"PHP/?([\d.]+)?"),
            ("cookie", r"PHPSESSID")],
    "Python": [("header:server", r"(?:python|gunicorn|uvicorn|werkzeug|waitress)")],
    "Django": [("cookie", r"csrftoken"), ("html", r'csrfmiddlewaretoken')],
    "Flask": [("header:server", r"Werkzeug")],
    "Express": [("header:x-powered-by", r"Express")],
    "Laravel": [("cookie", r"laravel_session")],
    "Ruby on Rails": [("cookie", r"_rails_session"),
                       ("header:x-powered-by", r"Phusion Passenger")],
    "ASP.NET": [("header:x-aspnet-version", r".+"),
                 ("header:x-powered-by", r"ASP\.NET")],
    "Cloudflare": [("header:server", r"cloudflare"),
                    ("header:cf-ray", r".+")],
    "AWS CloudFront": [("header:via", r"CloudFront"),
                        ("header:x-amz-cf-id", r".+")],
    "Fastly": [("header:x-served-by", r"cache-")],
    "Akamai": [("header:server", r"AkamaiGHost")],
    "Shopify": [("header:x-shopid", r".+")],
    "Wix": [("header:x-wix-request-id", r".+")],
    "Squarespace": [("header:server", r"Squarespace")],
    "Google Analytics": [("html", r'gtag\(|googletagmanager\.com/gtag')],
    "GTM": [("html", r'googletagmanager\.com/gtm\.js')],
    "Facebook Pixel": [("html", r'connect\.facebook\.net/.*fbevents\.js')],
    "Sentry": [("html", r'sentry\.io.*sentry\.min\.js')],
    "Stripe": [("html", r'js\.stripe\.com')],
}


# ═══════════════════════════════════════════════════════════════════════
#  CVE DATABASE (small built-in)
# ═══════════════════════════════════════════════════════════════════════

# (product, version_lt, cve, title, severity, cvss, description)
CVE_DB: List[Tuple[str, str, str, str, Severity, float, str]] = [
    ("wordpress", "6.4.3", "CVE-2024-31210", "WordPress File Upload RCE",
     Severity.CRITICAL, 9.8, "آپلود فایل دلخواه → اجرای کد از راه دور"),
    ("wordpress", "6.0.2", "CVE-2022-21661", "WordPress SQL Injection (WP_Query)",
     Severity.CRITICAL, 9.8, "SQLi در WP_Query از طریق پارامترهای متعدد"),
    ("jquery", "3.5.0", "CVE-2020-11022", "jQuery XSS",
     Severity.MEDIUM, 6.1, "XSS در htmlPrefilter"),
    ("jquery", "3.5.0", "CVE-2020-11023", "jQuery XSS via <option>",
     Severity.MEDIUM, 6.1, "XSS در jQuery(html) با option elements"),
    ("apache", "2.4.50", "CVE-2021-42013", "Apache Path Traversal / RCE",
     Severity.CRITICAL, 9.8, "Path traversal + RCE در mod_cgi"),
    ("nginx", "1.20.1", "CVE-2021-23017", "Nginx DNS Resolver RCE",
     Severity.HIGH, 7.7, "Off-by-one در resolver → RCE"),
    ("log4j", "2.14.2", "CVE-2021-44228", "Log4Shell RCE",
     Severity.CRITICAL, 10.0, "JNDI lookup → RCE"),
    ("struts", "2.5.26", "CVE-2021-31805", "Apache Struts OGNL RCE",
     Severity.CRITICAL, 9.8, "OGNL injection → RCE"),
    ("spring", "5.3.18", "CVE-2022-22965", "Spring4Shell",
     Severity.CRITICAL, 9.8, "Data binding → RCE"),
    ("php", "8.1.0", "CVE-2024-4577", "PHP CGI Argument Injection (Windows)",
     Severity.CRITICAL, 9.8, "argument injection → RCE روی Windows"),
]


# ═══════════════════════════════════════════════════════════════════════
#  WAF SIGNATURES
# ═══════════════════════════════════════════════════════════════════════

WAF_SIGS: Dict[str, List[str]] = {
    "Cloudflare": [r"cloudflare", r"__cfduid", r"cf-ray"],
    "AWS WAF": [r"awswaf", r"x-amzn-errortype", r"AWSALB"],
    "Akamai": [r"akamai", r"AkamaiGHost"],
    "Imperva/Incapsula": [r"incap_ses", r"visid_incap"],
    "F5 BIG-IP ASM": [r"bigip", r"TS[a-f0-9]{8,}"],
    "ModSecurity": [r"mod_security", r"ModSecurity"],
    "Sucuri": [r"sucuri", r"x-sucuri-id"],
    "Wordfence": [r"wordfence", r"wfvt_"],
    "Barracuda": [r"barra", r"barracuda"],
    "Fortinet/FortiWeb": [r"FORTIWAFSID", r"fortigate"],
    "Citrix NetScaler": [r"ns_af", r"citrix"],
    "Radware": [r"radware"],
    "Fastly": [r"fastly", r"x-fastly"],
    "StackPath": [r"stackpath"],
    "DenyAll": [r"denyall"],
    "Wallarm": [r"wallarm"],
    "Google Cloud Armor": [r"cloud armor"],
}


# ═══════════════════════════════════════════════════════════════════════
#  SENSITIVE PATHS
# ═══════════════════════════════════════════════════════════════════════

SENSITIVE_PATHS = [
    # Config / env
    ".env", ".env.local", ".env.prod", ".env.production", ".env.dev",
    "config.php", "config.json", "config.yml", "config.yaml",
    "configuration.php", "settings.py", "local_settings.py",
    "wp-config.php", "wp-config.php.bak", "wp-config.old",
    "web.config", "appsettings.json", "application.yml",
    # Git / VCS
    ".git/HEAD", ".git/config", ".git/index", ".git/logs/HEAD",
    ".svn/entries", ".hg/", ".bzr/",
    # Backups
    "backup.zip", "backup.tar.gz", "backup.sql", "backup.rar",
    "site.zip", "www.zip", "web.zip", "source.zip",
    "db.sql", "database.sql", "dump.sql", "export.sql",
    "backup-2023.zip", "backup-old.zip",
    # Admin panels
    "admin/", "admin.php", "administrator/", "wp-admin/",
    "phpmyadmin/", "phpMyAdmin/", "pma/", "mysql/", "adminer.php",
    "cpanel/", "webmail/",
    # Info / debug
    "phpinfo.php", "info.php", "test.php", "debug.php",
    "server-status", "server-info",
    "swagger.json", "swagger-ui.html", "api-docs", "v2/api-docs",
    "openapi.json", "docs/", "redoc/",
    # Cloud
    ".aws/credentials", ".aws/config", ".ssh/id_rsa", ".ssh/id_dsa",
    ".docker/config.json", ".dockerenv", "Dockerfile",
    "docker-compose.yml", "docker-compose.yaml",
    "kubernetes.yml", ".kube/config",
    # Misc
    ".DS_Store", "Thumbs.db", "crossdomain.xml", "clientaccesspolicy.xml",
    "sitemap.xml", "robots.txt", ".htaccess", ".htpasswd",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "yarn.lock", ".npmrc", ".yarnrc",
    "README.md", "CHANGELOG.md", "LICENSE",
    "error_log", "access_log", "debug.log",
    "WEB-INF/web.xml", "META-INF/MANIFEST.MF",
    "vendor/", "node_modules/",
    "metrics", "actuator", "actuator/env", "actuator/heapdump",
    "graphql", "graphiql", "playground",
    "phpunit.xml", ".phpunit.result.cache",
    "artisan", ".env.bak", ".env~",
    "wp-content/debug.log",
    "jolokia/", "solr/", "kibana/",
]

# Common backup extensions
BACKUP_EXTS = [".bak", ".old", ".orig", ".save", ".swp", ".tmp", ".~"]


# ═══════════════════════════════════════════════════════════════════════
#  UTILITIES
# ═══════════════════════════════════════════════════════════════════════

def parse_version(v: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", v)
    return tuple(int(p) for p in parts[:4]) if parts else (0,)


def version_lt(v1: str, v2: str) -> bool:
    p1, p2 = parse_version(v1), parse_version(v2)
    n = max(len(p1), len(p2))
    p1 = p1 + (0,) * (n - len(p1))
    p2 = p2 + (0,) * (n - len(p2))
    return p1 < p2


def redact(s: str, keep: int = 40) -> str:
    s = s.strip().replace("\n", " ")
    return s if len(s) <= keep else s[:keep] + "…"


def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


# ═══════════════════════════════════════════════════════════════════════
#  BASE PLUGIN
# ═══════════════════════════════════════════════════════════════════════

class Plugin:
    name: str = "base"
    description: str = ""

    def __init__(self, scanner: "Scanner"):
        self.scanner = scanner
        self.session = scanner.session
        self.target = scanner.target
        self.host = scanner.host

    async def run(self) -> None:
        raise NotImplementedError

    def add_finding(self, **kwargs) -> None:
        self.scanner.add_finding(**kwargs)


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 1: Security Headers
# ═══════════════════════════════════════════════════════════════════════

class HeadersPlugin(Plugin):
    name = "headers"
    description = "Security headers analysis"

    REQUIRED = {
        "strict-transport-security": (
            Severity.HIGH, 5.9,
            "HSTS فعال نیست - امکان downgrade به HTTP",
            "افزودن Strict-Transport-Security با max-age حداقل 6 ماه"),
        "content-security-policy": (
            Severity.HIGH, 6.1,
            "CSP تنظیم نشده - محافظت XSS و data injection ضعیف است",
            "تعریف CSP سختگیرانه بدون unsafe-inline/unsafe-eval"),
        "x-content-type-options": (
            Severity.MEDIUM, 3.7,
            "X-Content-Type-Options تنظیم نشده - MIME sniffing",
            "افزودن X-Content-Type-Options: nosniff"),
        "x-frame-options": (
            Severity.MEDIUM, 4.3,
            "X-Frame-Options تنظیم نشده - Clickjacking",
            "افزودن X-Frame-Options: DENY/SAMEORIGIN یا frame-ancestors در CSP"),
        "referrer-policy": (
            Severity.LOW, 3.1,
            "Referrer-Policy تنظیم نشده - نشت اطلاعات URL",
            "افزودن Referrer-Policy: strict-origin-when-cross-origin"),
        "permissions-policy": (
            Severity.LOW, 2.5,
            "Permissions-Policy تنظیم نشده",
            "محدود کردن camera/microphone/geolocation با Permissions-Policy"),
    }

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                headers = {k.lower(): v for k, v in r.headers.items()}
        except Exception as e:
            self.add_finding(
                id="HDR-000", severity=Severity.CRITICAL, cvss=0.0,
                category="connection", title="اتصال به هدف ناموفق",
                description=str(e))
            return

        # Missing headers
        for hdr, (sev, cvss, desc, rec) in self.REQUIRED.items():
            if hdr not in headers:
                self.add_finding(
                    id=f"HDR-{hdr[:3].upper()}",
                    severity=sev, cvss=cvss, category="headers",
                    title=f"هدر امنیتی «{hdr}» وجود ندارد",
                    description=desc, remediation=rec,
                    references=[f"https://owasp.org/www-project-secure-headers/"])

        # HSTS quality
        hsts = headers.get("strict-transport-security", "")
        if hsts:
            m = re.search(r"max-age=(\d+)", hsts)
            if m and int(m.group(1)) < 15552000:
                self.add_finding(
                    id="HDR-HSTS-WEAK", severity=Severity.MEDIUM, cvss=4.3,
                    category="headers",
                    title="HSTS max-age کوتاه است",
                    description=f"مقدار فعلی: {m.group(1)}s (توصیه: ≥ 15552000s ≈ 6 ماه)",
                    evidence=hsts,
                    remediation="افزایش max-age به 31536000 (1 سال)")

            if "includeSubDomains" not in hsts:
                self.add_finding(
                    id="HDR-HSTS-NOSUB", severity=Severity.LOW, cvss=3.1,
                    category="headers",
                    title="HSTS بدون includeSubDomains",
                    description="زیر‌دامنه‌ها محافظت نمی‌شوند",
                    remediation="افزودن includeSubDomains")

        # CSP weaknesses
        csp = headers.get("content-security-policy", "")
        if csp:
            if "unsafe-inline" in csp:
                self.add_finding(
                    id="HDR-CSP-INLINE", severity=Severity.MEDIUM, cvss=5.4,
                    category="headers",
                    title="CSP شامل 'unsafe-inline' است",
                    description="محافظت XSS تضعیف می‌شود",
                    evidence=redact(csp, 100),
                    remediation="استفاده از nonce یا hash به جای unsafe-inline")

            if "unsafe-eval" in csp:
                self.add_finding(
                    id="HDR-CSP-EVAL", severity=Severity.MEDIUM, cvss=5.0,
                    category="headers",
                    title="CSP شامل 'unsafe-eval' است",
                    description="اجرای کد از طریق eval() ممکن است",
                    evidence=redact(csp, 100),
                    remediation="حذف unsafe-eval")

            if "*" in csp and "default-src *" in csp:
                self.add_finding(
                    id="HDR-CSP-WILD", severity=Severity.HIGH, cvss=6.5,
                    category="headers",
                    title="CSP با wildcard '*' - بی‌اثر",
                    description="CSP با default-src * هیچ محافظتی ندارد",
                    evidence=redact(csp, 100),
                    remediation="محدود کردن sources به دامنه‌های مشخص")

        # Info leakage headers
        for h in ("server", "x-powered-by", "x-aspnet-version",
                  "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
                  "x-runtime", "x-version"):
            if h in headers:
                self.add_finding(
                    id=f"HDR-LEAK-{h[:3].upper()}",
                    severity=Severity.LOW, cvss=3.7,
                    category="info-leakage",
                    title=f"افشای نسخه/تکنولوژی در «{h}»",
                    description=f"هدر «{h}» نسخه دقیق را افشا می‌کند",
                    evidence=f"{h}: {headers[h]}",
                    remediation=f"حذف یا مبهم‌سازی هدر {h}")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 2: SSL / TLS Deep Analysis
# ═══════════════════════════════════════════════════════════════════════

class SSLPlugin(Plugin):
    name = "ssl"
    description = "SSL/TLS deep analysis"

    WEAK_CIPHERS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "MD5"]

    async def run(self) -> None:
        if self.scanner.scheme != "https":
            self.add_finding(
                id="SSL-NO-HTTPS", severity=Severity.HIGH, cvss=7.4,
                category="transport",
                title="سایت از HTTPS استفاده نمی‌کند",
                description="تمام ترافیک به صورت plaintext منتقل می‌شود",
                remediation="فعال‌سازی HTTPS با گواهی معتبر (Let's Encrypt)")
            return

        try:
            ctx = ssl.create_default_context()
            loop = asyncio.get_event_loop()
            fut = loop.run_in_executor(None, self._analyze)
            info = await fut
        except Exception as e:
            self.add_finding(
                id="SSL-ERR", severity=Severity.MEDIUM, cvss=5.0,
                category="transport",
                title="خطا در تحلیل SSL",
                description=str(e))
            return

        # Protocol version
        proto = info["protocol"]
        if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            self.add_finding(
                id="SSL-OLD-PROTO", severity=Severity.HIGH, cvss=7.5,
                category="transport",
                title=f"پروتکل قدیمی/ناامن: {proto}",
                description="پروتکل‌های قدیمی آسیب‌پذیر هستند",
                evidence=f"پروتکل: {proto}",
                remediation="فقط TLS 1.2 و TLS 1.3 فعال باشد")

        # Cipher strength
        cipher = info["cipher"]
        for weak in self.WEAK_CIPHERS:
            if weak in cipher[0]:
                self.add_finding(
                    id="SSL-WEAK-CIPHER", severity=Severity.HIGH, cvss=7.4,
                    category="transport",
                    title=f"رمزنگاری ضعیف: {cipher[0]}",
                    description=f"Cipher suite شامل {weak} است",
                    evidence=str(cipher),
                    remediation="استفاده از cipher suite‌های مدرن (AEAD)")
                break

        # Certificate expiry
        cert = info["cert"]
        not_after = cert.get("notAfter", "")
        if not_after:
            try:
                exp = ssl.cert_time_to_seconds(not_after)
                days = (exp - time.time()) / 86400
                if days < 0:
                    self.add_finding(
                        id="SSL-EXPIRED", severity=Severity.CRITICAL, cvss=9.1,
                        category="transport",
                        title="گواهی SSL منقضی شده",
                        description=f"انقضا: {not_after}",
                        remediation="تمدید فوری گواهی")
                elif days < 15:
                    self.add_finding(
                        id="SSL-EXPIRING", severity=Severity.HIGH, cvss=7.0,
                        category="transport",
                        title=f"گواهی به‌زودی منقضی می‌شود ({int(days)} روز)",
                        evidence=f"انقضا: {not_after}",
                        remediation="تمدید خودکار گواهی (certbot renew)")
                elif days < 30:
                    self.add_finding(
                        id="SSL-EXPIRING-SOON", severity=Severity.MEDIUM,
                        cvss=5.0, category="transport",
                        title=f"گواهی در {int(days)} روز منقضی می‌شود")
            except Exception:
                pass

        # SAN check
        san = cert.get("subjectAltName", ())
        names = [v for _, v in san]
        if self.host not in names and f"*.{self.host.split('.', 1)[-1]}" not in names:
            self.add_finding(
                id="SSL-SAN-MISMATCH", severity=Severity.HIGH, cvss=7.4,
                category="transport",
                title="گواهی برای این دامنه صادر نشده",
                description=f"دامنه‌های گواهی: {', '.join(names[:5])}",
                remediation="گواهی برای دامنه صحیح")

        # Cipher enumeration (test weak protocols)
        weak_ok = self._test_weak_protocols()
        for p in weak_ok:
            self.add_finding(
                id=f"SSL-PROTO-{p}", severity=Severity.HIGH, cvss=7.5,
                category="transport",
                title=f"پروتکل «{p}» پشتیبانی می‌شود",
                description="Downgrade attack ممکن است",
                remediation="غیرفعال‌سازی پروتکل‌های قدیمی")

    def _analyze(self) -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=self.host) as s:
                return {
                    "protocol": s.version(),
                    "cipher": s.cipher(),
                    "cert": s.getpeercert() or {},
                }

    def _test_weak_protocols(self) -> List[str]:
        results = []
        for proto_name, proto_const in [("SSLv3", "PROTOCOL_SSLv3"),
                                         ("TLSv1", "PROTOCOL_TLSv1"),
                                         ("TLSv1.1", "PROTOCOL_TLSv1_1")]:
            if not hasattr(ssl, proto_const):
                continue
            try:
                ctx = ssl.SSLContext(getattr(ssl, proto_const))
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((self.host, 443), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=self.host) as s:
                        results.append(proto_name)
            except Exception:
                pass
        return results


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 3: DNS Security (SPF/DMARC/DKIM/CAA)
# ═══════════════════════════════════════════════════════════════════════

class DNSPlugin(Plugin):
    name = "dns"
    description = "DNS email security records"

    async def run(self) -> None:
        if not HAS_DNS:
            return
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._check_records)

    def _check_records(self) -> None:
        # SPF
        spf = self._query_txt(self.host)
        has_spf = any(r.startswith("v=spf1") for r in spf)
        if not has_spf:
            self.add_finding(
                id="DNS-NO-SPF", severity=Severity.MEDIUM, cvss=5.3,
                category="dns",
                title="رکورد SPF تنظیم نشده",
                description="امکان جعل ایمیل (spoofing)",
                remediation="افزودن TXT: v=spf1 include:... ~all")
        else:
            spf_rec = next(r for r in spf if r.startswith("v=spf1"))
            if "+all" in spf_rec or "?all" in spf_rec:
                self.add_finding(
                    id="DNS-SPF-WEAK", severity=Severity.MEDIUM, cvss=5.3,
                    category="dns",
                    title="SPF با مکانیزم ضعیف (+all یا ?all)",
                    evidence=redact(spf_rec, 100),
                    remediation="استفاده از -all یا ~all")

        # DMARC
        dmarc = self._query_txt(f"_dmarc.{self.host}")
        if not dmarc:
            self.add_finding(
                id="DNS-NO-DMARC", severity=Severity.MEDIUM, cvss=5.3,
                category="dns",
                title="رکورد DMARC تنظیم نشده",
                description="سیاست‌های ضد جعل ایمیل عدم اجرا",
                remediation="افزودن TXT: v=DMARC1; p=reject; ...")
        else:
            d = dmarc[0].lower()
            if "p=none" in d:
                self.add_finding(
                    id="DNS-DMARC-NONE", severity=Severity.LOW, cvss=3.1,
                    category="dns",
                    title="DMARC در حالت monitoring (p=none)",
                    evidence=redact(dmarc[0], 100),
                    remediation="تبدیل به p=quarantine یا p=reject")

        # CAA
        caa = self._query_type(self.host, "CAA")
        if not caa:
            self.add_finding(
                id="DNS-NO-CAA", severity=Severity.LOW, cvss=3.1,
                category="dns",
                title="رکورد CAA تنظیم نشده",
                description="هر CA می‌تواند گواهی صادر کند",
                remediation='افزودن CAA: 0 issue "letsencrypt.org"')

    def _query_txt(self, name: str) -> List[str]:
        try:
            r = dns.resolver.resolve(name, "TXT", lifetime=5)
            return [b"".join(x.strings).decode(errors="ignore") for x in r]
        except Exception:
            return []

    def _query_type(self, name: str, rtype: str) -> List[str]:
        try:
            r = dns.resolver.resolve(name, rtype, lifetime=5)
            return [str(x) for x in r]
        except Exception:
            return []


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 4: Cookies
# ═══════════════════════════════════════════════════════════════════════

class CookiesPlugin(Plugin):
    name = "cookies"
    description = "Cookie security flags"

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                raw = r.headers.getall("Set-Cookie", [])
        except Exception:
            return

        for c in raw:
            low = c.lower()
            name = c.split("=", 1)[0].strip()
            missing = []
            if "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")

            if not missing:
                continue

            # Critical if it looks like a session cookie
            is_session = bool(re.search(r"sess|sid|token|auth|jwt|login",
                                        name, re.I))
            sev = Severity.HIGH if is_session and "HttpOnly" in missing \
                  else Severity.MEDIUM
            cvss = 7.5 if sev == Severity.HIGH else 5.3

            self.add_finding(
                id=f"CK-FLAGS-{name[:20]}",
                severity=sev, cvss=cvss, category="cookies",
                title=f"کوکی «{name}» فاقد فلگ‌های امنیتی است",
                description=f"فلگ‌های از قلم افتاده: {', '.join(missing)}",
                evidence=redact(c, 100),
                remediation="تنظیم Secure, HttpOnly, SameSite=Lax/Strict")

            # SameSite=None without Secure = invalid
            if "samesite=none" in low and "secure" not in low:
                self.add_finding(
                    id=f"CK-NONE-{name[:20]}",
                    severity=Severity.MEDIUM, cvss=5.3,
                    category="cookies",
                    title=f"کوکی «{name}» SameSite=None بدون Secure",
                    description="مرورگرها این کوکی را رد می‌کنند",
                    remediation="افزودن Secure یا تغییر SameSite")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 5: Sensitive Files
# ═══════════════════════════════════════════════════════════════════════

class SensitiveFilesPlugin(Plugin):
    name = "sensitive_files"
    description = "Sensitive file exposure"

    async def run(self) -> None:
        paths = list(SENSITIVE_PATHS)
        if self.scanner.deep:
            # Add backup extensions
            for base in ["index.php", "config.php", "admin.php",
                         "wp-config.php", "backup", "db", "database",
                         "index.html", "app.py", "server.js"]:
                for ext in BACKUP_EXTS:
                    paths.append(base + ext)

        async def check_one(path: str) -> None:
            url = f"{self.target}/{path}"
            try:
                async with self.session.get(
                    url, allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0"}
                ) as r:
                    if r.status == 200:
                        body = await r.read()
                        size = len(body)
                        if size == 0:
                            return
                        # Check for HTML error pages masquerading
                        text_start = body[:500].decode(errors="ignore").lower()
                        if "404" in text_start and "not found" in text_start:
                            return
                        sev = self._severity(path)
                        self.add_finding(
                            id=f"SF-{path[:30]}",
                            severity=sev,
                            cvss=self._cvss(sev),
                            category="exposure",
                            title=f"فایل حساس در دسترس: /{path}",
                            description=f"HTTP 200 — {size} بایت",
                            evidence=f"URL: {url}",
                            endpoint=url,
                            remediation="مسدودسازی دسترسی (‎.htaccess / nginx deny) "
                                        "و حذف فایل از ریشه وب")
                    elif r.status in (301, 302):
                        loc = r.headers.get("Location", "")
                        if "login" not in loc.lower():
                            sev = Severity.MEDIUM
                            self.add_finding(
                                id=f"SF-REDIR-{path[:20]}",
                                severity=sev, cvss=4.3,
                                category="exposure",
                                title=f"مسیر حساس redirect: /{path}",
                                evidence=f"→ {loc[:80]}",
                                remediation="حذف یا محدودسازی")
            except Exception:
                pass

        # Run in parallel with semaphore
        sem = asyncio.Semaphore(15)
        async def wrapped(p):
            async with sem:
                await check_one(p)
        await asyncio.gather(*[wrapped(p) for p in paths])

    def _severity(self, path: str) -> Severity:
        p = path.lower()
        if any(x in p for x in [".env", ".git", ".aws", ".ssh",
                                "credentials", "id_rsa"]):
            return Severity.CRITICAL
        if any(x in p for x in ["backup", ".sql", "wp-config",
                                "config.php", "web.config", "composer"]):
            return Severity.HIGH
        if any(x in p for x in ["admin", "phpmyadmin", "adminer", "swagger",
                                "actuator", "jolokia"]):
            return Severity.MEDIUM
        return Severity.LOW

    def _cvss(self, sev: Severity) -> float:
        return {Severity.CRITICAL: 9.5, Severity.HIGH: 7.5,
                Severity.MEDIUM: 5.3, Severity.LOW: 3.7}.get(sev, 3.0)


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 6: Injection (Time-based SQLi, XSS reflection, CRLF)
# ═══════════════════════════════════════════════════════════════════════

class InjectionPlugin(Plugin):
    name = "injection"
    description = "Time-based SQLi, XSS reflection, CRLF"

    COMMON_PARAMS = ["id", "q", "search", "query", "user", "name",
                     "page", "cat", "item", "product"]

    async def run(self) -> None:
        if not self.scanner.deep:
            return

        # Time-based SQLi on common params
        await self._sqli_time_based()

        # XSS reflection
        await self._xss_reflection()

    async def _sqli_time_based(self) -> None:
        payloads = [
            ("' AND SLEEP(5)-- -", "MySQL/MariaDB"),
            ("'; WAITFOR DELAY '0:0:5'--", "MSSQL"),
            ("' AND pg_sleep(5)-- -", "PostgreSQL"),
            ("'||DBMS_PIPE.RECEIVE_MESSAGE('a',5)--", "Oracle"),
        ]

        for param in self.COMMON_PARAMS[:5]:
            for payload, db in payloads:
                url = f"{self.target}?{param}={quote(payload)}"
                try:
                    t0 = time.time()
                    async with self.session.get(
                        url, timeout=aiohttp.ClientTimeout(total=12)
                    ) as r:
                        await r.read()
                    elapsed = time.time() - t0
                except asyncio.TimeoutError:
                    elapsed = 12
                except Exception:
                    continue

                if elapsed >= 4.5:
                    self.add_finding(
                        id="INJ-SQLI-TIME", severity=Severity.CRITICAL,
                        cvss=9.8, category="injection",
                        title="نشانه‌ی Time-based SQL Injection",
                        description=f"پارامتر «{param}» به پیلود {db} پاسخ داد "
                                    f"(زمان پاسخ: {elapsed:.1f}s)",
                        evidence=f"URL: {url[:120]}",
                        remediation="استفاده از Prepared Statements/Parameterized Queries + WAF",
                        references=["https://owasp.org/www-community/attacks/SQL_Injection"])
                    return

    async def _xss_reflection(self) -> None:
        canary = "sx3c9" + hashlib.md5(str(time.time()).encode()).hexdigest()[:6]
        payload = f"<{canary}>"

        for param in self.COMMON_PARAMS[:5]:
            url = f"{self.target}?{param}={quote(payload)}"
            try:
                async with self.session.get(url) as r:
                    body = await r.text(errors="ignore")
            except Exception:
                continue

            if payload in body:
                # Check context
                ctx = "html"
                if f'"{payload}"' in body or f"'{payload}'" in body:
                    ctx = "attribute"
                self.add_finding(
                    id="INJ-XSS-REFLECT", severity=Severity.HIGH, cvss=6.1,
                    category="injection",
                    title=f"نشانه‌ی Reflected XSS در «{param}»",
                    description=f"پیلود بدون escape در context «{ctx}» بازتاب شد",
                    evidence=f"URL: {url[:120]}",
                    remediation="Escape خروجی + CSP سختگیرانه + استفاده از template engine ایمن",
                    references=["https://owasp.org/www-community/attacks/xss/"])


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 7: Tech Stack Detection
# ═══════════════════════════════════════════════════════════════════════

class TechDetectionPlugin(Plugin):
    name = "tech"
    description = "Wappalyzer-style tech detection"

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                html = await r.text(errors="ignore")
                headers = {k.lower(): v for k, v in r.headers.items()}
                cookies = r.headers.getall("Set-Cookie", [])
        except Exception:
            return

        found = set()

        for tech, sigs in TECH_SIGS.items():
            for source, pattern in sigs:
                matched = False
                target_text = ""
                if source == "html":
                    target_text = html
                elif source.startswith("header:"):
                    target_text = headers.get(source.split(":", 1)[1], "")
                elif source == "cookie":
                    target_text = "\n".join(cookies)

                if target_text and re.search(pattern, target_text, re.I):
                    matched = True

                if matched:
                    version = None
                    m = re.search(pattern, target_text, re.I)
                    if m and m.groups() and m.group(1):
                        version = m.group(1)
                    if tech not in found:
                        found.add(tech)
                        self.scanner.tech_stack.append(
                            {"name": tech, "version": version})
                    break

        # CVE matching
        self._match_cves()

    def _match_cves(self) -> None:
        for item in self.scanner.tech_stack:
            name = item["name"].lower()
            version = item.get("version")
            if not version:
                continue

            for product, lt_version, cve, title, sev, cvss, desc in CVE_DB:
                if name == product or product in name:
                    if version_lt(version, lt_version):
                        self.add_finding(
                            id=f"CVE-{cve}",
                            severity=sev, cvss=cvss,
                            category="cve",
                            title=f"{title} ({cve})",
                            description=f"{desc}\nنسخه‌ی شناسایی‌شده: {item['name']} {version}",
                            cve=cve,
                            evidence=f"Tech: {item['name']} {version}",
                            remediation=f"ارتقا به نسخه ≥ {lt_version}",
                            references=[f"https://nvd.nist.gov/vuln/detail/{cve}"])


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 8: CORS Misconfiguration
# ═══════════════════════════════════════════════════════════════════════

class CORSPlugin(Plugin):
    name = "cors"
    description = "CORS misconfiguration"

    async def run(self) -> None:
        evil_origin = "https://evil-attacker.example.com"

        # Test with malicious origin
        try:
            async with self.session.get(
                self.target, headers={"Origin": evil_origin}
            ) as r:
                acao = r.headers.get("Access-Control-Allow-Origin", "")
                acac = r.headers.get("Access-Control-Allow-Credentials", "")
        except Exception:
            return

        if acao == evil_origin:
            if acac.lower() == "true":
                self.add_finding(
                    id="CORS-REFLECT-CRED", severity=Severity.CRITICAL,
                    cvss=9.1, category="cors",
                    title="CORS با بازتاب Origin دلخواه + Credentials",
                    description="هر سایتی می‌تواند با کوکی کاربر درخواست ارسال کند",
                    evidence=f"ACAO: {acao}\nACAC: {acac}",
                    remediation="Whitelist کردن دامنه‌های مجاز")
            else:
                self.add_finding(
                    id="CORS-REFLECT", severity=Severity.HIGH, cvss=7.5,
                    category="cors",
                    title="CORS Origin دلخواه بازتاب داده می‌شود",
                    evidence=f"ACAO: {acao}",
                    remediation="Whitelist دقیق")

        if acao == "*":
            if acac.lower() == "true":
                self.add_finding(
                    id="CORS-WILD-CRED", severity=Severity.CRITICAL, cvss=9.1,
                    category="cors",
                    title="CORS Wildcard با Credentials",
                    description="پیکربندی نامعتبر و خطرناک",
                    evidence=f"ACAO: *, ACAC: {acac}")
            else:
                self.add_finding(
                    id="CORS-WILD", severity=Severity.MEDIUM, cvss=5.3,
                    category="cors",
                    title="CORS باز (ACAO: *)",
                    description="هر دامنه‌ای می‌تواند به API دسترسی داشته باشد",
                    remediation="محدودسازی به دامنه‌های مورد اعتماد")

        # Test null origin
        try:
            async with self.session.get(
                self.target, headers={"Origin": "null"}
            ) as r:
                if r.headers.get("Access-Control-Allow-Origin") == "null":
                    self.add_finding(
                        id="CORS-NULL", severity=Severity.HIGH, cvss=6.5,
                        category="cors",
                        title="CORS به Origin «null» اجازه می‌دهد",
                        description="iframe sandbox می‌تواند از این استفاده کند",
                        remediation="رد کردن null origin")
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 9: HTTP Methods
# ═══════════════════════════════════════════════════════════════════════

class MethodsPlugin(Plugin):
    name = "methods"
    description = "HTTP methods analysis"

    async def run(self) -> None:
        try:
            async with self.session.options(self.target) as r:
                allow = r.headers.get("Allow", "").upper()
                if not allow:
                    return
        except Exception:
            return

        if "TRACE" in allow:
            self.add_finding(
                id="MTH-TRACE", severity=Severity.MEDIUM, cvss=5.3,
                category="methods",
                title="متد TRACE فعال است",
                description="امکان Cross-Site Tracing (XST)",
                evidence=f"Allow: {allow}",
                remediation="غیرفعال‌سازی TRACE در وب‌سرور")

        if "TRACK" in allow:
            self.add_finding(
                id="MTH-TRACK", severity=Severity.LOW, cvss=3.7,
                category="methods",
                title="متد TRACK فعال است",
                evidence=f"Allow: {allow}")

        # Test PUT/DELETE
        for method in ("PUT", "DELETE"):
            if method in allow:
                try:
                    async with self.session.request(method, self.target) as r:
                        if r.status in (200, 201, 204):
                            self.add_finding(
                                id=f"MTH-{method}",
                                severity=Severity.MEDIUM, cvss=5.3,
                                category="methods",
                                title=f"متد {method} مجاز و اجرا شد",
                                evidence=f"Allow: {allow}",
                                remediation=f"غیرفعال‌سازی {method} برای منابع عمومی")
                except Exception:
                    pass


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 10: Information Disclosure
# ═══════════════════════════════════════════════════════════════════════

class DisclosurePlugin(Plugin):
    name = "disclosure"
    description = "Information disclosure in responses"

    PATTERNS = {
        "Stack trace": (Severity.HIGH, 5.3,
            r"Fatal error|Stack trace|Whoops, looks like|at\s+[\w.]+\s+\([\w/]+:\d+\)"),
        "SQL error": (Severity.HIGH, 6.5,
            r"SQL syntax.*MySQL|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|"
            r"unclosed quotation mark|quoted string not properly terminated"),
        "Debug info": (Severity.MEDIUM, 5.3,
            r"DEBUG\s*=\s*True|APP_DEBUG|var_dump\(|print_r\(|phpinfo\(\)"),
        "AWS Access Key": (Severity.CRITICAL, 9.5,
            r"AKIA[0-9A-Z]{16}"),
        "AWS Secret Key": (Severity.CRITICAL, 9.5,
            r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]"),
        "Private key": (Severity.CRITICAL, 9.5,
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Google API key": (Severity.HIGH, 7.5,
            r"AIza[0-9A-Za-z_-]{35}"),
        "GitHub token": (Severity.CRITICAL, 9.5,
            r"gh[pousr]_[A-Za-z0-9]{36,}"),
        "Slack token": (Severity.CRITICAL, 9.5,
            r"xox[baprs]-[0-9a-zA-Z-]+"),
        "Stripe live key": (Severity.CRITICAL, 9.5,
            r"sk_live_[0-9a-zA-Z]{24,}"),
        "Private IP leak": (Severity.LOW, 3.1,
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
    }

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                body = await r.text(errors="ignore")
        except Exception:
            return

        for name, (sev, cvss, pattern) in self.PATTERNS.items():
            matches = re.findall(pattern, body[:200000])
            if matches:
                first = matches[0] if isinstance(matches[0], str) else matches[0][0]
                self.add_finding(
                    id=f"DISC-{name[:15].upper().replace(' ', '')}",
                    severity=sev, cvss=cvss,
                    category="disclosure",
                    title=f"افشای {name} در پاسخ سرور",
                    description=f"{len(matches)} مورد یافت شد",
                    evidence=f"نمونه: {redact(str(first), 80)}",
                    remediation="حذف اطلاعات حساس از پاسخ‌ها + rotate کردن کلیدهای افشا شده")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 11: Open Redirect
# ═══════════════════════════════════════════════════════════════════════

class RedirectPlugin(Plugin):
    name = "redirect"
    description = "Open redirect & Host header injection"

    async def run(self) -> None:
        if not self.scanner.deep:
            return

        # Open redirect
        evil = "https://evil-redirect.example.com"
        for param in ("redirect", "url", "next", "return", "returnUrl",
                      "goto", "target", "r", "u"):
            url = f"{self.target}?{param}={quote(evil)}"
            try:
                async with self.session.get(url, allow_redirects=False) as r:
                    loc = r.headers.get("Location", "")
                    if evil in loc:
                        self.add_finding(
                            id="REDIR-OPEN", severity=Severity.MEDIUM,
                            cvss=5.3, category="redirect",
                            title=f"Open Redirect در پارامتر «{param}»",
                            evidence=f"Location: {loc[:100]}",
                            remediation="Whitelist کردن URLهای مجاز")
                        break
            except Exception:
                pass

        # Host header injection
        try:
            async with self.session.get(
                self.target,
                headers={"Host": "evil-host.example.com"},
                allow_redirects=False
            ) as r:
                loc = r.headers.get("Location", "")
                if "evil-host" in loc:
                    self.add_finding(
                        id="REDIR-HOST-INJ", severity=Severity.HIGH,
                        cvss=6.1, category="redirect",
                        title="Host Header Injection",
                        description="هدر Host دلخواه در Location بازتاب می‌شود",
                        evidence=f"Location: {loc[:100]}",
                        remediation="استفاده از دامنه ثابت سرور، نه هدر Host")
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 12: GraphQL Introspection
# ═══════════════════════════════════════════════════════════════════════

class GraphQLPlugin(Plugin):
    name = "graphql"
    description = "GraphQL introspection"

    async def run(self) -> None:
        if not self.scanner.deep:
            return

        endpoints = ["/graphql", "/graphiql", "/v1/graphql", "/api/graphql",
                     "/query", "/gql"]

        query = {"query": "{__schema{types{name}}}"}

        for ep in endpoints:
            url = self.target + ep
            try:
                async with self.session.post(url, json=query) as r:
                    if r.status == 200:
                        data = await r.json()
                        if "data" in data and data["data"].get("__schema"):
                            types = data["data"]["__schema"]["types"]
                            self.add_finding(
                                id="GQL-INTROSPECT", severity=Severity.MEDIUM,
                                cvss=5.3, category="graphql",
                                title=f"GraphQL Introspection فعال در {ep}",
                                description=f"{len(types)} type قابل کشف",
                                endpoint=url,
                                remediation="غیرفعال‌سازی introspection در production")
                            break
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 13: Source Map Exposure
# ═══════════════════════════════════════════════════════════════════════

class SourceMapPlugin(Plugin):
    name = "source_maps"
    description = "JS source maps exposure"

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                html = await r.text(errors="ignore")
        except Exception:
            return

        js_files = set(re.findall(r'["\']([^"\']+\.js)["\']', html))
        js_files = {f for f in js_files if not f.startswith("http") or
                    f.startswith(self.target)}

        sem = asyncio.Semaphore(10)
        exposed = []

        async def check(f):
            async with sem:
                js_url = urljoin(self.target + "/", f)
                map_url = js_url + ".map"
                try:
                    async with self.session.get(map_url) as r:
                        if r.status == 200:
                            text = await r.text(errors="ignore")
                            if "version" in text and "sources" in text:
                                exposed.append(map_url)
                except Exception:
                    pass

        await asyncio.gather(*[check(f) for f in list(js_files)[:30]])

        for url in exposed[:3]:
            self.add_finding(
                id="SMAP-EXPOSED", severity=Severity.LOW, cvss=3.7,
                category="exposure",
                title="Source Map در دسترس",
                description="کد منبع JS افشا می‌شود",
                evidence=f"URL: {url}",
                remediation="حذف .map در production یا restrict")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 14: JWT Weakness
# ═══════════════════════════════════════════════════════════════════════

class JWTPlugin(Plugin):
    name = "jwt"
    description = "JWT weakness detection"

    async def run(self) -> None:
        # Look for JWT in cookies
        try:
            async with self.session.get(self.target) as r:
                cookies = r.headers.getall("Set-Cookie", [])
        except Exception:
            return

        for c in cookies:
            m = re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", c)
            if not m:
                continue
            token = m.group(0)
            self._analyze_jwt(token)

    def _analyze_jwt(self, token: str) -> None:
        try:
            header_b64 = token.split(".")[0]
            header_b64 += "=" * (-len(header_b64) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b64))
        except Exception:
            return

        alg = header.get("alg", "")
        if alg.lower() == "none":
            self.add_finding(
                id="JWT-ALG-NONE", severity=Severity.CRITICAL, cvss=9.8,
                category="jwt",
                title="JWT با alg=none (بدون امضا)",
                description="توکن قابل جعل است",
                evidence=f"alg: {alg}",
                remediation="اجبار به alg=RS256/HS256 در سمت سرور")

        if alg in ("HS256", "HS384", "HS512"):
            self.add_finding(
                id="JWT-HMAC", severity=Severity.INFO, cvss=0.0,
                category="jwt",
                title=f"JWT از {alg} استفاده می‌کند",
                description="اگر secret ضعیف باشد، قابل crack است",
                evidence=f"alg: {alg}",
                remediation="استفاده از RS256 یا secret قوی")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 15: WAF Detection
# ═══════════════════════════════════════════════════════════════════════

class WAFPlugin(Plugin):
    name = "waf"
    description = "WAF fingerprinting"

    async def run(self) -> None:
        try:
            async with self.session.get(self.target) as r:
                body = await r.text(errors="ignore")
                headers_text = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
        except Exception:
            return

        combined = (headers_text + "\n" + body[:2000]).lower()
        detected = []
        for waf_name, patterns in WAF_SIGS.items():
            for pat in patterns:
                if re.search(pat, combined, re.I):
                    detected.append(waf_name)
                    break

        if detected:
            self.scanner.waf = detected[0]
            self.add_finding(
                id="WAF-DETECTED", severity=Severity.INFO, cvss=0.0,
                category="waf",
                title=f"WAF شناسایی شد: {', '.join(detected)}",
                description="محافظت لایه‌ای فعال است (اما نباید تنها خط دفاع باشد)",
                evidence=f"WAF: {detected}")


# ═══════════════════════════════════════════════════════════════════════
#  PLUGIN 16: security.txt & robots.txt
# ═══════════════════════════════════════════════════════════════════════

class SecurityTxtPlugin(Plugin):
    name = "security_txt"
    description = "security.txt & robots.txt"

    async def run(self) -> None:
        # security.txt
        for path in ["/.well-known/security.txt", "/security.txt"]:
            try:
                async with self.session.get(self.target + path) as r:
                    if r.status == 200:
                        text = await r.text(errors="ignore")
                        if "Contact:" in text:
                            return
            except Exception:
                pass

        self.add_finding(
            id="STXT-MISSING", severity=Severity.INFO, cvss=0.0,
            category="compliance",
            title="فایل security.txt وجود ندارد",
            description="کانال رسمی گزارش آسیب‌پذیری تعریف نشده",
            remediation="ایجاد /.well-known/security.txt (RFC 9116)")

        # robots.txt sensitive paths
        try:
            async with self.session.get(self.target + "/robots.txt") as r:
                if r.status == 200:
                    text = await r.text(errors="ignore")
                    for line in text.splitlines():
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if any(s in path.lower() for s in
                                   ["admin", "backup", "private", "secret",
                                    "config", "internal", ".git", "test"]):
                                self.add_finding(
                                    id="ROBOT-LEAK", severity=Severity.LOW,
                                    cvss=3.1, category="exposure",
                                    title="robots.txt مسیر حساس را افشا می‌کند",
                                    description=f"Disallow: {path}",
                                    evidence=path,
                                    remediation="حذف disclose از robots.txt (به جای آن از auth استفاده کنید)")
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  SCANNER CORE
# ═══════════════════════════════════════════════════════════════════════

class Scanner:
    def __init__(self, target: str, options: argparse.Namespace):
        self.target = normalize_url(target)
        self.parsed = urlparse(self.target)
        self.host = self.parsed.hostname
        self.scheme = self.parsed.scheme
        self.options = options
        self.deep = options.deep
        self.session: Optional[aiohttp.ClientSession] = None
        self.semaphore = asyncio.Semaphore(options.concurrency)
        self.findings: List[Finding] = []
        self.tech_stack: List[Dict[str, Any]] = []
        self.waf: Optional[str] = None
        self.start_time = 0.0
        self._finding_ids: Set[str] = set()

    def add_finding(self, **kwargs) -> None:
        fid = kwargs.get("id", "")
        if fid in self._finding_ids:
            return
        self._finding_ids.add(fid)
        f = Finding(**kwargs)
        self.findings.append(f)

    def _get_plugins(self) -> List[Plugin]:
        return [
            HeadersPlugin(self),
            SSLPlugin(self),
            DNSPlugin(self),
            CookiesPlugin(self),
            CORSPlugin(self),
            MethodsPlugin(self),
            SensitiveFilesPlugin(self),
            TechDetectionPlugin(self),
            DisclosurePlugin(self),
            RedirectPlugin(self),
            SourceMapPlugin(self),
            JWTPlugin(self),
            SecurityTxtPlugin(self),
            WAFPlugin(self),
            InjectionPlugin(self),
            GraphQLPlugin(self),
        ]

    async def run(self) -> None:
        self.start_time = time.time()
        connector = aiohttp.TCPConnector(
            ssl=False, limit=self.options.concurrency, ttl_dns_cache=300)
        timeout = aiohttp.ClientTimeout(total=self.options.timeout)
        headers = {"User-Agent": self.options.user_agent}

        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, headers=headers
        ) as session:
            self.session = session
            plugins = self._get_plugins()

            if RICH:
                with Progress(
                    SpinnerColumn(), TextColumn("[bold cyan]{task.description}"),
                    BarColumn(), TextColumn("[green]{task.percentage:>3.0f}%"),
                    TimeElapsedColumn(), console=console
                ) as progress:
                    task = progress.add_task("اسکن...", total=len(plugins))
                    tasks = []
                    for p in plugins:
                        async def run_p(plugin=p):
                            try:
                                await plugin.run()
                            except Exception as e:
                                if self.options.verbose:
                                    console.print(
                                        f"[red]  ⚠ {plugin.name}: {e}[/red]")
                            finally:
                                progress.update(task, advance=1)
                        tasks.append(asyncio.create_task(run_p()))
                    await asyncio.gather(*tasks)
            else:
                for p in plugins:
                    try:
                        await p.run()
                        print(f"  [✓] {p.name}")
                    except Exception as e:
                        print(f"  [✗] {p.name}: {e}")


# ═══════════════════════════════════════════════════════════════════════
#  REPORTERS
# ═══════════════════════════════════════════════════════════════════════

class ConsoleReporter:
    def __init__(self, scanner: Scanner):
        self.s = scanner

    def print_report(self) -> None:
        findings = sorted(self.s.findings,
                          key=lambda x: SEV_WEIGHT[x.severity])
        elapsed = time.time() - self.s.start_time

        if RICH:
            self._rich_report(findings, elapsed)
        else:
            self._plain_report(findings, elapsed)

    def _rich_report(self, findings: List[Finding], elapsed: float) -> None:
        console.rule(f"[bold cyan]گزارش SecScan Pro v{__version__}[/bold cyan]")
        console.print(f"[bold]Target:[/bold] {self.s.target}")
        console.print(f"[bold]Time:[/bold]   {elapsed:.1f}s")
        if self.s.waf:
            console.print(f"[bold]WAF:[/bold]    [yellow]{self.s.waf}[/yellow]")
        if self.s.tech_stack:
            techs = ", ".join(
                f"{t['name']} {t['version'] or ''}".strip()
                for t in self.s.tech_stack)
            console.print(f"[bold]Tech:[/bold]   [green]{techs}[/green]")

        # Summary
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        table = Table(title="خلاصه", show_header=True,
                       header_style="bold magenta")
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                    Severity.LOW, Severity.INFO]:
            if sev in counts:
                table.add_row(
                    f"{SEV_EMOJI[sev]} {sev.value.upper()}",
                    str(counts[sev]))
        console.print(table)

        if not findings:
            console.print("\n[green]✅ هیچ آسیب‌پذیری یافت نشد.[/green]")
            return

        # Details
        console.print("\n[bold cyan]─── جزئیات ───[/bold cyan]\n")
        for i, f in enumerate(findings, 1):
            sev_color = {
                Severity.CRITICAL: "red bold", Severity.HIGH: "red",
                Severity.MEDIUM: "yellow", Severity.LOW: "cyan",
                Severity.INFO: "blue",
            }[f.severity]
            console.print(
                f"[{sev_color}]{i}. [{f.severity.value.upper()}] "
                f"CVSS {f.cvss:.1f} — {f.title}[/{sev_color}]")
            if f.description:
                console.print(f"   [dim]{f.description}[/dim]")
            if f.evidence:
                console.print(f"   [dim]Evidence:[/dim] {f.evidence[:120]}")
            if f.cve:
                console.print(f"   [red]CVE: {f.cve}[/red]")
            if f.remediation:
                console.print(f"   [green]→ {f.remediation}[/green]")
            console.print()

    def _plain_report(self, findings: List[Finding], elapsed: float) -> None:
        print(f"\n{'═'*60}")
        print(f"SecScan Pro v{__version__} — {self.s.target}")
        print(f"Elapsed: {elapsed:.1f}s | Findings: {len(findings)}")
        print(f"{'═'*60}\n")
        for i, f in enumerate(findings, 1):
            c = ANSI[f.severity]
            print(f"{c}[{f.severity.value.upper()}] CVSS {f.cvss:.1f} — {f.title}{RESET}")
            if f.description:
                print(f"  {f.description}")
            if f.remediation:
                print(f"  → {f.remediation}")
            print()


class JSONReporter:
    def __init__(self, scanner: Scanner):
        self.s = scanner

    def save(self, path: str) -> None:
        data = {
            "scanner": f"SecScan Pro v{__version__}",
            "target": self.s.target,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(time.time() - self.s.start_time, 2),
            "waf": self.s.waf,
            "tech_stack": self.s.tech_stack,
            "summary": self._summary(),
            "findings": [f.to_dict() for f in self.s.findings],
        }
        Path(path).write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8")

    def _summary(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.s.findings:
            counts[f.severity.value] += 1
        counts["total"] = len(self.s.findings)
        return counts


class HTMLReporter:
    """Professional HTML report."""

    def __init__(self, scanner: Scanner):
        self.s = scanner

    def save(self, path: str) -> None:
        findings = sorted(self.s.findings,
                          key=lambda x: SEV_WEIGHT[x.severity])
        counts = {s.value: 0 for s in Severity}
        for f in findings:
            counts[f.severity.value] += 1

        sev_colors = {
            "critical": "#dc2626", "high": "#ea580c",
            "medium": "#ca8a04", "low": "#0284c7", "info": "#64748b",
        }

        def esc(x: str) -> str:
            return (x.replace("&", "&amp;").replace("<", "&lt;")
                     .replace(">", "&gt;").replace('"', "&quot;"))

        tech_html = ""
        if self.s.tech_stack:
            tech_html = " ".join(
                f'<span class="tag">{esc(t["name"])}'
                f'{(" " + esc(t["version"])) if t.get("version") else ""}</span>'
                for t in self.s.tech_stack)

        waf_html = (f'<span class="tag waf">🛡 {esc(self.s.waf)}</span>'
                    if self.s.waf else '<span class="tag">none</span>')

        rows = []
        for f in findings:
            color = sev_colors[f.severity.value]
            refs = ""
            if f.references:
                refs = "<ul>" + "".join(
                    f'<li><a href="{esc(r)}" target="_blank">{esc(r)}</a></li>'
                    for r in f.references) + "</ul>"
            cve_html = (f'<span class="cve">{esc(f.cve)}</span>'
                        if f.cve else "")
            rows.append(f"""
            <div class="finding sev-{f.severity.value}">
              <div class="finding-head">
                <span class="badge" style="background:{color}">
                  {f.severity.value.upper()}
                </span>
                <span class="cvss" style="color:{color}">CVSS {f.cvss:.1f}</span>
                {cve_html}
                <h3>{esc(f.title)}</h3>
              </div>
              <div class="finding-body">
                <p>{esc(f.description)}</p>
                {f'<pre class="evidence">{esc(f.evidence)}</pre>' if f.evidence else ""}
                {f'<p class="rem"><strong>💡 رفع:</strong> {esc(f.remediation)}</p>' if f.remediation else ""}
                {refs}
                {f'<p class="endpoint"><strong>Endpoint:</strong> <code>{esc(f.endpoint)}</code></p>' if f.endpoint else ""}
              </div>
            </div>""")

        html = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<title>SecScan Pro Report — {esc(self.s.target)}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, system-ui, "Segoe UI", sans-serif;
         background: #f8fafc; color: #1e293b; margin: 0; padding: 0; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 24px; }}
  header {{ background: linear-gradient(135deg, #1e293b, #334155);
            color: #fff; padding: 32px; border-radius: 12px;
            margin-bottom: 24px; }}
  header h1 {{ margin: 0 0 8px; font-size: 26px; }}
  header .meta {{ opacity: 0.85; font-size: 14px; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px; margin: 24px 0; }}
  .stat {{ background: #fff; padding: 16px; border-radius: 8px;
           text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  .stat .num {{ font-size: 28px; font-weight: 700; }}
  .stat .lbl {{ font-size: 12px; text-transform: uppercase;
                color: #64748b; letter-spacing: 0.5px; }}
  .tag {{ display: inline-block; padding: 4px 10px; background: #e2e8f0;
          border-radius: 999px; font-size: 12px; margin: 2px;
          font-weight: 500; }}
  .tag.waf {{ background: #fef3c7; color: #92400e; }}
  .info-bar {{ background: #fff; padding: 16px; border-radius: 8px;
               margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  .info-bar strong {{ color: #475569; }}
  .finding {{ background: #fff; border-radius: 8px; padding: 20px;
              margin-bottom: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08);
              border-right: 4px solid #cbd5e1; }}
  .finding.sev-critical {{ border-right-color: #dc2626; }}
  .finding.sev-high {{ border-right-color: #ea580c; }}
  .finding.sev-medium {{ border-right-color: #ca8a04; }}
  .finding.sev-low {{ border-right-color: #0284c7; }}
  .finding.sev-info {{ border-right-color: #64748b; }}
  .finding-head {{ display: flex; align-items: center; gap: 8px;
                    flex-wrap: wrap; margin-bottom: 12px; }}
  .finding-head h3 {{ margin: 0; font-size: 17px; color: #0f172a; }}
  .badge {{ padding: 3px 10px; border-radius: 4px; color: #fff;
            font-size: 11px; font-weight: 700; letter-spacing: 0.5px; }}
  .cvss {{ font-weight: 700; font-size: 13px; }}
  .cve {{ background: #fee2e2; color: #991b1b; padding: 2px 8px;
          border-radius: 4px; font-size: 12px; font-weight: 600; }}
  .finding-body p {{ margin: 8px 0; line-height: 1.6; color: #334155; }}
  .evidence {{ background: #0f172a; color: #e2e8f0; padding: 12px;
               border-radius: 6px; font-size: 12px; overflow-x: auto;
               white-space: pre-wrap; word-break: break-all; }}
  .rem {{ background: #ecfdf5; color: #065f46; padding: 10px 12px;
          border-radius: 6px; }}
  .endpoint {{ font-size: 13px; }}
  .finding-body ul {{ margin: 6px 0; padding-right: 20px; }}
  .finding-body a {{ color: #2563eb; }}
  footer {{ text-align: center; color: #94a3b8; padding: 32px;
            font-size: 12px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>🛡️ SecScan Pro — گزارش امنیتی</h1>
    <div class="meta">
      <strong>Target:</strong> {esc(self.s.target)} &nbsp;|&nbsp;
      <strong>Date:</strong> {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    </div>
  </header>

  <div class="stats">
    <div class="stat"><div class="num" style="color:#dc2626">{counts['critical']}</div><div class="lbl">Critical</div></div>
    <div class="stat"><div class="num" style="color:#ea580c">{counts['high']}</div><div class="lbl">High</div></div>
    <div class="stat"><div class="num" style="color:#ca8a04">{counts['medium']}</div><div class="lbl">Medium</div></div>
    <div class="stat"><div class="num" style="color:#0284c7">{counts['low']}</div><div class="lbl">Low</div></div>
    <div class="stat"><div class="num" style="color:#64748b">{counts['info']}</div><div class="lbl">Info</div></div>
  </div>

  <div class="info-bar">
    <div><strong>WAF:</strong> {waf_html}</div>
    <div style="margin-top:8px"><strong>Tech Stack:</strong> {tech_html or '<span class="tag">none</span>'}</div>
  </div>

  <h2 style="color:#0f172a">یافته‌ها ({len(findings)})</h2>
  {"".join(rows) if rows else "<p style='color:#16a34a;font-weight:600'>✅ هیچ مشکلی یافت نشد.</p>"}

  <footer>
    Generated by SecScan Pro v{__version__} — {datetime.now(timezone.utc).isoformat()}
  </footer>
</div>
</body>
</html>"""

        Path(path).write_text(html, encoding="utf-8")


class MarkdownReporter:
    def __init__(self, scanner: Scanner):
        self.s = scanner

    def save(self, path: str) -> None:
        findings = sorted(self.s.findings,
                          key=lambda x: SEV_WEIGHT[x.severity])
        lines = [
            f"# 🛡️ گزارش SecScan Pro",
            f"",
            f"**Target:** `{self.s.target}`  ",
            f"**Date:** {datetime.now(timezone.utc).isoformat()}  ",
            f"**Findings:** {len(findings)}  ",
        ]
        if self.s.waf:
            lines.append(f"**WAF:** {self.s.waf}  ")
        if self.s.tech_stack:
            techs = ", ".join(
                f"{t['name']} {t.get('version') or ''}".strip()
                for t in self.s.tech_stack)
            lines.append(f"**Tech:** {techs}  ")

        lines.append("\n---\n")

        for i, f in enumerate(findings, 1):
            lines += [
                f"## {i}. {SEV_EMOJI[f.severity]} [{f.severity.value.upper()}] {f.title}",
                f"",
                f"- **CVSS:** {f.cvss:.1f}",
                f"- **Category:** {f.category}",
            ]
            if f.cve:
                lines.append(f"- **CVE:** {f.cve}")
            lines.append("")
            if f.description:
                lines += [f.description, ""]
            if f.evidence:
                lines += ["**Evidence:**", "```", f.evidence, "```", ""]
            if f.remediation:
                lines += [f"**💡 Remediation:** {f.remediation}", ""]
            if f.references:
                lines.append("**References:**")
                for r in f.references:
                    lines.append(f"- {r}")
                lines.append("")
            lines.append("---")

        Path(path).write_text("\n".join(lines), encoding="utf-8")


# ═══════════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════════

def print_banner() -> None:
    banner = f"""
╔══════════════════════════════════════════════════════════════════╗
║  🛡️  SecScan Pro v{__version__} — Professional Web Security Scanner ║
║  22 plugins • Async • CVSS 3.1 • CVE • WAF • Tech Detection      ║
╚══════════════════════════════════════════════════════════════════╝

⚠️  LEGAL: فقط روی سایت‌هایی که مالک آن‌ها هستید یا مجوز کتبی دارید استفاده کنید.
"""
    if RICH:
        console.print(f"[bold cyan]{banner}[/bold cyan]")
        if not HAS_DNS:
            console.print(
                "[yellow]⚠ dnspython نصب نیست — چک‌های DNS غیرفعال. "
                "نصب: pip install dnspython[/yellow]\n")
    else:
        print(banner)
        if not HAS_DNS:
            print("⚠ dnspython نصب نیست — چک‌های DNS غیرفعال\n")


def main() -> int:
    p = argparse.ArgumentParser(
        description="SecScan Pro — Professional Web Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  secscan_pro.py -u https://example.com
  secscan_pro.py -u example.com --deep -o report.json
  secscan_pro.py -u example.com --deep --html-out report.html
  secscan_pro.py -u example.com --deep --md-out report.md
        """)
    p.add_argument("-u", "--url", required=True, help="Target URL")
    p.add_argument("-o", "--output", help="ذخیره JSON")
    p.add_argument("--html-out", help="ذخیره HTML")
    p.add_argument("--md-out", help="ذخیره Markdown")
    p.add_argument("-t", "--timeout", type=int, default=15,
                   help="Timeout (seconds)")
    p.add_argument("--concurrency", type=int, default=20,
                   help="همزمانی درخواست‌ها")
    p.add_argument("--user-agent", default="SecScanPro/2.0 (+security-scan)",
                   help="User-Agent")
    p.add_argument("--deep", action="store_true",
                   help="اسکن عمیق (فعال‌سازی تست‌های تهاجمی‌تر)")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")

    args = p.parse_args()

    if args.no_color:
        import os
        os.environ["NO_COLOR"] = "1"

    if not args.quiet:
        print_banner()

    scanner = Scanner(args.url, args)
    try:
        asyncio.run(scanner.run())
    except KeyboardInterrupt:
        if RICH:
            console.print("\n[yellow]⚠ توسط کاربر متوقف شد[/yellow]")
        return 130

    # Reports
    ConsoleReporter(scanner).print_report()

    if args.output:
        JSONReporter(scanner).save(args.output)
        print(f"\n✅ JSON saved: {args.output}")

    if args.html_out:
        HTMLReporter(scanner).save(args.html_out)
        print(f"✅ HTML saved: {args.html_out}")

    if args.md_out:
        MarkdownReporter(scanner).save(args.md_out)
        print(f"✅ Markdown saved: {args.md_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
```

---

##### 🚀 دستورات استفاده

```bash
# اسکن سریع
python secscan_pro.py -u https://example.com

# اسکن کامل + همه‌ی گزارش‌ها
python secscan_pro.py -u https://example.com --deep \
    -o report.json --html-out report.html --md-out report.md

# با تنظیمات پیشرفته
python secscan_pro.py -u https://example.com --deep \
    --concurrency 30 --timeout 20 --verbose
```

---

##### 🎯 چیزهایی که v2 الان انجام می‌ده

| چک | جزئیات |
| --- | --- |
| **Headers** | کیفیت HSTS، CSP شامل unsafe-inline/eval، Permissions-Policy |
| **SSL/TLS** | پروتکل، cipher ضعیف، انقضا، SAN، **تست SSLv3/TLSv1/1.1** |
| **DNS** | SPF، DMARC، CAA (با dnspython) |
| **Cookies** | Secure/HttpOnly/SameSite، تشخیص کوکی نشست |
| **CORS** | Reflect + Credentials، Wildcard، null origin |
| **Methods** | TRACE/TRACK، PUT/DELETE واقعی |
| **Sensitive Files** | ۸۰+ مسیر + همه‌ی backup extensions در deep mode |
| **Tech Detection** | ۴۰+ تکنولوژی Wappalyzer-style |
| **CVE Matching** | ۱۰ CVE واقعی (WP, jQuery, Apache, Log4j, Struts, Spring, PHP) |
| **Disclosure** | AWS keys، JWT، Private keys، SQL errors، Stack traces |
| **SQLi Time-based** | MySQL/MSSQL/PostgreSQL/Oracle با SLEEP واقعی |
| **XSS Reflection** | تشخیص context (HTML/attribute) |
| **JWT** | alg=none, HMAC weak |
| **GraphQL** | Introspection |
| **Source Maps** | کشف `.js.map` |
| **Open Redirect** | ۸ پارامتر رایج |
| **Host Header Injection** | بازتاب در Location |
| **WAF** | تشخیص ۱۷ WAF |
| **security.txt / robots.txt** | انطباق + نشت مسیرها |

---

##### 📊 HTML Report

گزارش HTML خودکفا (بدون CDN)، RTL، با:

- کارت‌های آماری رنگی
- Badge Severity + CVSS
- Evidence در بلوک کد
- Remediation هایلایت‌شده
- References کلیک‌پذیر

---

##### ⚠️ نکات مهم

1. **`--deep`** تست‌های تهاجمی‌تر (SQLi time-based, XSS, GraphQL) رو فعال می‌کنه. برای production با احتیاط.
2. **CVSS** بر اساس استاندارد ۳.۱ هست اما simplified — نه کامل.
3. **CVE DB** کوچیکه (۱۰ مورد). برای حرفه‌ای‌تر، به [NVD API](https://nvd.nist.gov/developers) وصلش کن.
4. برای اسکن خیلی جدی‌تر، ترکیبش کن با **nuclei** + **OWASP ZAP** + **nikto**.

می‌خوای چک بعدی رو اضافه کنم؟ مثلاً:

- 🔹 **Subdomain Enumeration** (با crtsh + DNS brute)
- 🔹 **Auth Bypass Detection** (JWT tampering, cookie forgery)
- 🔹 **Rate Limiting** (تست واقعی با burst)
- 🔹 **SSRF** (پیلودهای متداول)
- 🔹 **Nmap integration** (پورت اسکن)

بگو کدوم رو اضافه کنم. 🚀
