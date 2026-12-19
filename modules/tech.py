"""
Technology Detection
Author : 0ct0pu3
VERSION : 1.0.0
"""

from __future__ import annotations
import asyncio
import base64
import re
import uuid

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from rich.table import Table

from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.models import ModuleResult, Finding, Severity

class _CaseInsensitiveDict(dict):
    """Case-insensitive dict for HTTP header lookups."""

    def __init__(self):
        super().__init__()
        self._lower = {}

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self._lower[key.lower()] = value

    def __contains__(self, key):
        return isinstance(key, str) and key.lower() in self._lower

    def get(self, key, default=None):
        if isinstance(key, str):
            return self._lower.get(key.lower(), default)
        return default


# Technology Object
@dataclass
class Technology:
    name: str
    category: str
    version: str = "-"
    confidence: int = 0
    evidence: list[str] = field(default_factory=list)



_TECH_SIGS_LOADED = False

HEADER_SIGNATURES = {}
PRESENCE_HEADER_SIGNATURES = {}
REVERSE_PROXY_SIGNATURES = {}
CDN_SIGNATURES = {}
WAF_SIGNATURES = {}
CMS_SIGNATURES = {}
COOKIE_PREFIX_SIGNATURES = []
HTML_SIGNATURES = {}
COOKIE_SIGNATURES = {}
SCRIPT_SIGNATURES = {}
LINK_SIGNATURES = {}
INLINE_JS_SIGNATURES = {}
DOM_ATTRIBUTE_SIGNATURES = {}
URL_SIGNATURES = {}
TECH_VERSION_PATTERNS = {}
FORM_SIGNATURES = {}
OS_SIGNATURES = {}
DB_ERROR_PATTERNS = {}
DB_HEADER_HINTS = {}
ADMIN_PANEL_PATHS = {}
SENSITIVE_PATHS = {}
API_ENDPOINT_PATHS = {}
EOL_VERSION_RULES = {}
FAVICON_HASHES = {}


def _compile_header_style_signatures(signature_dict):
    for _header, technologies in signature_dict.items():
        for _name, info in technologies.items():
            pattern = info.get("pattern")
            if isinstance(pattern, str):
                info["pattern"] = re.compile(pattern, re.I)


def _compile_cms_signatures(cms_dict):
    for _category, technologies in cms_dict.items():
        for _name, info in technologies.items():
            pattern = info.get("pattern")
            if isinstance(pattern, str):
                info["pattern"] = re.compile(pattern, re.I)


def _compile_pattern_list_dict(pattern_list_dict):
    for name, patterns in pattern_list_dict.items():
        pattern_list_dict[name] = [
            re.compile(p, re.I) if isinstance(p, str) else p for p in patterns
        ]


async def _ensure_tech_signatures_loaded():
    global _TECH_SIGS_LOADED
    if _TECH_SIGS_LOADED:
        return
    data = await load_json_data("tech_signatures.json")
    if not data or _TECH_SIGS_LOADED:
        return
    HEADER_SIGNATURES.update(data.get("header_signatures", {}))
    PRESENCE_HEADER_SIGNATURES.update(data.get("presence_header_signatures", {}))
    REVERSE_PROXY_SIGNATURES.update(data.get("reverse_proxy_signatures", {}))
    CDN_SIGNATURES.update(data.get("cdn_signatures", {}))
    WAF_SIGNATURES.update(data.get("waf_signatures", {}))
    CMS_SIGNATURES.update(data.get("cms_signatures", {}))
    COOKIE_PREFIX_SIGNATURES.extend(data.get("cookie_prefix_signatures", []))
    HTML_SIGNATURES.update(data.get("html_signatures", {}))
    COOKIE_SIGNATURES.update(data.get("cookie_signatures", {}))
    SCRIPT_SIGNATURES.update(data.get("script_signatures", {}))
    LINK_SIGNATURES.update(data.get("link_signatures", {}))
    INLINE_JS_SIGNATURES.update(data.get("inline_js_signatures", {}))
    DOM_ATTRIBUTE_SIGNATURES.update(data.get("dom_attribute_signatures", {}))
    URL_SIGNATURES.update(data.get("url_signatures", {}))
    TECH_VERSION_PATTERNS.update(data.get("tech_version_patterns", {}))
    FORM_SIGNATURES.update(data.get("form_signatures", {}))
    OS_SIGNATURES.update(data.get("os_signatures", {}))
    DB_ERROR_PATTERNS.update(data.get("db_error_patterns", {}))
    DB_HEADER_HINTS.update(data.get("db_header_hints", {}))
    ADMIN_PANEL_PATHS.update(data.get("admin_panel_paths", {}))
    SENSITIVE_PATHS.update(data.get("sensitive_paths", {}))
    API_ENDPOINT_PATHS.update(data.get("api_endpoint_paths", {}))
    for k, v in (data.get("eol_version_rules", {}) or {}).items():
        EOL_VERSION_RULES[k] = (tuple(v[0]), v[1])
    for k, v in (data.get("favicon_hashes", {}) or {}).items():
        FAVICON_HASHES[int(k)] = tuple(v)

    _compile_header_style_signatures(HEADER_SIGNATURES)
    _compile_header_style_signatures(REVERSE_PROXY_SIGNATURES)
    _compile_header_style_signatures(CDN_SIGNATURES)
    _compile_header_style_signatures(WAF_SIGNATURES)
    _compile_cms_signatures(CMS_SIGNATURES)
    _compile_pattern_list_dict(TECH_VERSION_PATTERNS)
    _compile_pattern_list_dict(DB_ERROR_PATTERNS)
    _TECH_SIGS_LOADED = True

class TechnologyScanner(BaseModule):

    name = "Technology"

    category = "Core"

    description = ("Detect technologies, CMS, frameworks and servers.")

    MAX_CONFIDENCE = 100
    MAX_EVIDENCE_PER_TECH = 5

    def __init__(self):

        super().__init__()

        self.tech = {}

        self.headers = {}

        self.cookies = {}

        self.html = ""

        self.soup = None

        self.server = ""

        self.powered = ""

        self.is_html = True

        self.findings = {
            "database": [],
            "sensitive_files": [],
            "admin_panels": [],
            "api_endpoints": [],
            "sourcemaps": [],
            "outdated": [],
        }

        self.soft_404_status = None
        self.soft_404_length = None

    def prepare(self, scanner):

        self.tech.clear()

        for key in self.findings:
            self.findings[key] = []

        raw_headers = scanner.response.headers

        # Preserve repeated headers (e.g. multiple Set-Cookie) where the
        # underlying headers object supports it, instead of silently
        # collapsing to the last occurrence via dict(...).
        self.headers = _CaseInsensitiveDict()
        for key in raw_headers.keys():
            if hasattr(raw_headers, "get_list"):
                values = raw_headers.get_list(key)
                self.headers[key] = ", ".join(values) if values else ""
            else:
                self.headers[key] = raw_headers.get(key, "")

        self.cookies = dict(scanner.response.cookies)

        content_type = self.headers.get("Content-Type", "")
        # Treat unknown/empty content-type as HTML-ish rather than skipping
        # detection outright; only explicitly non-text types are excluded.
        self.is_html = ("html" in content_type.lower() or content_type == ""
                        or "text" in content_type.lower())

        self.html = scanner.response.text if self.is_html else ""

        shared_soup = scanner.get_root_soup() if hasattr(scanner, "get_root_soup") else None
        self.soup = (
            shared_soup
            if isinstance(shared_soup, BeautifulSoup)
            else (BeautifulSoup(self.html, "html.parser") if self.html else BeautifulSoup("", "html.parser"))
        )

        self.server = self.headers.get("Server", "")

        self.powered = self.headers.get("X-Powered-By", "")

    def add_detection(
        self,
        name,
        category,
        evidence,
        confidence=25,
        version="-",
    ):

        key = name.strip()

        if key not in self.tech:

            self.tech[key] = Technology(
                name=key,
                category=category,
                version=version,
                confidence=min(confidence, self.MAX_CONFIDENCE),
                evidence=[evidence],
            )

            return

        tech = self.tech[key]

        if evidence not in tech.evidence and len(
                tech.evidence) < self.MAX_EVIDENCE_PER_TECH:

            tech.evidence.append(evidence)

        # ---- Confidence: combine like independent probability signals ----
        # A flat sum would let three weak 25%-confidence hits stack to 75%
        # even if none of them individually meant much. Combining them as
        # independent signals (1 - product of "not this tech" probabilities)
        # gives diminishing returns for repeated weak evidence while still
        # letting a couple of strong, independent signals push confidence
        # up quickly — e.g. two 90% hits combine to 99%, not a flat 100%.
        existing_p = tech.confidence / 100
        incoming_p = min(confidence, self.MAX_CONFIDENCE) / 100
        combined_p = 1 - (1 - existing_p) * (1 - incoming_p)

        tech.confidence = round(min(combined_p * 100, self.MAX_CONFIDENCE))

        # reports a genuinely newer version. ----
        new_parsed = self._parse_version(version)
        current_parsed = self._parse_version(tech.version)

        if new_parsed is not None:
            if current_parsed is None or new_parsed > current_parsed:
                tech.version = version

        # ---- Category: only backfill if we somehow recorded an empty
        # one — first non-empty category wins, keeps output stable. ----
        if category and not tech.category:
            tech.category = category

    @staticmethod
    def extract_version(pattern, text):

        match = re.search(
            pattern,
            text,
            re.I,
        )

        if not match:

            return "-"

        if match.groups():

            return match.group(1)

        return "-"

    @staticmethod
    def _parse_version(value: str):
        """
        Best-effort parse of a version string into a comparable tuple
        of ints, e.g. "5.8.1" -> (5, 8, 1). Returns None if nothing
        numeric could be extracted.
        """
        if not value or value == "-":
            return None

        numbers = re.findall(r"\d+", value)

        if not numbers:
            return None

        parts = [int(n) for n in numbers[:3]]

        # Pad to a fixed length so "5.8" and "5.8.0" compare as equal
        # instead of the shorter tuple looking "smaller" by mistake.
        while len(parts) < 3:
            parts.append(0)

        return tuple(parts)

    def html_contains(
        self,
        value,
    ):

        return value.lower() in self.html.lower()

    def header_contains(
        self,
        header,
        value,
    ):

        current = self.headers.get(
            header,
            "",
        )

        return value.lower() in current.lower()

    def cookie_exists(
        self,
        cookie,
    ):

        return cookie in self.cookies

    def meta_generator(self):

        tag = self.soup.find(
            "meta",
            attrs={"name": re.compile(
                "generator",
                re.I,
            )},
        )

        if not tag:

            return ""

        return tag.get(
            "content",
            "",
        )

    # ==========================================================
    # Extract Version From URL
    # ==========================================================

    @staticmethod
    def extract_version_from_url(url: str, technology: str):
        if technology in TECH_VERSION_PATTERNS:
            for pattern in TECH_VERSION_PATTERNS[technology]:
                match = pattern.search(url)
                if match:
                    return match.group(1).strip(".")

        patterns = [
            r'[-@]v?(\d+\.\d+(?:\.\d+)*)',
            r'[?&]v=(\d+\.\d+(?:\.\d+)*)',
            r'/(\d+\.\d+(?:\.\d+)?)/',
        ]

        for pattern in patterns:

            match = re.search(pattern, url, re.I)

            if match:
                return match.group(1).strip(".")

        return "-"

    # ==========================================================
    # Header Detection (regex, per specific header)
    # ==========================================================

    def detect_headers(self):

        for header, technologies in HEADER_SIGNATURES.items():

            value = self.headers.get(header, "")

            if not value:
                continue

            for name, info in technologies.items():

                match = info["pattern"].search(value)

                if not match:
                    continue

                version = "-"

                if match.groups():
                    version = match.group(1) or "-"

                self.add_detection(
                    name=name,
                    category=info["category"],
                    version=version,
                    confidence=100,
                    evidence=f"{header}: {value}",
                )

    # ==========================================================
    # Presence Header Detection (header just needs to exist)
    # ==========================================================

    def detect_presence_headers(self):

        for header, (name, category) in PRESENCE_HEADER_SIGNATURES.items():

            if header in self.headers:

                self.add_detection(
                    name=name,
                    category=category,
                    confidence=80,
                    evidence=f"Header present: {header}",
                )

    # ==========================================================
    # Meta Generator Detection
    # ==========================================================

    def detect_generator(self):

        generator = self.meta_generator()

        if not generator:

            return

        version = self.extract_version(
            r"([\d\.]+)",
            generator,
        )

        self.add_detection(
            name=generator.split()[0],
            category="CMS",
            version=version,
            confidence=90,
            evidence=f"Meta Generator: {generator}",
        )

    # ==========================================================
    # HTML Detection
    # ==========================================================

    def detect_html(self):

        html = self.html.lower()

        for name, info in HTML_SIGNATURES.items():

            for pattern in info["patterns"]:

                if pattern.lower() in html:

                    self.add_detection(
                        name=name,
                        category=info["category"],
                        confidence=60,
                        evidence=f"HTML Pattern: {pattern}",
                    )

    # ==========================================================
    # Cookie Detection (exact name match)
    # ==========================================================

    def detect_cookies(self):

        for cookie, tech in COOKIE_SIGNATURES.items():

            if cookie in self.cookies:

                self.add_detection(
                    name=tech[0],
                    category=tech[1],
                    confidence=90,
                    evidence=f"Cookie: {cookie}",
                )

    # ==========================================================
    # Cookie Prefix Detection (dynamic cookie name suffixes)
    # ==========================================================

    def detect_cookie_prefixes(self):

        for cookie_name in self.cookies:

            for prefix, name, category in COOKIE_PREFIX_SIGNATURES:

                if cookie_name.startswith(prefix):

                    self.add_detection(
                        name=name,
                        category=category,
                        confidence=80,
                        evidence=f"Cookie: {cookie_name}",
                    )

    # ==========================================================
    # Script Detection
    # ==========================================================

    def detect_scripts(self):

        for script in self.soup.find_all("script", src=True):

            src = script.get("src", "").lower()

            for signature, tech in SCRIPT_SIGNATURES.items():

                if signature not in src:
                    continue

                version = self.extract_version_from_url(src, tech[0])

                self.add_detection(
                    name=tech[0],
                    category=tech[1],
                    version=version,
                    confidence=70,
                    evidence=f"Script: {src}",
                )

    # ==========================================================
    # Link Detection (stylesheets, fonts, CDN-hosted assets)
    # ==========================================================

    def detect_links(self):

        for link in self.soup.find_all("link", href=True):

            href = link.get("href", "").lower()

            for signature, tech in LINK_SIGNATURES.items():

                if signature not in href:
                    continue
                version = self.extract_version_from_url(href, tech[0])

                self.add_detection(
                    name=tech[0],
                    category=tech[1],
                    version=version,
                    confidence=70,
                    evidence=f"Link: {href}",
                )

    # ==========================================================
    # Inline JavaScript Detection
    # ==========================================================

    def detect_inline_scripts(self):

        for script in self.soup.find_all("script"):

            if script.get("src"):
                continue

            code = script.get_text(" ", strip=True)

            if not code:
                continue

            lower = code.lower()

            for pattern, tech in INLINE_JS_SIGNATURES.items():

                if pattern.lower() in lower:

                    self.add_detection(name=tech[0],
                                       category=tech[1],
                                       confidence=75,
                                       evidence=f"Inline JS: {pattern}")

    # ==========================================================
    # DOM Attribute Detection
    # ==========================================================

    def detect_dom_attributes(self):

        for tag in self.soup.find_all(True):

            for attr in tag.attrs:

                attr = attr.lower()

                if attr in DOM_ATTRIBUTE_SIGNATURES:

                    tech = DOM_ATTRIBUTE_SIGNATURES[attr]

                    self.add_detection(name=tech[0],
                                       category=tech[1],
                                       confidence=70,
                                       evidence=f"DOM Attribute: {attr}")

    # ==========================================================
    # URL Detection
    # ==========================================================

    def detect_urls(self):

        html = self.html.lower()

        for signature, tech in URL_SIGNATURES.items():

            if signature.lower() in html:

                self.add_detection(name=tech[0],
                                   category=tech[1],
                                   confidence=70,
                                   evidence=f"URL: {signature}")

    # ==========================================================
    # Form Detection
    # ==========================================================

    def detect_forms(self):

        for form in self.soup.find_all("form"):

            for element in form.find_all(["input", "textarea", "select"]):

                name = (element.get("name") or "").strip()
                element_id = (element.get("id") or "").strip()

                for field in (name, element_id):

                    if not field:
                        continue

                    if field in FORM_SIGNATURES:

                        tech = FORM_SIGNATURES[field]

                        self.add_detection(name=tech[0],
                                           category=tech[1],
                                           confidence=80,
                                           evidence=f"Form Field: {field}")

    # ==========================================================
    # Operating System Detection
    # ==========================================================

    def detect_operating_system(self):

        headers = "\n".join(f"{k}: {v}"
                            for k, v in self.headers.items()).lower()

        html = self.html.lower()

        for os_name, info in OS_SIGNATURES.items():

            # ---------- Header Detection ----------
            for pattern in info["headers"]:

                if pattern.lower() in headers:

                    self.add_detection(
                        name=os_name,
                        category=info["category"],
                        confidence=100,
                        evidence=f"Header: {pattern}",
                    )

                    break

            # ---------- HTML Detection ----------
            for pattern in info["html"]:

                if pattern.lower() in html:

                    self.add_detection(
                        name=os_name,
                        category=info["category"],
                        confidence=80,
                        evidence=f"HTML: {pattern}",
                    )

                    break

    # ==========================================================
    # Reverse Proxy Detection
    # ==========================================================

    def detect_reverse_proxy(self):

        for header, technologies in REVERSE_PROXY_SIGNATURES.items():

            value = self.headers.get(header, "")

            if not value:
                continue

            for name, info in technologies.items():

                match = info["pattern"].search(value)

                if not match:
                    continue

                version = "-"

                if match.groups():
                    version = match.group(1) or "-"

                self.add_detection(
                    name=name,
                    category=info["category"],
                    version=version,
                    confidence=100,
                    evidence=f"{header}: {value}",
                )

    # ==========================================================
    # CDN Detection
    # ==========================================================

    def detect_cdn(self):

        for header, technologies in CDN_SIGNATURES.items():

            value = self.headers.get(header, "")

            if not value:
                continue

            for name, info in technologies.items():

                match = info["pattern"].search(value)

                if not match:
                    continue

                version = "-"

                if match.groups():
                    version = match.group(1) or "-"

                self.add_detection(
                    name=name,
                    category=info["category"],
                    version=version,
                    confidence=100,
                    evidence=f"{header}: {value}",
                )

    # ==========================================================
    # WAF Detection
    # ==========================================================

    def detect_waf(self):

        for header, technologies in WAF_SIGNATURES.items():

            value = self.headers.get(header, "")

            if not value:
                continue

            for name, info in technologies.items():

                match = info["pattern"].search(value)

                if not match:
                    continue

                self.add_detection(
                    name=name,
                    category=info["category"],
                    version="-",
                    confidence=100,
                    evidence=f"{header}: {value}",
                )

    # ==========================================================
    # CMS Detection
    # ==========================================================

    def detect_cms(self):

        headers = self.headers
        html = self.html or ""

        # ----------------------------------------
        # Meta Generator
        # ----------------------------------------

        generator = self.soup.find(
            "meta", attrs={"name": re.compile(r"generator", re.I)})

        if generator and generator.get("content"):

            content = generator["content"]

            for tech, data in CMS_SIGNATURES.get("Meta Generator", {}).items():

                match = data["pattern"].search(content)

                if not match:
                    continue

                version = "-"

                if match.groups():
                    version = match.group(1) or "-"

                self.add_detection(
                    name=tech,
                    category=data["category"],
                    version=version,
                    confidence=70,
                    evidence=f"Meta Generator: {content}",
                )

        # ----------------------------------------
        # Header Detection
        # ----------------------------------------

        for tech, data in CMS_SIGNATURES.get("Header", {}).items():

            header_name = data["header"]

            if header_name not in headers:
                continue

            value = headers.get(header_name, "")

            if data["pattern"].search(value):

                self.add_detection(
                    name=tech,
                    category=data["category"],
                    confidence=70,
                    evidence=f"{header_name}: {value}",
                )

        # ----------------------------------------
        # X-Powered-By
        # ----------------------------------------

        powered = headers.get("X-Powered-By", "")

        for tech, data in CMS_SIGNATURES.get("X-Powered-By", {}).items():

            if data["pattern"].search(powered):

                self.add_detection(
                    name=tech,
                    category=data["category"],
                    confidence=70,
                    evidence=f"X-Powered-By: {powered}",
                )

        # ----------------------------------------
        # HTML Detection
        # ----------------------------------------

        for tech, data in CMS_SIGNATURES.get("HTML", {}).items():

            if data["pattern"].search(html):

                self.add_detection(
                    name=tech,
                    category=data["category"],
                    confidence=70,
                    evidence=f"HTML Pattern: {data['pattern'].pattern}",
                )

        # ----------------------------------------
        # Script Detection
        # ----------------------------------------

        for script in self.soup.find_all("script", src=True):

            src = script.get("src", "")

            for tech, data in CMS_SIGNATURES.get("Script", {}).items():

                if data["pattern"].search(src):

                    self.add_detection(
                        name=tech,
                        category=data["category"],
                        confidence=70,
                        evidence=f"Script: {src}",
                    )

        # ----------------------------------------
        # Cookie Detection
        # ----------------------------------------

        cookies = "; ".join(self.cookies.keys())

        for tech, data in CMS_SIGNATURES.get("Cookie", {}).items():

            if data["pattern"].search(cookies):

                self.add_detection(
                    name=tech,
                    category=data["category"],
                    confidence=70,
                    evidence=f"Cookies: {cookies}",
                )

    # ==========================================================
    # Database Fingerprinting
    # Error-message pattern match against page body + driver
    # hints inside X-Powered-By / similar headers.
    # ==========================================================

    def detect_database(self):

        haystack = self.html if self.is_html else ""

        for db_name, patterns in DB_ERROR_PATTERNS.items():

            for pattern in patterns:

                if pattern.search(haystack):

                    self.add_detection(
                        name=db_name,
                        category="Database",
                        confidence=85,
                        evidence=f"Error pattern matched: {pattern.pattern}",
                    )

                    self.findings["database"].append(
                        f"{db_name} — error-based fingerprint ({pattern.pattern})"
                    )

                    break  # one hit per DB is enough evidence

        powered_lower = self.powered.lower()

        for hint, db_name in DB_HEADER_HINTS.items():

            if hint in powered_lower:

                self.add_detection(
                    name=db_name,
                    category="Database",
                    confidence=70,
                    evidence=f"X-Powered-By: {self.powered}",
                )

                self.findings["database"].append(
                    f"{db_name} — driver hint in X-Powered-By ({hint})")

    # ==========================================================
    # Outdated / EOL Version Flagging (added — 0ct0pu3 update)
    # ==========================================================

    def flag_outdated(self):

        for tech in list(self.tech.values()):

            if tech.name not in EOL_VERSION_RULES:
                continue

            min_safe, note = EOL_VERSION_RULES[tech.name]

            current = self._parse_version(tech.version)

            if current is None:
                continue

            if current < min_safe:

                self.findings["outdated"].append(
                    f"{tech.name} {tech.version} — {note}")

                if len(tech.evidence) < self.MAX_EVIDENCE_PER_TECH:
                    tech.evidence.append(f"Outdated: {note}")

    # ==========================================================
    # Active Recon Helpers
    # Network-bound checks: sensitive files, admin panels, API
    # endpoints, exposed source maps, favicon hashing, and
    # robots.txt/sitemap.xml parsing. All best-effort — network
    # errors are swallowed so one failed probe never aborts the
    # whole module.
    # ==========================================================

    @staticmethod
    def _base_url(scanner):
        parsed = urlparse(scanner.target)
        return f"{parsed.scheme}://{parsed.netloc}"

    async def _detect_soft_404(self, scanner):
        """
        Probe a random, almost-certainly-nonexistent path once and
        remember its status/length, so later exposure checks can
        tell a real 200 apart from a catch-all "soft 404" page that
        returns 200 for everything.
        """

        base = self._base_url(scanner)
        random_path = f"/__nonexistent_{uuid.uuid4().hex}__"
        url = urljoin(base, random_path)

        try:
            response = await scanner.client.get(url, timeout=8)
        except Exception:
            self.soft_404_status = None
            self.soft_404_length = None
            return

        if response is not None:
            self.soft_404_status = response.status_code
            self.soft_404_length = len(response.content or b"")

    def _is_real_hit(self, response) -> bool:

        if response is None or response.status_code != 200:
            return False

        content_len = len(response.content or b"")

        if content_len == 0:
            return False

        if self.soft_404_status == 200 and self.soft_404_length is not None:
            if abs(content_len - self.soft_404_length) < 50:
                # Looks like the same catch-all page the random path got.
                return False

        return True

    async def detect_sensitive_files(self, scanner):
        base = self._base_url(scanner)
        sem = asyncio.Semaphore(15)

        async def _probe(path, label):
            url = urljoin(base, path)
            try:
                async with sem:
                    response = await scanner.client.get(url, timeout=6, follow_redirects=False)
                if self._is_real_hit(response):
                    self.findings["sensitive_files"].append(f"{path} — {label}")
                    self.add_detection(
                        name=label,
                        category="Exposed File",
                        confidence=90,
                        evidence=f"HTTP 200: {path}",
                    )
            except Exception:
                pass

        await asyncio.gather(*(_probe(p, l) for p, l in SENSITIVE_PATHS.items()))

    async def detect_admin_panels(self, scanner):
        base = self._base_url(scanner)
        sem = asyncio.Semaphore(15)

        async def _probe(path, name, category):
            url = urljoin(base, path)
            try:
                async with sem:
                    response = await scanner.client.get(url, timeout=6, follow_redirects=True)
                if self._is_real_hit(response):
                    self.findings["admin_panels"].append(f"{path} — {name}")
                    self.add_detection(
                        name=name,
                        category=category,
                        confidence=75,
                        evidence=f"Accessible: {path} (HTTP {response.status_code})",
                    )
            except Exception:
                pass

        await asyncio.gather(*(_probe(p, n, c) for p, (n, c) in ADMIN_PANEL_PATHS.items()))

    async def detect_api_endpoints(self, scanner):
        base = self._base_url(scanner)
        sem = asyncio.Semaphore(15)

        async def _probe(path, label):
            url = urljoin(base, path)
            try:
                async with sem:
                    response = await scanner.client.get(url, timeout=6, follow_redirects=True)
                if response is not None and response.status_code in (200, 400, 401, 403):
                    if response.status_code == 200 and not self._is_real_hit(response):
                        return
                    self.findings["api_endpoints"].append(f"{path} — {label} (HTTP {response.status_code})")
                    self.add_detection(
                        name=label,
                        category="API",
                        confidence=60,
                        evidence=f"{path} responded HTTP {response.status_code}",
                    )
            except Exception:
                pass

        await asyncio.gather(*(_probe(p, l) for p, l in API_ENDPOINT_PATHS.items()))

    async def detect_sourcemaps(self, scanner):
        base = self._base_url(scanner)
        checked = set()
        to_probe = []

        for script in self.soup.find_all("script", src=True):
            src = script.get("src", "")
            if not src.endswith(".js") or src in checked:
                continue
            checked.add(src)
            if len(checked) > 10:
                break
            to_probe.append(urljoin(base, src + ".map"))

        sem = asyncio.Semaphore(10)
        async def _probe(map_url):
            try:
                async with sem:
                    response = await scanner.client.get(map_url, timeout=6)
                if self._is_real_hit(response):
                    self.findings["sourcemaps"].append(map_url)
                    self.add_detection(
                        name="Exposed Source Map",
                        category="Information Disclosure",
                        confidence=85,
                        evidence=f"HTTP 200: {map_url}",
                    )
            except Exception:
                pass

        if to_probe:
            await asyncio.gather(*(_probe(u) for u in to_probe))

    async def detect_favicon(self, scanner):

        try:
            import mmh3
        except ImportError:
            # Optional dependency not installed — skip this check
            # without failing the module.
            return

        if not FAVICON_HASHES:
            # No reference hashes configured yet, nothing to match against.
            return

        base = self._base_url(scanner)
        url = urljoin(base, "/favicon.ico")

        try:
            response = await scanner.client.get(url, timeout=8)
        except Exception:
            return

        if response is None or response.status_code != 200 or not response.content:
            return

        try:
            encoded = base64.encodebytes(response.content)
            fav_hash = mmh3.hash(encoded)
        except Exception:
            return

        if fav_hash in FAVICON_HASHES:

            name, category = FAVICON_HASHES[fav_hash]

            self.add_detection(
                name=name,
                category=category,
                confidence=95,
                evidence=f"Favicon hash match: {fav_hash}",
            )

    async def detect_robots_sitemap(self, scanner):
        base = self._base_url(scanner)
        cache = getattr(scanner, "shared_cache", {})

        for path in ("/robots.txt", "/sitemap.xml"):
            cache_key = "robots" if "robots" in path else "sitemap"
            text = cache.get(cache_key)
            if not text:
                url = urljoin(base, path)
                try:
                    if callable(getattr(scanner, "fetch_cached", None)) and asyncio.iscoroutinefunction(scanner.fetch_cached):
                        text = await scanner.fetch_cached(cache_key, url, timeout=6)
                    else:
                        response = await scanner.client.get(url, timeout=6)
                        if response is not None and response.status_code == 200:
                            text = response.text if hasattr(response, "text") else ""
                            cache[cache_key] = text
                except Exception:
                    continue

            if not text:
                continue

            lower = text.lower()

            if "wp-admin" in lower or "wp-includes" in lower:
                self.add_detection(
                    name="WordPress",
                    category="CMS",
                    confidence=40,
                    evidence=f"{path}: WordPress path reference",
                )

            if "/administrator/" in lower:
                self.add_detection(
                    name="Joomla",
                    category="CMS",
                    confidence=30,
                    evidence=f"{path}: Joomla path reference",
                )

            if "/user/" in lower and "drupal" not in lower:
                self.add_detection(
                    name="Drupal",
                    category="CMS",
                    confidence=20,
                    evidence=f"{path}: Drupal-style path reference",
                )

    # ==========================================================
    # Run All (passive) Detectors
    # ==========================================================

    def detect(self):

        self.detect_headers()

        self.detect_presence_headers()

        self.detect_generator()

        self.detect_html()

        self.detect_operating_system()

        self.detect_reverse_proxy()

        self.detect_cdn()

        self.detect_waf()

        self.detect_cms()

        self.detect_scripts()

        self.detect_inline_scripts()

        self.detect_dom_attributes()

        self.detect_links()

        self.detect_urls()

        self.detect_forms()

        self.detect_cookies()

        self.detect_cookie_prefixes()

        self.detect_database()

    # ==========================================================
    # Scoring
    # Not a "how many techs did we find" score — a security
    # exposure score based on what active recon turned up.
    # ==========================================================

    def compute_score(self):

        max_score = 30
        score = max_score

        score -= len(self.findings["sensitive_files"]) * 5
        score -= len(self.findings["admin_panels"]) * 3
        score -= len(self.findings["sourcemaps"]) * 3
        score -= len(self.findings["outdated"]) * 4

        score = max(min(score, max_score), 0)

        return score, max_score

    # ==========================================================
    # JSON Export
    # Structured output other modules (e.g. a future CVE
    # correlation module) can consume directly.
    # ==========================================================

    def to_json(self):

        return {
            "technologies": [{
                "name": t.name,
                "category": t.category,
                "version": t.version,
                "confidence": t.confidence,
                "evidence": t.evidence,
            } for t in sorted(
                self.tech.values(),
                key=lambda x: (-x.confidence, x.category, x.name),
            )],
            "findings":
            self.findings,
        }

    # ==========================================================
    # Console Output
    # ==========================================================

    def build_console(self):

        table = Table(title="Technology Detection")

        table.add_column("Category", style="cyan")
        table.add_column("Technology", style="green")
        table.add_column("Version", style="yellow")
        table.add_column("Confidence", justify="right")

        for tech in sorted(
                self.tech.values(),
                key=lambda x: (-x.confidence, x.category, x.name),
        ):
            table.add_row(
                tech.category,
                tech.name,
                tech.version,
                f"{tech.confidence}%",
            )

        return table

    def _build_description(self):

        return (
            f"{len(self.tech)} technolog(y/ies) detected, "
            f"{len(self.findings['database'])} database hint(s), "
            f"{len(self.findings['sensitive_files'])} exposed file(s), "
            f"{len(self.findings['admin_panels'])} accessible admin panel(s), "
            f"{len(self.findings['sourcemaps'])} exposed source map(s), "
            f"{len(self.findings['outdated'])} outdated technolog(y/ies).")

    # ==========================================================
    # Run
    # ==========================================================

    async def run(self, scanner):

        await _ensure_tech_signatures_loaded()
        self.prepare(scanner)

        # ---- Passive detection (no extra network calls) ----
        self.detect()

        client = getattr(scanner, "client", None)

        # Lightweight passive assists (favicon, robots/sitemap cache)
        if client is not None:
            try:
                await asyncio.gather(
                    self.detect_favicon(scanner),
                    self.detect_robots_sitemap(scanner),
                    return_exceptions=True
                )
            except Exception:
                pass

        # ---- Active path fuzzing (gated strictly behind --active mode) ----
        if client is not None and getattr(scanner, "active_mode", False):
            try:
                await self._detect_soft_404(scanner)
                await asyncio.gather(
                    self.detect_sensitive_files(scanner),
                    self.detect_admin_panels(scanner),
                    self.detect_api_endpoints(scanner),
                    self.detect_sourcemaps(scanner),
                    return_exceptions=True
                )
            except Exception as e:
                scanner.console.print(
                    f"[yellow]Technology module: active path probing partially failed ({e}).[/yellow]"
                )

        self.flag_outdated()

        score, max_score = self.compute_score()

        scanner.console.print(self.build_console())

        rows = []

        for tech in sorted(
                self.tech.values(),
                key=lambda x: (-x.confidence, x.category, x.name),
        ):
            rows.append([
                tech.category,
                tech.name,
                tech.version,
                f"{tech.confidence}%",
                "\n".join(tech.evidence),
            ])

        findings: list[Finding] = []

        for item in self.findings["sensitive_files"]:
            findings.append(Finding(
                title=f"Exposed Sensitive File: {item}",
                severity=Severity.HIGH,
                description=f"Potentially sensitive file accessible on the target: {item}"
            ))

        for item in self.findings["admin_panels"]:
            findings.append(Finding(
                title=f"Accessible Admin Panel: {item}",
                severity=Severity.MEDIUM,
                description=f"Admin/DB-admin panel accessible without authentication: {item}"
            ))

        for item in self.findings["outdated"]:
            findings.append(Finding(
                title=f"Outdated Technology: {item}",
                severity=Severity.MEDIUM,
                description=f"Detected outdated or EOL technology: {item}"
            ))

        for item in self.findings["sourcemaps"]:
            findings.append(Finding(
                title=f"Exposed Source Map: {item}",
                severity=Severity.LOW,
                description=f"JavaScript source map exposed in production: {item}"
            ))

        for item in self.findings["database"]:
            findings.append(Finding(
                title=f"Database Fingerprint: {item}",
                severity=Severity.INFO,
                description=f"Database engine signal: {item}"
            ))

        for item in self.findings["api_endpoints"]:
            findings.append(Finding(
                title=f"Discovered API Endpoint: {item}",
                severity=Severity.INFO,
                description=f"API/schema-discovery path responded: {item}"
            ))

        return ModuleResult(
            name=self.name,
            category=self.category,
            summary=self._build_description(),
            findings=findings,
            data={
                "technologies": [
                    {
                        "name": t.name,
                        "category": t.category,
                        "version": t.version,
                        "confidence": t.confidence,
                        "evidence": t.evidence,
                    }
                    for t in self.tech.values()
                ],
                "findings": self.findings,
                "rows": rows,
                "score": score,
                "max_score": max_score,
            }
        )
