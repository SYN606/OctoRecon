"""
Email Discovery & Harvesting Module
Author : 0ct0pu3, SYN606
VERSION : 2.1.0
"""

from __future__ import annotations

import asyncio
import html as html_lib
import re
from typing import Dict, List, Set, Tuple
from urllib.parse import unquote, urljoin, urlparse

from bs4 import BeautifulSoup, Comment

from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.models import Finding, ModuleResult, Severity


class Module(BaseModule):

    name = "emails"
    category = "Passive"
    description = "Harvest and classify publicly exposed email addresses from HTML, JS, JSON-LD, comments, and obfuscated patterns."

    EMAIL_REGEX = re.compile(
        r"(?<![A-Za-z0-9._%+-])"
        r"([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})"
        r"@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})"
        r"(?![A-Za-z0-9._%+-])",
        re.IGNORECASE,
    )

    OBFUSCATED_PATTERNS = (
        # user [at] domain [dot] tld / user (at) domain (dot) tld / user {at} domain {dot} tld
        (
            re.compile(
                r"([A-Za-z0-9._%+-]+)\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*"
                r"([A-Za-z0-9.-]+)\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*"
                r"([A-Za-z]{2,24})",
                re.I,
            ),
            "{}@{}.{}",
        ),
        # user [at] domain.tld (partial obfuscation)
        (
            re.compile(
                r"([A-Za-z0-9._%+-]+)\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*"
                r"([A-Za-z0-9.-]+\.[A-Za-z]{2,24})",
                re.I,
            ),
            "{}@{}",
        ),
        # user at domain dot tld
        (
            re.compile(
                r"\b([A-Za-z0-9._%+-]+)\s+at\s+"
                r"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)\s+dot\s+"
                r"([A-Za-z]{2,24})\b",
                re.I,
            ),
            "{}@{}.{}",
        ),
        # JS string concatenation: 'user' + '@' + 'domain.com'
        (
            re.compile(
                r"""['"]([A-Za-z0-9._%+-]+)['"]\s*\+\s*['"]@['"]\s*\+\s*['"]([A-Za-z0-9.-]+\.[A-Za-z]{2,24})['"]""",
                re.I,
            ),
            "{}@{}",
        ),
    )

    COMMON_PATHS = [
        "/",
        "/contact",
        "/contact-us",
        "/contacts",
        "/get-in-touch",
        "/about",
        "/about-us",
        "/support",
        "/help",
        "/privacy",
        "/privacy-policy",
        "/terms",
        "/terms-and-conditions",
        "/company",
        "/team",
        "/staff",
        "/leadership",
        "/careers",
        "/legal",
        "/imprint",
        "/impressum",
        "/.well-known/security.txt",
    ]

    GENERIC_PREFIXES = {
        "admin", "administrator", "support", "help", "contact", "info",
        "hello", "hi", "security", "abuse", "soc", "noc", "billing",
        "sales", "marketing", "press", "media", "jobs", "career",
        "careers", "privacy", "legal", "webmaster", "postmaster",
        "hostmaster", "root", "hr", "team", "office", "feedback",
    }

    INVALID_DOMAINS = {
        "example.com", "example.org", "example.net", "localhost",
        "invalid", "test.com", "yourdomain.com", "domain.com",
        "company.com", "email.com", "sentry.io", "wixpress.com",
        "w3.org", "schema.org",
    }

    ASSET_EXTENSION_TLDS = {
        "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif",
        "css", "js", "mjs", "cjs", "ts", "jsx", "tsx", "map",
        "woff", "woff2", "ttf", "otf", "eot",
        "pdf", "zip", "gz", "tar", "mp4", "mp3", "wav", "webm",
        "json", "xml", "yaml", "yml",
    }

    DISCOVERY_KEYWORDS = (
        "contact", "about", "support", "help", "privacy", "terms",
        "company", "team", "staff", "leader", "career", "legal",
        "imprint", "impressum", "security", "press", "media", "touch",
    )

    MAX_PAGES = 35
    MAX_JS_FILES = 25

    @staticmethod
    def normalize(email: str) -> str:
        if not email:
            return ""
        cleaned = html_lib.unescape(unquote(email)).strip().lower()
        if cleaned.startswith("mailto:"):
            cleaned = cleaned[7:]
        cleaned = cleaned.split("?", 1)[0].split("#", 1)[0].strip(".,;:<>()[]\"' ")
        return cleaned

    def is_valid(self, email: str) -> bool:
        email = self.normalize(email)
        if not email or len(email) > 254:
            return False

        match = self.EMAIL_REGEX.fullmatch(email)
        if not match:
            return False

        local, domain = match.group(1), match.group(2).lower()
        if not local or len(local) > 64:
            return False
        if domain in self.INVALID_DOMAINS:
            return False

        tld = domain.rsplit(".", 1)[-1]
        if tld in self.ASSET_EXTENSION_TLDS:
            return False
        if local.startswith("//") or ".." in local or ".." in domain:
            return False

        return True

    @staticmethod
    def decode_cfemail(encoded: str) -> str | None:
        try:
            encoded = encoded.strip()
            key = int(encoded[:2], 16)
            return "".join(
                chr(int(encoded[i:i + 2], 16) ^ key)
                for i in range(2, len(encoded), 2)
            )
        except Exception:
            return None

    def extract_obfuscated(self, text: str) -> Set[str]:
        emails: Set[str] = set()
        if not text:
            return emails
        decoded_text = html_lib.unescape(text)
        for pattern, fmt in self.OBFUSCATED_PATTERNS:
            for match in pattern.findall(decoded_text):
                candidate = self.normalize(fmt.format(*match))
                if self.is_valid(candidate):
                    emails.add(candidate)
        return emails

    def extract_normal(self, text: str) -> Set[str]:
        if not text:
            return set()
        decoded_text = html_lib.unescape(text)
        found = set()
        for local, domain in self.EMAIL_REGEX.findall(decoded_text):
            candidate = self.normalize(f"{local}@{domain}")
            if self.is_valid(candidate):
                found.add(candidate)
        return found

    def extract_mailto(self, soup: BeautifulSoup) -> Set[str]:
        emails: Set[str] = set()
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if not href.lower().startswith("mailto:"):
                continue
            raw_part = href[7:].split("?", 1)[0]
            for part in raw_part.split(","):
                email = self.normalize(part)
                if self.is_valid(email):
                    emails.add(email)
        return emails

    def extract_cfemails(self, soup: BeautifulSoup) -> Set[str]:
        emails: Set[str] = set()
        for tag in soup.select("[data-cfemail], .__cf_email__"):
            encoded = tag.get("data-cfemail")
            if encoded:
                decoded = self.decode_cfemail(encoded)
                if decoded and self.is_valid(decoded):
                    emails.add(self.normalize(decoded))

        for tag in soup.select("a[href*='/cdn-cgi/l/email-protection#']"):
            href = tag.get("href", "")
            encoded = href.split("#", 1)[-1]
            if encoded:
                decoded = self.decode_cfemail(encoded)
                if decoded and self.is_valid(decoded):
                    emails.add(self.normalize(decoded))
        return emails

    def extract_comments(self, soup: BeautifulSoup) -> Set[str]:
        emails: Set[str] = set()
        for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
            txt = str(comment)
            emails.update(self.extract_normal(txt))
            emails.update(self.extract_obfuscated(txt))
        return emails

    def extract_inline_js(self, soup: BeautifulSoup) -> Set[str]:
        emails: Set[str] = set()
        for script in soup.find_all("script"):
            if script.get("src"):
                continue
            content = script.string or script.text or ""
            emails.update(self.extract_normal(content))
            emails.update(self.extract_obfuscated(content))
        return emails

    def extract_meta_and_attrs(self, soup: BeautifulSoup) -> Set[str]:
        emails: Set[str] = set()
        for meta in soup.find_all("meta", content=True):
            emails.update(self.extract_normal(meta["content"]))
        for tag in soup.find_all(attrs={"data-email": True}):
            emails.update(self.extract_normal(tag.get("data-email", "")))
        return emails

    def extract_js_urls(self, soup: BeautifulSoup, base_url: str) -> Set[str]:
        urls: Set[str] = set()
        for script in soup.find_all("script", src=True):
            src = script["src"].strip()
            if src:
                urls.add(urljoin(base_url, src))
        return urls

    def discover_links(self, soup: BeautifulSoup, base_url: str) -> Set[str]:
        links: Set[str] = set()
        target_host = urlparse(base_url).netloc.lower().removeprefix("www.")

        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if not href or href.startswith(("mailto:", "tel:", "#", "javascript:")):
                continue

            absolute = urljoin(base_url, href).split("#", 1)[0]
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https"):
                continue

            link_host = parsed.netloc.lower().removeprefix("www.")
            if link_host != target_host:
                continue

            lower_path = parsed.path.lower()
            anchor_text = tag.get_text(" ", strip=True).lower()
            if any(k in lower_path or k in anchor_text for k in self.DISCOVERY_KEYWORDS):
                links.add(absolute)

        return links

    def extract_html(self, html_content: str) -> Tuple[BeautifulSoup, Dict[str, Set[str]]]:
        soup = BeautifulSoup(html_content, "html.parser")
        sources: Dict[str, Set[str]] = {}

        def _record(found: Set[str], source_label: str):
            for em in found:
                sources.setdefault(em, set()).add(source_label)

        _record(self.extract_mailto(soup), "mailto:")
        _record(self.extract_cfemails(soup), "Cloudflare Protected")
        _record(self.extract_comments(soup), "HTML Comment")
        _record(self.extract_inline_js(soup), "Inline JS")
        _record(self.extract_meta_and_attrs(soup), "Meta/Attr")
        _record(self.extract_normal(soup.get_text(" ", strip=True)), "Page Text")
        _record(self.extract_obfuscated(soup.get_text(" ", strip=True)), "Obfuscated Text")
        _record(self.extract_normal(html_content), "HTML Source")
        _record(self.extract_obfuscated(html_content), "Obfuscated HTML")

        return soup, sources

    async def run(self, scanner):
        self.reset_score()

        email_cfg = await load_json_data("emails.json")
        if email_cfg:
            if email_cfg.get("common_paths"):
                self.COMMON_PATHS = list(email_cfg["common_paths"])
            if email_cfg.get("generic_prefixes"):
                self.GENERIC_PREFIXES = set(email_cfg["generic_prefixes"])
            if email_cfg.get("invalid_domains"):
                self.INVALID_DOMAINS = set(email_cfg["invalid_domains"])
            if email_cfg.get("asset_extension_tlds"):
                self.ASSET_EXTENSION_TLDS = set(email_cfg["asset_extension_tlds"])
            if email_cfg.get("discovery_keywords"):
                self.DISCOVERY_KEYWORDS = tuple(email_cfg["discovery_keywords"])

        email_sources: Dict[str, Set[str]] = {}
        visited: Set[str] = set()
        sem = asyncio.Semaphore(10)

        def _add_sources(found_map: Dict[str, Set[str]], page_label: str):
            for em, srcs in found_map.items():
                for s in srcs:
                    email_sources.setdefault(em, set()).add(f"{page_label} ({s})")

        async def _fetch_page(u: str) -> Tuple[str, str | None]:
            async with sem:
                if (
                    u.rstrip("/") == scanner.target.rstrip("/")
                    and hasattr(scanner, "shared_cache")
                    and "root_html" in scanner.shared_cache
                ):
                    return u, scanner.shared_cache["root_html"]
                try:
                    resp = await self.get(scanner, u, follow_redirects=True, timeout=6)
                    if resp.status_code == 200 and resp.text:
                        return u, resp.text
                except Exception:
                    pass
                return u, None

        # Hop 1: Fetch seed paths concurrently
        seed_urls = list(dict.fromkeys(urljoin(scanner.target, path) for path in self.COMMON_PATHS))
        fetched_pages = await asyncio.gather(*(_fetch_page(u) for u in seed_urls))

        discovered_links: Set[str] = set()
        js_to_fetch: Set[str] = set()

        for u, html_text in fetched_pages:
            visited.add(u)
            if not html_text:
                continue
            path_label = urlparse(u).path or "/"
            soup, found_map = self.extract_html(html_text)
            _add_sources(found_map, path_label)
            discovered_links.update(self.discover_links(soup, u))
            js_to_fetch.update(self.extract_js_urls(soup, u))

        # Hop 2: Crawl newly discovered contact/team/about/legal internal links (capped at MAX_PAGES)
        remaining_budget = max(0, self.MAX_PAGES - len(visited))
        hop2_urls = [u for u in sorted(discovered_links) if u not in visited][:remaining_budget]
        if hop2_urls:
            hop2_pages = await asyncio.gather(*(_fetch_page(u) for u in hop2_urls))
            for u, html_text in hop2_pages:
                visited.add(u)
                if not html_text:
                    continue
                path_label = urlparse(u).path or "/"
                soup, found_map = self.extract_html(html_text)
                _add_sources(found_map, path_label)
                js_to_fetch.update(self.extract_js_urls(soup, u))

        # Fetch external JS bundles concurrently (with shared cache)
        scripts_cache = getattr(scanner, "shared_cache", {}).setdefault("scripts_content", {})

        async def _fetch_js(js_u: str) -> Tuple[str, str | None]:
            if js_u in scripts_cache:
                return js_u, scripts_cache[js_u]
            if callable(getattr(scanner, "fetch_cached", None)) and asyncio.iscoroutinefunction(scanner.fetch_cached):
                txt = await scanner.fetch_cached(f"js:{js_u}", js_u, timeout=6)
                if txt:
                    scripts_cache[js_u] = txt
                return js_u, txt
            async with sem:
                try:
                    js_resp = await self.get(scanner, js_u, follow_redirects=True, timeout=6)
                    if js_resp.status_code == 200 and js_resp.text:
                        scripts_cache[js_u] = js_resp.text
                        return js_u, js_resp.text
                except Exception:
                    pass
                return js_u, None

        if js_to_fetch:
            js_results = await asyncio.gather(*(_fetch_js(ju) for ju in sorted(js_to_fetch)[:self.MAX_JS_FILES]))
            for js_u, js_text in js_results:
                if not js_text:
                    continue
                js_name = urlparse(js_u).path.rsplit("/", 1)[-1] or "script.js"
                for em in self.extract_normal(js_text) | self.extract_obfuscated(js_text):
                    email_sources.setdefault(em, set()).add(f"JS ({js_name})")

        # Validation & Deduplication
        emails = sorted(em for em in email_sources if self.is_valid(em))

        # Classification
        target_domain = urlparse(scanner.target).netloc.lower().removeprefix("www.")
        personal = 0
        rows: List[Dict[str, str]] = []

        for email in emails:
            local, domain = email.split("@", 1)
            domain = domain.lower()

            if domain == target_domain or domain.endswith("." + target_domain):
                if local in self.GENERIC_PREFIXES:
                    category = "Official (Generic)"
                else:
                    category = "Official"
            else:
                category = "Personal / Third-Party"
                personal += 1

            srcs = sorted(email_sources.get(email, []))
            rows.append({
                "Email": email,
                "Category": category,
                "Source": ", ".join(srcs[:3]) + (f" (+{len(srcs) - 3})" if len(srcs) > 3 else ""),
            })

        # Score Calculation
        if not emails:
            self.score = self.max_score
        else:
            deduction = min(len(emails) * 2, 14)
            if personal > 0:
                deduction = min(deduction + 3, 15)
            self.score = max(5, self.max_score - deduction)

        official = len(emails) - personal
        description = (
            f"Found {len(emails)} email(s) "
            f"({official} Official, {personal} Personal/Third-Party) "
            f"across {len(visited)} page(s)."
        )

        if not rows:
            rows.append({"Email": "-", "Category": "Not Found", "Source": "-"})

        findings: list[Finding] = []
        if not emails:
            findings.append(Finding(
                title="No Exposed Emails Found",
                severity=Severity.INFO,
                description=f"Scanned {len(visited)} pages, no public email addresses were discovered.",
            ))
        else:
            sev = Severity.MEDIUM if personal > 0 or len(emails) >= 8 else Severity.LOW
            findings.append(Finding(
                title="Publicly Exposed Email Addresses",
                severity=sev,
                description=(
                    f"Discovered {len(emails)} exposed email(s) ({official} official, "
                    f"{personal} personal/third-party), increasing phishing and social engineering risk."
                ),
                remediation=(
                    "Replace raw mailto: links and plain-text email addresses in public HTML/JS with "
                    "server-side contact forms or role-based aliases."
                ),
            ))

        return ModuleResult(
            name=self.name,
            category=self.category,
            summary=description,
            findings=findings,
            data={
                "emails": emails,
                "official": official,
                "personal": personal,
                "visited_pages": len(visited),
                "rows": rows,
                "score": self.score,
                "max_score": self.max_score,
            },
        )
