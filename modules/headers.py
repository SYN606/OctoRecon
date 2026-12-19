"""
Security Header Scanner
Author : 0ct0pu3, SYN606
VERSION : 2.1.0
"""

import re
from typing import Dict, List, Optional, Tuple
from rich.markup import escape
from rich.table import Table

from config import SECURITY_HEADERS
from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.schemas import Finding, ModuleResult, Severity

DEFAULT_INFO_DISCLOSURE_HEADERS: Dict[str, int] = {
    "Server": 2,
    "X-Powered-By": 2,
    "X-AspNet-Version": 2,
    "X-AspNetMvc-Version": 2,
    "X-Generator": 1,
    "X-Runtime": 1,
    "X-Version": 1,
}

DEFAULT_REMEDIATIONS: Dict[str, str] = {
    "Content-Security-Policy": "Add Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    "Strict-Transport-Security": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "X-Frame-Options": "Add X-Frame-Options: DENY (or SAMEORIGIN) alongside CSP frame-ancestors",
    "X-Content-Type-Options": "Add X-Content-Type-Options: nosniff",
    "Referrer-Policy": "Add Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy": "Add Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Embedder-Policy": "Add Cross-Origin-Embedder-Policy: require-corp",
    "Cross-Origin-Opener-Policy": "Add Cross-Origin-Opener-Policy: same-origin",
    "Cross-Origin-Resource-Policy": "Add Cross-Origin-Resource-Policy: same-origin",
}


def _get_all_header_values(response_headers, name: str) -> List[str]:
    """Collect all values for a header name across dict or httpx.Headers containers."""
    if hasattr(response_headers, "get_list"):
        vals = [v.strip() for v in response_headers.get_list(name) if v and v.strip()]
        if vals:
            return vals
    for k, v in response_headers.items():
        if k.lower() == name.lower() and v is not None:
            return [str(v).strip()]
    return []


def _validate_header_value(header: str, value: str) -> Tuple[bool, str]:
    """
    Validate that a present security header is configured securely.
    Returns (is_ok, note).
    """
    header_lower = header.lower()
    value_clean = value.strip()
    value_lower = value_clean.lower()

    if header_lower == "x-frame-options":
        tokens = [t.strip() for t in value_lower.split(",") if t.strip()]
        if not tokens or not all(t in ("deny", "sameorigin") for t in tokens):
            return False, f"weak/invalid value '{value_clean}' (expected DENY or SAMEORIGIN)"

    elif header_lower == "x-content-type-options":
        if value_lower != "nosniff":
            return False, f"invalid value '{value_clean}' (expected nosniff)"

    elif header_lower == "strict-transport-security":
        max_age_match = re.search(r"max-age\s*=\s*(\d+)", value_lower)
        if not max_age_match:
            return False, "missing max-age directive"
        max_age = int(max_age_match.group(1))
        if max_age == 0:
            return False, "HSTS disabled (max-age=0)"
        if max_age < 15768000:  # < 6 months
            return False, f"short max-age ({max_age}s; recommend >= 31536000s / 1 year)"

    elif header_lower == "content-security-policy":
        if "'unsafe-inline'" in value_lower or "'unsafe-eval'" in value_lower:
            return False, "contains 'unsafe-inline' or 'unsafe-eval'"
        if re.search(r"(?:^|\s)\*(?:\s|;|$)", value_lower):
            return False, "overly permissive wildcard (*) source"

    elif header_lower == "referrer-policy":
        tokens = [t.strip() for t in value_lower.split(",") if t.strip()]
        weak_values = {"unsafe-url", "no-referrer-when-downgrade"}
        valid_values = weak_values | {
            "no-referrer",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
        }
        if not tokens or any(t in weak_values for t in tokens):
            return False, f"weak policy '{value_clean}'"
        if any(t not in valid_values for t in tokens):
            return False, f"unrecognized policy '{value_clean}'"

    elif header_lower == "permissions-policy":
        if re.search(r"(camera|microphone|geolocation)\s*=\s*\*", value_lower):
            return False, "allows sensitive hardware/location access to all origins (*)"

    elif header_lower == "cross-origin-opener-policy":
        if value_lower == "unsafe-none":
            return False, "permissive 'unsafe-none' (recommend same-origin)"
        if value_lower not in ("same-origin", "same-origin-allow-popups", "noopener-allow-popups"):
            return False, f"invalid COOP value '{value_clean}'"

    elif header_lower == "cross-origin-embedder-policy":
        if value_lower == "unsafe-none":
            return False, "permissive 'unsafe-none' (recommend require-corp)"
        if value_lower not in ("require-corp", "credentialless"):
            return False, f"invalid COEP value '{value_clean}'"

    elif header_lower == "cross-origin-resource-policy":
        if value_lower not in ("same-origin", "same-site", "cross-origin"):
            return False, f"invalid CORP value '{value_clean}'"

    return True, ""


class HeaderScanner(BaseModule):

    name = "Headers"
    category = "Core"
    description = "Analyze HTTP security headers, validate directive strength, detect CORS issues, and flag info-disclosure banners."

    async def run(self, scanner) -> ModuleResult:
        max_score = sum(SECURITY_HEADERS.values())
        result = ModuleResult(module_name=self.name, max_score=max_score)

        if scanner.response is None:
            scanner.console.print("[red]Headers module: no response available, skipping.[/red]")
            result.description = "Checks for recommended HTTP security headers. Skipped: no response."
            result.score = 0
            return result

        header_cfg = await load_json_data("headers.json")
        info_disclosure_map = header_cfg.get("info_disclosure_headers") or DEFAULT_INFO_DISCLOSURE_HEADERS
        remediations = header_cfg.get("remediations") or DEFAULT_REMEDIATIONS

        resp_headers = scanner.response.headers
        csp_values = _get_all_header_values(resp_headers, "Content-Security-Policy")
        csp_combined = "; ".join(csp_values).lower()
        has_csp_frame_ancestors = "frame-ancestors" in csp_combined

        table = Table(title="Security Headers")
        table.add_column("Header", style="cyan")
        table.add_column("Status")
        table.add_column("Value", overflow="fold", max_width=60)

        score = 0

        for header, points in SECURITY_HEADERS.items():
            values = _get_all_header_values(resp_headers, header)
            raw_value: Optional[str] = "; ".join(values) if values else None
            remediation = remediations.get(header, "")

            if raw_value is not None:
                is_ok, note = _validate_header_value(header, raw_value)
                if is_ok:
                    score += points
                    status = "Present"
                    status_display = f"[green]{status}[/green]"
                else:
                    score += round(points * 0.3)
                    status = f"Misconfigured ({note})"
                    status_display = f"[yellow]{status}[/yellow]"
                    result.findings.append(Finding(
                        title=f"Misconfigured Security Header: {header}",
                        severity=Severity.LOW,
                        description=f"Header '{header}' is present but suboptimal: {note}",
                        remediation=remediation,
                    ))
            else:
                status = "Missing"
                status_display = f"[red]{status}[/red]"
                if header == "Strict-Transport-Security":
                    result.findings.append(Finding(
                        title="Missing Strict-Transport-Security (HSTS)",
                        severity=Severity.HIGH,
                        description="HSTS is missing; connections are vulnerable to SSL stripping and man-in-the-middle downgrade attacks.",
                        remediation=remediation,
                    ))
                elif header == "X-Frame-Options":
                    if has_csp_frame_ancestors:
                        score += round(points * 0.5)
                        status = "Covered by CSP (frame-ancestors)"
                        status_display = f"[yellow]{status}[/yellow]"
                        result.findings.append(Finding(
                            title="X-Frame-Options Missing (Covered by CSP frame-ancestors)",
                            severity=Severity.INFO,
                            description="CSP frame-ancestors protects modern browsers; adding X-Frame-Options improves legacy browser coverage.",
                            remediation=remediation,
                        ))
                    else:
                        result.findings.append(Finding(
                            title="Missing Clickjacking Protection (X-Frame-Options)",
                            severity=Severity.MEDIUM,
                            description="Page lacks both X-Frame-Options and CSP frame-ancestors, making it vulnerable to clickjacking.",
                            remediation=remediation,
                        ))
                elif header == "Content-Security-Policy":
                    # Deep inspection handled by Content Security Policy module
                    pass
                else:
                    result.findings.append(Finding(
                        title=f"Missing Security Header: {header}",
                        severity=Severity.LOW,
                        description=f"Recommended defense-in-depth header '{header}' is not configured.",
                        remediation=remediation,
                    ))

            value_display = escape(raw_value) if raw_value else "-"
            table.add_row(header, status_display, value_display)

            result.data.append({
                "Header": header,
                "Status": status,
                "Value": raw_value if raw_value else "-",
            })

        score = min(score, max_score)

        # CORS Posture Check
        acao_vals = _get_all_header_values(resp_headers, "Access-Control-Allow-Origin")
        acac_vals = _get_all_header_values(resp_headers, "Access-Control-Allow-Credentials")
        if acao_vals:
            acao = acao_vals[0]
            acac = acac_vals[0].lower() if acac_vals else ""
            if acao == "*" and acac == "true":
                score = max(score - 10, 0)
                table.add_row("Access-Control-Allow-Origin", "[red]Insecure CORS[/red]", escape(f"{acao} (Credentials: true)"))
                result.data.append({"Header": "Access-Control-Allow-Origin", "Status": "Insecure CORS (* + Credentials)", "Value": acao})
                result.findings.append(Finding(
                    title="Insecure CORS Policy (Wildcard with Credentials)",
                    severity=Severity.HIGH,
                    description="Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is 'true'.",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                ))
            elif acao.lower() == "null":
                score = max(score - 5, 0)
                table.add_row("Access-Control-Allow-Origin", "[yellow]Weak CORS (null)[/yellow]", escape(acao))
                result.data.append({"Header": "Access-Control-Allow-Origin", "Status": "Weak CORS (null origin)", "Value": acao})
                result.findings.append(Finding(
                    title="Permissive CORS Null Origin",
                    severity=Severity.MEDIUM,
                    description="Access-Control-Allow-Origin allows 'null', which can be bypassed via sandboxed iframes.",
                    remediation="Avoid 'null' in Access-Control-Allow-Origin and validate origins against a strict allowlist.",
                ))

        # Technology / Server Banner Disclosure
        disclosure_penalty = 0
        for header, penalty in info_disclosure_map.items():
            vals = _get_all_header_values(resp_headers, header)
            if vals:
                raw_value = "; ".join(vals)
                has_version = bool(re.search(r"/\d+(?:\.\d+)+", raw_value))
                disclosure_penalty += penalty + (1 if has_version else 0)
                status_label = "Disclosed (Versioned)" if has_version else "Disclosed"
                table.add_row(header, f"[red]{status_label}[/red]", escape(raw_value))
                result.data.append({
                    "Header": header,
                    "Status": status_label,
                    "Value": raw_value,
                })
                result.findings.append(Finding(
                    title=f"Technology Banner Disclosed: {header}",
                    severity=Severity.LOW,
                    description=f"Header reveals software fingerprint: '{raw_value}'.",
                    remediation=f"Suppress or strip the '{header}' response header (especially version numbers) at the web server or reverse proxy.",
                ))

        score = max(score - disclosure_penalty, 0)
        scanner.console.print(table)

        result.score = score
        result.description = "Checks for recommended HTTP security headers, validates directive strength, checks CORS posture, and flags info-disclosure headers."
        return result
