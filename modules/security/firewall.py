"""
Web Application Firewall (WAF) & DDoS Protection Detection Module
Author: SYN606
Version: 2.0.0
"""

import asyncio
import re
from urllib.parse import urljoin
from typing import TYPE_CHECKING, Dict, List, Optional

from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.schemas import ModuleResult, Finding, Severity
from core.user_agents import get_random_browser_headers

if TYPE_CHECKING:
    from core.scanner import Scanner

class FirewallDetection(BaseModule):
    name = "Firewall / WAF Detection"
    category = "Security"
    description = "Detects Web Application Firewalls (WAF) and DDoS protection services via passive signatures and active probes."
    max_score = 20

    WAF_SIGNATURES: Dict[str, Dict] = {}
    BLOCK_STATUS_CODES = {403, 406, 429, 501, 999}

    async def run(self, scanner: 'Scanner') -> ModuleResult:
        result = ModuleResult(module_name=self.name, max_score=self.max_score)

        waf_data = await load_json_data("waf_signatures.json")
        signatures = waf_data.get("signatures") or self.WAF_SIGNATURES
        block_codes = set(waf_data.get("block_status_codes") or self.BLOCK_STATUS_CODES)
        
        detected_wafs: Dict[str, List[str]] = {}
        active_probes_summary: List[str] = []
        ua_filtering_detected = False
        baseline_status = getattr(scanner.response, "status_code", None) if scanner.response else None
        
        # 1. Passive Analysis of Initial Response
        if scanner.response:
            self._analyze_response(scanner.response, detected_wafs, "Passive Baseline Response", signatures)

        # 2. Active Probe with Rotated Realistic Browser User-Agents (Only if active_mode is enabled)
        if getattr(scanner, "active_mode", False):
            profile_1 = get_random_browser_headers()
            profile_2 = get_random_browser_headers(exclude_ua=profile_1["User-Agent"])

            probes = [
                ("XSS/LFI Probe", "/?octorecon_waf_probe=<script>alert(1)</script>&x=../../etc/passwd", profile_1),
                ("SQLi/CMDi Probe", "/?id=1' UNION SELECT 1,2,3--&cmd=;cat /etc/passwd", profile_2),
                ("Scanner-UA Probe", "/", {"User-Agent": "OctoRecon-Scanner-Probe/2.0", "Accept": "*/*"}),
            ]

            async def _send_probe(label: str, path: str, headers: Dict[str, str]):
                try:
                    probe_url = urljoin(scanner.target, path)
                    resp = await scanner.client.get(probe_url, headers=headers)
                    return label, headers.get("User-Agent", ""), resp
                except Exception:
                    return label, headers.get("User-Agent", ""), None

            probe_results = await asyncio.gather(*(_send_probe(lbl, p, hdrs) for lbl, p, hdrs in probes))

            for label, ua_used, probe_response in probe_results:
                if probe_response is None:
                    continue

                ua_short = ua_used[:42] + ("..." if len(ua_used) > 42 else "")
                active_probes_summary.append(f"{label} -> HTTP {probe_response.status_code} (UA: {ua_short})")

                if label == "Scanner-UA Probe":
                    if (
                        probe_response.status_code in block_codes
                        and baseline_status is not None
                        and baseline_status < 400
                    ):
                        ua_filtering_detected = True
                        self._analyze_response(
                            probe_response,
                            detected_wafs,
                            f"Bot/UA Filter Probe (HTTP {probe_response.status_code})",
                            signatures,
                        )
                        if not detected_wafs:
                            detected_wafs["Generic WAF / Bot Filter"] = [
                                f"Blocked scanner User-Agent with HTTP {probe_response.status_code} while allowing browser User-Agent ({baseline_status})"
                            ]
                    continue

                if probe_response.status_code in block_codes:
                    self._analyze_response(
                        probe_response,
                        detected_wafs,
                        f"{label} (HTTP {probe_response.status_code}, Rotated Browser UA)",
                        signatures,
                    )
                    if not detected_wafs:
                        detected_wafs["Generic WAF / Filter"] = [
                            f"{label} blocked with HTTP {probe_response.status_code} under realistic browser UA"
                        ]

        # 3. Format Results
        if detected_wafs:
            result.score = self.max_score  # Having a WAF is strong security posture
            waf_names = list(detected_wafs.keys())
            primary_waf = waf_names[0]
            total_signals = sum(len(v) for v in detected_wafs.values())
            confidence = "High" if total_signals >= 2 else "Medium"
            
            result.description = f"Active protection detected! Target is shielded by {', '.join(waf_names)} (Confidence: {confidence})."
            
            result.data.append({"Property": "Protection Status", "Value": "Protected (WAF Detected)"})
            result.data.append({"Property": "Identified WAF", "Value": ", ".join(waf_names)})
            result.data.append({"Property": "Confidence", "Value": confidence})
            if ua_filtering_detected:
                result.data.append({"Property": "Bot / UA Filtering", "Value": "Active (Scanner User-Agent blocked)"})
            if active_probes_summary:
                result.data.append({"Property": "Active Probes", "Value": " | ".join(active_probes_summary)})
            
            for waf, evidences in detected_wafs.items():
                for evidence in evidences:
                    result.data.append({"Property": f"{waf} Evidence", "Value": evidence})

            result.findings.append(Finding(
                title=f"WAF Protection Active: {primary_waf}",
                severity=Severity.INFO,
                description=f"Target traffic is filtered by {', '.join(waf_names)} ({total_signals} signature(s) matched).",
            ))
        else:
            result.score = 15  # Defense-in-depth consideration (does not trigger critical failure)
            result.description = "No commercial Web Application Firewall (WAF) or cloud proxy detected."
            result.data.append({"Property": "Protection Status", "Value": "No Edge WAF Detected"})
            if active_probes_summary:
                result.data.append({"Property": "Active Probes", "Value": " | ".join(active_probes_summary)})
            result.data.append({"Property": "Recommendation", "Value": "Deploy a Cloud WAF (e.g. Cloudflare, AWS WAF, Fastly) for edge DDoS mitigation and automated exploit filtering."})

            result.findings.append(Finding(
                title="No Commercial Edge WAF Detected",
                severity=Severity.LOW,
                description="No cloud WAF or proxy was detected. An edge WAF adds defense-in-depth against volumetric DDoS and automated exploits.",
                remediation="Place the application behind a managed WAF/CDN (such as Cloudflare, AWS WAF, or Fastly) with OWASP Core Rule Set enabled.",
            ))

        return result

    def _analyze_response(self, response, detected_wafs: Dict[str, List[str]], context: str, signatures: Optional[Dict[str, Dict]] = None):
        headers_lower = {k.lower(): str(v).lower() for k, v in response.headers.items()}
        server_header = headers_lower.get("server", "")

        # Collect all Set-Cookie headers rather than only the last one
        if hasattr(response.headers, "get_list"):
            cookies_list = response.headers.get_list("set-cookie")
            cookies_header = "; ".join(cookies_list).lower()
        else:
            cookies_header = headers_lower.get("set-cookie", "")

        body_sample = response.text[:15000].lower() if hasattr(response, "text") and response.text else ""

        # Challenge / Mitigated header detection
        if headers_lower.get("cf-mitigated") == "challenge":
            detected_wafs.setdefault("Cloudflare", []).append(f"Challenge Header: 'cf-mitigated: challenge' in {context}")

        for waf_name, sigs in (signatures if signatures is not None else self.WAF_SIGNATURES).items():
            # Check Headers
            for h in sigs.get("headers", []):
                if h in headers_lower:
                    if waf_name == "Google Cloud Armor" and h == "via" and "google" not in headers_lower[h]:
                        continue
                    detected_wafs.setdefault(waf_name, []).append(f"Header: '{h}' in {context}")

            # Check Server Header
            for s in sigs.get("server", []):
                if s in server_header:
                    detected_wafs.setdefault(waf_name, []).append(f"Server Token: '{server_header}' in {context}")

            # Check Cookies (match cookie name with boundary or regex)
            for c in sigs.get("cookies", []):
                pattern = rf"(?:^|[\s;,]){c}(?:[=\s;]|$)"
                if re.search(pattern, cookies_header, re.IGNORECASE):
                    detected_wafs.setdefault(waf_name, []).append(f"Cookie: '{c}' in {context}")

            # Check Body
            for b in sigs.get("body", []):
                if b in body_sample:
                    detected_wafs.setdefault(waf_name, []).append(f"Block Signature in body: '{b}' ({context})")
