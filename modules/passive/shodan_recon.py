import asyncio
from typing import TYPE_CHECKING, Any, Dict, List
from urllib.parse import urlparse

import shodan

import config
from core.base_module import BaseModule
from core.schemas import Finding, ModuleResult, Severity

if TYPE_CHECKING:
    from core.scanner import Scanner


class ShodanRecon(BaseModule):
    name = "Shodan Intelligence"
    category = "Passive"
    description = "Analyzes DNS-resolved IPs using the official Shodan library for ports, banners, TLS/HTTP metadata, CPEs, and CVEs (requires api_keys.shodan)."
    max_score = 20
    MAX_IPS = 3

    @staticmethod
    def _query_shodan_sync(api_key: str, ips: List[str], domain: str) -> Dict[str, Any]:
        client = shodan.Shodan(api_key)
        hosts: Dict[str, Dict[str, Any]] = {}
        errors: List[str] = []

        for ip in ips:
            try:
                hosts[ip] = client.host(ip)
            except shodan.APIError as e:
                errors.append(f"{ip}: {e}")

        # Only query Shodan DNS subdomains if the key has query credits available
        subdomains: List[str] = []
        try:
            acct = client.info()
            if isinstance(acct, dict) and acct.get("query_credits", 0) > 0:
                dns_info = client.dns.domain(domain)
                if isinstance(dns_info, dict):
                    for sub in dns_info.get("subdomains") or []:
                        if sub:
                            subdomains.append(f"{sub}.{domain}")
        except Exception:
            pass

        return {"hosts": hosts, "errors": errors, "subdomains": sorted(set(subdomains))}

    async def run(self, scanner: "Scanner") -> ModuleResult:
        result = ModuleResult(module_name=self.name, max_score=self.max_score)

        # 1. Strictly require an API key in config.json (or SHODAN_API_KEY env)
        api_key = getattr(config, "SHODAN_API_KEY", None)
        if not api_key:
            result.description = "Skipped: No Shodan API key configured (set api_keys.shodan in config.json)."
            result.score = self.max_score
            result.findings.append(Finding(
                title="Shodan Scan Skipped (No API Key)",
                severity=Severity.INFO,
                description="Shodan Intelligence requires an API key in config.json (api_keys.shodan).",
            ))
            return result

        # 2. Resolve target domain to its DNS-resolved IPs
        parsed = urlparse(scanner.target)
        hostname = parsed.hostname
        if not hostname:
            result.description = "Failed to parse target hostname."
            result.score = 0
            return result

        shared = getattr(scanner, "shared_cache", {}) or {}
        dns_ips = shared.get("dns_resolved_ips")
        if isinstance(dns_ips, list) and dns_ips:
            target_ips = list(dict.fromkeys(dns_ips))[:self.MAX_IPS]
        else:
            ip = shared.get("server_ip")
            if not ip or ip == "N/A":
                from core.scanner import async_resolve_ip
                ip = await async_resolve_ip(hostname)
            target_ips = [ip] if ip and ip != "N/A" else []

        if not target_ips:
            result.description = f"Failed to resolve IP for hostname: {hostname}"
            result.score = 0
            return result

        apex_domain = hostname.lower().removeprefix("www.")

        # 3. Query Shodan via official shodan.Shodan client in a worker thread
        try:
            payload = await asyncio.to_thread(self._query_shodan_sync, api_key, target_ips, apex_domain)
        except Exception as e:
            result.description = f"Shodan lookup failed: {e}"
            result.score = self.max_score
            return result

        hosts: Dict[str, Dict[str, Any]] = payload.get("hosts") or {}
        errors: List[str] = payload.get("errors") or []
        shodan_subdomains: List[str] = payload.get("subdomains") or []

        if not hosts:
            err_text = "; ".join(errors) if errors else "No data"
            lower = err_text.lower()
            if "invalid api key" in lower or "401" in lower:
                result.description = "Shodan API authentication failed (check api_keys.shodan in config.json)."
            elif "no information available" in lower or "404" in lower:
                result.description = f"No historical Shodan data found for {', '.join(target_ips)}."
            elif "rate limit" in lower or "429" in lower:
                result.description = "Shodan API rate limit reached (target not penalized)."
                result.findings.append(Finding(
                    title="Shodan Rate Limit Reached",
                    severity=Severity.INFO,
                    description="Shodan API rate limit reached; scan skipped without security penalty.",
                ))
            else:
                result.description = f"Shodan API error: {err_text}"
            result.score = self.max_score
            return result

        # 4. Aggregate Essential Intelligence Across Resolved IPs
        primary_ip = next((ip for ip in target_ips if ip in hosts), next(iter(hosts)))
        primary = hosts[primary_ip]

        all_ports: List[int] = []
        all_vulns: List[str] = []
        services: List[str] = []
        cpes: List[str] = []
        http_titles: List[str] = []
        tls_notes: List[str] = []

        for ip_addr, data in hosts.items():
            for p in data.get("ports") or []:
                if p not in all_ports:
                    all_ports.append(p)
            for v in data.get("vulns") or []:
                if v not in all_vulns:
                    all_vulns.append(v)

            for svc in (data.get("data") or [])[:10]:
                port = svc.get("port")
                product = svc.get("product") or svc.get("_shodan", {}).get("module") or ""
                version = svc.get("version") or ""
                label = f"{port}/{product} {version}".strip()
                if label and label not in services:
                    services.append(label)

                for cpe in (svc.get("cpe23") or svc.get("cpe") or [])[:3]:
                    if cpe not in cpes:
                        cpes.append(cpe)

                http_info = svc.get("http") or {}
                title = (http_info.get("title") or "").strip()
                if title and title not in http_titles:
                    http_titles.append(title[:60])

                ssl_info = svc.get("ssl") or {}
                cert_cn = ((ssl_info.get("cert") or {}).get("subject") or {}).get("CN")
                if cert_cn:
                    note = f"{port}:{cert_cn}"
                    if note not in tls_notes:
                        tls_notes.append(note)

        org = primary.get("org", "Unknown")
        isp = primary.get("isp", "Unknown")
        asn = primary.get("asn") or "-"
        os_name = primary.get("os") or "-"
        city = primary.get("city")
        country = primary.get("country_name") or primary.get("country")
        location = ", ".join(x for x in (city, country) if x)
        hostnames = primary.get("hostnames", []) or []
        tags = primary.get("tags", []) or []
        last_update = (primary.get("last_update") or "")[:10]

        cloud_info = next((svc.get("cloud") for svc in (primary.get("data") or []) if isinstance(svc.get("cloud"), dict)), None)

        result.data.append({"Property": "Target IP(s)", "Value": ", ".join(hosts.keys())})
        result.data.append({"Property": "Organization / ASN", "Value": f"{org} ({asn})" if asn != "-" else org})
        result.data.append({"Property": "ISP", "Value": isp})
        if location:
            result.data.append({"Property": "Location", "Value": location})
        if cloud_info and cloud_info.get("provider"):
            cloud_str = f"{cloud_info['provider']} ({cloud_info.get('region', '-')})".strip()
            result.data.append({"Property": "Cloud Provider", "Value": cloud_str})
        if os_name != "-":
            result.data.append({"Property": "Operating System", "Value": os_name})
        if hostnames:
            result.data.append({"Property": "Hostnames", "Value": ", ".join(hostnames[:5])})
        if tags:
            result.data.append({"Property": "Tags", "Value": ", ".join(tags)})
        result.data.append({"Property": "Open Ports", "Value": ", ".join(map(str, sorted(all_ports))) if all_ports else "None"})
        if services:
            result.data.append({"Property": "Detected Services", "Value": ", ".join(services[:8])})
        if cpes:
            result.data.append({"Property": "CPEs", "Value": ", ".join(cpes[:6])})
        if http_titles:
            result.data.append({"Property": "HTTP Titles", "Value": " | ".join(http_titles[:3])})
        if tls_notes:
            result.data.append({"Property": "TLS Cert CNs", "Value": ", ".join(tls_notes[:5])})
        if shodan_subdomains:
            result.data.append({"Property": "Shodan Subdomains", "Value": f"{len(shodan_subdomains)} ({', '.join(shodan_subdomains[:5])})"})
        if last_update:
            result.data.append({"Property": "Last Seen", "Value": last_update})

        # 5. Scoring & Findings
        score = self.max_score

        if all_vulns:
            result.data.append({"Property": "Vulnerabilities (CVEs)", "Value": ", ".join(all_vulns)})
            score = max(0, score - (len(all_vulns) * 5))
            for cve in all_vulns[:5]:
                result.findings.append(Finding(
                    title=f"Shodan CVE Disclosed: {cve}",
                    severity=Severity.HIGH,
                    description=f"Host exhibits unpatched vulnerability {cve} according to Shodan banners.",
                    remediation=f"Patch or mitigate {cve} on exposed services and re-verify.",
                ))

        if all_ports:
            non_standard_ports = [p for p in all_ports if p not in (80, 443, 8080, 8443)]
            if non_standard_ports:
                score = max(0, score - min(len(non_standard_ports) * 2, 8))
                dangerous_ports = [
                    p for p in non_standard_ports
                    if p in (21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017)
                ]
                if dangerous_ports:
                    result.findings.append(Finding(
                        title="Database / Remote Admin Ports Exposed",
                        severity=Severity.HIGH,
                        description=f"Sensitive non-web ports are open to the public Internet: {dangerous_ports}",
                        remediation="Restrict database and remote administration ports behind a VPN or firewall allowlist.",
                    ))
                else:
                    result.findings.append(Finding(
                        title="Non-Standard Ports Detected",
                        severity=Severity.LOW,
                        description=f"Detected open ports: {non_standard_ports}",
                    ))

        result.score = score
        result.description = f"Analyzed {len(hosts)} IP(s): Found {len(all_ports)} open port(s) and {len(all_vulns)} known CVE(s)."
        return result
