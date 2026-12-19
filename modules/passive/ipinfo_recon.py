from typing import TYPE_CHECKING, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import dns.asyncresolver

import config
from core.base_module import BaseModule
from core.ipinfo_db import lookup_local_ipinfo
from core.schemas import Finding, ModuleResult, Severity

if TYPE_CHECKING:
    from core.scanner import Scanner

_IPINFO_CACHE: Dict[str, dict] = {}
_IPINFO_CACHE_MAX = 256


class IPInfoRecon(BaseModule):
    name = "Server Location (IPInfo)"
    category = "Passive"
    description = "Gathers geolocation, ASN, Anycast/Bogon flags, and CIDR details for all DNS-resolved IPs."
    max_score = 20

    async def _resolve_target_dns_ips(self, scanner: "Scanner", hostname: str) -> List[str]:
        """Resolve the target hostname's actual DNS A/AAAA IPs (never DNS server/resolver IPs)."""
        shared = getattr(scanner, "shared_cache", {}) or {}
        cached_dns = shared.get("dns_resolved_ips")
        if isinstance(cached_dns, list) and cached_dns:
            return list(dict.fromkeys(cached_dns))

        ips: List[str] = []
        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
            resolver.timeout = 2.0
            resolver.lifetime = 3.0
            for rtype in ("A", "AAAA"):
                try:
                    answers = await resolver.resolve(hostname, rtype)
                    for ans in answers:
                        val = str(ans).strip()
                        if val and val not in ips:
                            ips.append(val)
                except Exception:
                    continue
        except Exception:
            pass

        if not ips:
            server_ip = shared.get("server_ip")
            if server_ip and server_ip != "N/A":
                ips.append(server_ip)
            else:
                from core.scanner import async_resolve_ip
                resolved = await async_resolve_ip(hostname)
                if resolved and resolved != "N/A":
                    ips.append(resolved)

        return ips

    @staticmethod
    def _cache_put(ip: str, data: dict) -> None:
        if len(_IPINFO_CACHE) >= _IPINFO_CACHE_MAX:
            _IPINFO_CACHE.pop(next(iter(_IPINFO_CACHE)))
        _IPINFO_CACHE[ip] = data

    async def _fetch_lite_info(self, scanner: "Scanner", ip: str, token: str) -> Optional[dict]:
        """Query IPInfo Lite endpoint for structured ASN, AS domain, and continent metadata."""
        try:
            resp = await scanner.client.get(f"https://api.ipinfo.io/lite/{ip}?token={token}")
            if resp.status_code == 200:
                payload = resp.json()
                return payload if isinstance(payload, dict) else None
        except Exception:
            pass
        return None

    async def _lookup_ips(
        self, scanner: "Scanner", ips: List[str]
    ) -> Tuple[Dict[str, dict], Dict[str, str], Optional[str]]:
        """
        Look up all DNS-resolved IPs using:
        1. Local NDJSON CIDR database (offline, zero rate-limit)
        2. Process-level _IPINFO_CACHE
        3. IPInfo Batch API (POST https://ipinfo.io/batch) when token is present and >1 IPs remain
        4. Single-IP GET https://ipinfo.io/{ip}/json (+ IPInfo Lite enrichment when token is set)
        """
        results: Dict[str, dict] = {}
        sources: Dict[str, str] = {}
        remaining: List[str] = []

        for ip in ips:
            local_data = await lookup_local_ipinfo(ip)
            if local_data:
                results[ip] = local_data
                sources[ip] = "Local IPInfo NDJSON DB"
                continue
            if ip in _IPINFO_CACHE:
                results[ip] = _IPINFO_CACHE[ip]
                sources[ip] = "IPInfo.io API (Cached)"
                continue
            remaining.append(ip)

        token = getattr(config, "IPINFO_TOKEN", None)
        last_err: Optional[str] = None

        # Batch API for multiple IPs when API token is configured
        if token and len(remaining) > 1:
            try:
                batch_resp = await scanner.client.post(
                    f"https://ipinfo.io/batch?token={token}",
                    json=remaining[:1000],
                )
                if batch_resp.status_code == 200:
                    batch_json = batch_resp.json()
                    if isinstance(batch_json, dict):
                        still_missing: List[str] = []
                        for ip in remaining:
                            item = batch_json.get(ip)
                            if isinstance(item, dict) and not item.get("error"):
                                self._cache_put(ip, item)
                                results[ip] = item
                                sources[ip] = "IPInfo.io Batch API"
                            else:
                                still_missing.append(ip)
                        remaining = still_missing
                elif batch_resp.status_code == 429:
                    last_err = "IPInfo rate limit exceeded (scan skipped without penalty)."
                    remaining = []
            except Exception:
                pass

        # Single-IP fallback for any remaining IPs
        for ip in remaining:
            url = f"https://ipinfo.io/{ip}/json"
            if token:
                url += f"?token={token}"
            try:
                response = await scanner.client.get(url)
            except Exception as e:
                last_err = f"IPInfo request failed: {e}"
                continue

            if response.status_code == 429:
                last_err = "IPInfo rate limit exceeded (1,000 requests/day free tier hit; scan skipped without penalty)."
                break
            if response.status_code != 200:
                last_err = f"IPInfo API returned HTTP {response.status_code}."
                continue

            item = response.json()
            if isinstance(item, dict):
                self._cache_put(ip, item)
                results[ip] = item
                sources[ip] = "IPInfo.io API"

        # Enrich primary IP with IPInfo Lite structured ASN fields if token is set
        if token and ips and ips[0] in results:
            primary_data = results[ips[0]]
            if not primary_data.get("as_domain") and not isinstance(primary_data.get("asn"), dict):
                lite_data = await self._fetch_lite_info(scanner, ips[0], token)
                if lite_data:
                    merged = dict(primary_data)
                    for k in ("asn", "as_name", "as_domain", "continent", "continent_code"):
                        if lite_data.get(k) and not merged.get(k):
                            merged[k] = lite_data[k]
                    if not merged.get("org") and (merged.get("asn") or merged.get("as_name")):
                        merged["org"] = f"{merged.get('asn', '')} {merged.get('as_name', '')}".strip()
                    results[ips[0]] = merged
                    if "Local" not in sources.get(ips[0], ""):
                        sources[ips[0]] = f"{sources.get(ips[0], 'IPInfo.io API')} + Lite"

        return results, sources, last_err

    @staticmethod
    def _extract_asn_label(data: dict) -> str:
        asn_obj = data.get("asn")
        if isinstance(asn_obj, dict):
            asn_num = asn_obj.get("asn", "")
            asn_name = asn_obj.get("name", "")
            return f"{asn_num} {asn_name}".strip()
        if data.get("org"):
            return str(data["org"])
        if asn_obj or data.get("as_name"):
            return f"{asn_obj or ''} {data.get('as_name', '')}".strip()
        return ""

    async def run(self, scanner: "Scanner") -> ModuleResult:
        result = ModuleResult(module_name=self.name, max_score=self.max_score)

        parsed = urlparse(scanner.target)
        hostname = parsed.hostname
        if not hostname:
            result.description = "Failed to parse target hostname."
            result.score = 0
            return result

        dns_ips = await self._resolve_target_dns_ips(scanner, hostname)
        if not dns_ips:
            result.description = f"Failed to resolve DNS IP for hostname: {hostname}"
            result.score = 0
            return result

        ip_results, ip_sources, err_msg = await self._lookup_ips(scanner, dns_ips)
        if not ip_results:
            result.description = err_msg or f"IPInfo lookup unavailable for {dns_ips[0]}."
            result.score = self.max_score
            return result

        primary_ip = next((ip for ip in dns_ips if ip in ip_results), dns_ips[0])
        data = ip_results[primary_ip]
        source_label = ip_sources.get(primary_ip, "IPInfo")

        if len(dns_ips) > 1:
            result.data.append({"Property": "All DNS-Resolved IPs", "Value": ", ".join(dns_ips)})
        result.data.append({"Property": "Lookup Source", "Value": source_label})

        field_labels = [
            ("ip", "IP Address"),
            ("network", "Network CIDR"),
            ("hostname", "Hostname"),
            ("city", "City"),
            ("region", "Region"),
            ("region_code", "Region Code"),
            ("country", "Country"),
            ("country_code", "Country Code"),
            ("continent", "Continent"),
            ("loc", "Coordinates (Lat, Long)"),
            ("org", "Organization / ASN"),
            ("as_name", "AS Name"),
            ("as_domain", "AS Domain"),
            ("timezone", "Timezone"),
            ("postal", "Postal Code"),
        ]
        for key, label in field_labels:
            val = data.get(key)
            if val:
                result.data.append({"Property": label, "Value": str(val)})

        if data.get("anycast") is True:
            result.data.append({"Property": "Anycast Routing", "Value": "Yes (Edge / CDN Network)"})
        if data.get("bogon") is True:
            result.data.append({"Property": "Bogon / Reserved IP", "Value": "Yes"})
            result.findings.append(Finding(
                title="Target Resolves to Bogon / Reserved IP",
                severity=Severity.LOW,
                description=f"DNS-resolved IP {primary_ip} is flagged as bogon/reserved address space.",
            ))

        # Additional DNS-resolved IPs summary rows
        for extra_ip in dns_ips:
            if extra_ip == primary_ip or extra_ip not in ip_results:
                continue
            extra = ip_results[extra_ip]
            asn_lbl = self._extract_asn_label(extra) or extra.get("network") or "Unknown"
            loc_lbl = f"{extra.get('city', '-')}, {extra.get('country', '-')}"
            result.data.append({
                "Property": f"Secondary IP ({extra_ip})",
                "Value": f"{asn_lbl} | {loc_lbl}",
            })

        # Infrastructure Graph Integration (Link ALL resolved IPs to their ASNs)
        if hasattr(scanner.report, "infrastructure_graph") and isinstance(scanner.report.infrastructure_graph, dict):
            graph = scanner.report.infrastructure_graph
            graph.setdefault("nodes", [])
            graph.setdefault("edges", [])
            existing_node_ids = {n["id"] for n in graph["nodes"]}
            existing_edge_keys = {f"{e['source']}->{e['target']}:{e.get('relation', '')}" for e in graph["edges"]}

            for ip_addr, ip_data in ip_results.items():
                raw_org = self._extract_asn_label(ip_data)
                if raw_org:
                    parts = raw_org.split(maxsplit=1)
                    asn_id = parts[0] if parts and parts[0].upper().startswith("AS") else raw_org
                    asn_node_id = f"asn:{asn_id}"

                    if asn_node_id not in existing_node_ids:
                        graph["nodes"].append({
                            "id": asn_node_id,
                            "label": raw_org,
                            "type": "asn",
                            "metadata": {"country": ip_data.get("country"), "city": ip_data.get("city")},
                        })
                        existing_node_ids.add(asn_node_id)

                    ip_node_id = f"ip:{ip_addr}"
                    if ip_node_id not in existing_node_ids:
                        graph["nodes"].append({"id": ip_node_id, "label": ip_addr, "type": "ip", "metadata": {}})
                        existing_node_ids.add(ip_node_id)

                    edge_key = f"{ip_node_id}->{asn_node_id}:hosted_on"
                    if edge_key not in existing_edge_keys:
                        graph["edges"].append({"source": ip_node_id, "target": asn_node_id, "relation": "hosted_on"})
                        existing_edge_keys.add(edge_key)

        org_lower = self._extract_asn_label(data).lower()
        is_anycast = data.get("anycast") is True
        is_cloud = is_anycast or any(
            x in org_lower
            for x in ["cloudflare", "amazon", "aws", "google", "fastly", "akamai", "microsoft", "azure", "digitalocean", "linode"]
        )

        if is_cloud:
            provider = self._extract_asn_label(data) or "Anycast Edge Network"
            result.description = f"Server is hosted behind a Cloud/Anycast provider ({provider}). True origin IP may be hidden."
            result.score = self.max_score
        else:
            org_or_net = self._extract_asn_label(data) or data.get("network") or "Unknown"
            result.description = (
                f"DNS-resolved IP {primary_ip} located in {data.get('city', 'Unknown')}, "
                f"{data.get('country', 'Unknown')} ({org_or_net})."
            )
            result.score = max(0, self.max_score - 5) if self._extract_asn_label(data) else self.max_score

        return result
