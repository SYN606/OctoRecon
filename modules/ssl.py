"""
SSL Scanner
Author : 0ct0pu3
VERSION : 1.0.0
"""

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from rich.table import Table

from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.schemas import ModuleResult, Finding, Severity

WEAK_CIPHER_MARKERS = (
    "RC4",
    "3DES",
    "DES",
    "NULL",
    "EXPORT",
    "MD5",
    "PSK",
    "ANON",
)


class SSLScanner(BaseModule):

    name = "SSL"

    category = "Core"

    description = ("Inspect SSL/TLS certificates and supported protocols.")

    def _fetch_cert_sync(
        self,
        hostname,
        port=443,
        timeout=10,
    ):

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port),
                timeout=timeout,
        ) as sock:

            with context.wrap_socket(
                    sock,
                    server_hostname=hostname,
            ) as secure_sock:

                cert = secure_sock.getpeercert()

                tls_version = secure_sock.version()

                cipher = secure_sock.cipher()

                return (
                    cert,
                    tls_version,
                    cipher,
                )

    def _probe_legacy_tls_sync(
        self,
        hostname: str,
        port: int = 443,
        timeout: int = 5,
    ) -> list[str]:
        """Probe whether deprecated TLSv1.0 or TLSv1.1 handshakes are accepted."""
        accepted = []
        checks = []
        if hasattr(ssl.TLSVersion, "TLSv1"):
            checks.append(("TLSv1.0", ssl.TLSVersion.TLSv1))
        if hasattr(ssl.TLSVersion, "TLSv1_1"):
            checks.append(("TLSv1.1", ssl.TLSVersion.TLSv1_1))

        for label, tls_ver in checks:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = tls_ver
                ctx.maximum_version = tls_ver
                with socket.create_connection((hostname, port), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname):
                        accepted.append(label)
            except Exception:
                continue
        return accepted

    async def run(self, scanner):

        parsed = urlparse(scanner.target)

        hostname = parsed.hostname

        table = Table(title="SSL Certificate")

        table.add_column(
            "Property",
            style="cyan",
        )

        table.add_column("Value")

        data = {}
        score = 0
        max_score = 30
        module_findings: list[Finding] = []

        if not hostname:

            data = {
                "Status": "Invalid",
                "Error": "Could not extract hostname from target.",
            }

            for key, value in data.items():
                table.add_row(key, str(value))
            scanner.console.print(table)
            return ModuleResult(
                module_name=self.name,
                score=0,
                max_score=max_score,
                description="Unable to inspect SSL certificate: no valid hostname.",
                findings=[Finding(title="Invalid Hostname for SSL", severity=Severity.HIGH, description="Hostname could not be extracted.")],
                data=[{"Property": k, "Value": str(v)} for k, v in data.items()]
            )

        ssl_cfg = await load_json_data("ssl.json")
        weak_markers = tuple(ssl_cfg.get("weak_cipher_markers") or WEAK_CIPHER_MARKERS)

        loop = asyncio.get_running_loop()

        try:

            cert, tls_version, cipher_info = (await loop.run_in_executor(
                None,
                self._fetch_cert_sync,
                hostname,
            ))

        except ssl.SSLCertVerificationError as e:

            reason = getattr(
                e,
                "verify_message",
                str(e),
            ).lower()

            if "expired" in reason:

                error = "Certificate has expired."

            elif ("self-signed" in reason or "self signed" in reason):

                error = ("Self-signed certificate.")

            elif ("hostname mismatch" in reason or "does not match" in reason):

                error = ("Hostname does not match certificate.")

            elif "unable to get local issuer" in reason:

                error = ("Incomplete certificate chain.")

            else:

                error = str(e)

            data = {
                "Status": "Invalid",
                "Error": error,
            }

        except socket.timeout:

            data = {
                "Status": "Invalid",
                "Error": "Connection timed out.",
            }

        except ConnectionRefusedError:

            data = {
                "Status": "Invalid",
                "Error": "Connection refused.",
            }

        except ssl.SSLError as e:

            data = {
                "Status": "Invalid",
                "Error": f"SSL handshake failed: {e}",
            }
            module_findings.append(Finding(
                title="SSL/TLS Handshake Failed or Invalid Certificate",
                severity=Severity.CRITICAL,
                description=f"SSL negotiation failed: {e}. Target certificate may be expired, self-signed, or untrusted."
            ))

        except socket.gaierror:

            data = {
                "Status": "Invalid",
                "Error": "Hostname could not be resolved.",
            }

        except Exception as e:

            data = {
                "Status": "Invalid",
                "Error": f"Unexpected error: {e}",
            }

        else:

            issuer = dict(x[0] for x in cert.get(
                "issuer",
                (),
            ))

            not_after = cert.get("notAfter")

            not_before = cert.get("notBefore")

            if not not_after or not not_before:

                raise ValueError("Certificate validity period missing.")

            expiry = datetime.strptime(
                not_after,
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc, )

            not_before = datetime.strptime(
                not_before,
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc, )

            now = datetime.now(timezone.utc)

            days_remaining = (expiry - now).days

            san_entries = sorted({
                value
                for key, value in cert.get(
                    "subjectAltName",
                    (),
                ) if key == "DNS"
            })

            common_name = dict(x[0] for x in cert.get(
                "subject",
                (),
            )).get("commonName", "-")

            issuer_name = issuer.get(
                "organizationName",
                issuer.get("commonName", "-"),
            )

            cipher_name = (cipher_info[0] if cipher_info else "-")

            cipher_bits = (cipher_info[2] if cipher_info else "-")

            findings = []

            if days_remaining <= 0:
                findings.append(f"Certificate expired ({abs(days_remaining)} days ago).")
                module_findings.append(Finding(
                    title="SSL Certificate Expired",
                    severity=Severity.CRITICAL,
                    description=f"TLS certificate expired on {expiry.strftime('%Y-%m-%d')} ({abs(days_remaining)} days ago)."
                ))
            elif days_remaining <= 7:
                score += 3
                findings.append("Certificate expires imminently.")
                module_findings.append(Finding(
                    title="SSL Certificate Expiring Imminently",
                    severity=Severity.HIGH,
                    description=f"TLS certificate expires in {days_remaining} day(s)."
                ))
            elif days_remaining <= 30:
                score += 6
                findings.append("Certificate expires soon.")
                module_findings.append(Finding(
                    title="SSL Certificate Expiring Soon",
                    severity=Severity.MEDIUM,
                    description=f"TLS certificate expires in {days_remaining} days."
                ))
            elif days_remaining <= 90:
                score += 8
            else:
                score += 10

            if tls_version in (
                    "TLSv1.3",
                    "TLSv1.2",
            ):
                score += 10
            else:
                findings.append(f"Outdated TLS version ({tls_version}).")
                module_findings.append(Finding(
                    title=f"Outdated TLS Protocol ({tls_version})",
                    severity=Severity.HIGH,
                    description=f"Server negotiates legacy protocol {tls_version}, vulnerable to known protocol downgrade attacks."
                ))

            weak_cipher = any(marker in cipher_name.upper()
                              for marker in weak_markers)

            if weak_cipher:
                findings.append(f"Weak cipher detected ({cipher_name}).")
                module_findings.append(Finding(
                    title=f"Weak Cipher Suite: {cipher_name}",
                    severity=Severity.HIGH,
                    description=f"Server negotiated deprecated or insecure cipher {cipher_name}."
                ))
            else:
                score += 10

            if getattr(scanner, "active_mode", False):
                try:
                    legacy_accepted = await loop.run_in_executor(
                        None,
                        self._probe_legacy_tls_sync,
                        hostname,
                    )
                    if legacy_accepted:
                        score = max(0, score - 8)
                        joined = ", ".join(legacy_accepted)
                        findings.append(f"Deprecated TLS protocol(s) accepted: {joined}.")
                        module_findings.append(Finding(
                            title=f"Deprecated TLS Protocols Accepted ({joined})",
                            severity=Severity.HIGH,
                            description=f"Server still accepts legacy protocol(s) {joined}, enabling downgrade attacks.",
                            remediation="Disable TLS 1.0 and TLS 1.1 on the server/load balancer and enforce TLS 1.2+ only.",
                        ))
                except Exception:
                    pass

            if not module_findings:
                module_findings.append(Finding(
                    title="TLS Configuration Valid",
                    severity=Severity.INFO,
                    description=f"Strong TLS negotiation: {tls_version} with cipher {cipher_name} ({days_remaining} days remaining)."
                ))

            score = max(
                0,
                min(score, max_score),
            )

            if score >= 27:
                status = "Excellent"
            elif score >= 21:
                status = "Good"
            elif score >= 15:
                status = "Fair"
            else:
                status = "Poor"

            data = {
                "Status":
                status,
                "Common Name":
                common_name,
                "Issuer":
                issuer_name,
                "TLS Version":
                tls_version,
                "Cipher":
                cipher_name,
                "Cipher Bits":
                cipher_bits,
                "Valid From":
                not_before.strftime("%Y-%m-%d"),
                "Valid Until":
                expiry.strftime("%Y-%m-%d"),
                "Days Remaining":
                days_remaining,
                "Subject Alternative Names":
                (", ".join(san_entries) if san_entries else "-"),
                "Findings":
                (findings if findings else ["No issues detected."]),
            }

        for key, value in data.items():

            if isinstance(value, list):
                value = "\n".join(value)

            table.add_row(
                key,
                str(value),
            )

        scanner.console.print(table)

        description = (f"TLS {data.get('TLS Version', '-')} "
                       f"using {data.get('Cipher', '-')}. "
                       f"Status: {data.get('Status', '-')}")

        return ModuleResult(
            module_name=self.name,
            score=score,
            max_score=max_score,
            description=description,
            findings=module_findings,
            data=[{"Property": k, "Value": str(v)} for k, v in data.items()]
        )
