"""
SECURITY TEXT Module
Author : 0ct0pu3
VERSION : 2.0.0
"""

from urllib.parse import urljoin

from core.base_module import BaseModule
from core.data_loader import load_json_data
from core.models import ModuleResult, Finding, Severity


class Module(BaseModule):

    name = "securitytxt"
    category = "Passive"
    description = "Analyze RFC 9116 security.txt policy."

    LOCATIONS = [
        "/.well-known/security.txt",
        "/security.txt",
    ]

    REQUIRED_FIELDS = [
        "contact",
        "expires",
    ]

    OPTIONAL_FIELDS = [
        "encryption",
        "acknowledgments",
        "policy",
        "hiring",
        "preferred-languages",
        "canonical",
    ]

    async def run(self, scanner):
        self.reset_score()

        paths_cfg = (await load_json_data("discovery_paths.json")).get("securitytxt", {})
        if paths_cfg.get("locations"):
            self.LOCATIONS = list(paths_cfg["locations"])
        if paths_cfg.get("required_fields"):
            self.REQUIRED_FIELDS = list(paths_cfg["required_fields"])
        if paths_cfg.get("optional_fields"):
            self.OPTIONAL_FIELDS = list(paths_cfg["optional_fields"])

        response = None
        location = None

        for path in self.LOCATIONS:
            url = urljoin(scanner.target, path)
            try:
                r = await self.get(
                    scanner,
                    url,
                    follow_redirects=True,
                )
                if r.status_code != 200:
                    continue

                content_type = r.headers.get("Content-Type", "").lower()
                # Accept only plain text
                if "text/plain" not in content_type:
                    continue

                text = r.text.strip()
                # Reject HTML pages
                if "<html" in text.lower() or "<!doctype html" in text.lower():
                    continue

                response = r
                location = path
                break
            except Exception:
                continue

        findings: list[Finding] = []

        if response is None:
            findings.append(Finding(
                title="security.txt Not Found",
                severity=Severity.INFO,
                description="RFC 9116 security policy file was not detected."
            ))
            return ModuleResult(
                name=self.name,
                category=self.category,
                summary="security.txt not found",
                findings=findings,
                data={"found": False, "rows": []}
            )

        fields: dict[str, list[str]] = {}
        rows = []

        for line in response.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue

            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            lower = key.lower()

            fields.setdefault(lower, []).append(value)
            rows.append({
                "Field": key,
                "Value": value,
            })

        for field in self.REQUIRED_FIELDS:
            if field not in fields:
                self.deduct(4)
                findings.append(Finding(
                    title=f"Missing Required RFC 9116 Field: {field}",
                    severity=Severity.LOW,
                    description=f"RFC 9116 requires '{field}' in security.txt."
                ))

        for field in self.OPTIONAL_FIELDS:
            if field not in fields:
                self.deduct(1)

        description = f"Detected at {location} with {len(fields)} field(s)."

        return ModuleResult(
            name=self.name,
            category=self.category,
            summary=description,
            findings=findings,
            data={
                "found": True,
                "location": location,
                "fields": fields,
                "rows": rows,
                "score": self.score,
                "max_score": self.max_score,
            }
        )
