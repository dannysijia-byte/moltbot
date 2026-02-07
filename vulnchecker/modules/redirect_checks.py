"""Open redirect detection module."""

from urllib.parse import urlparse, urlencode, urljoin

from vulnchecker.models import Finding


class RedirectChecker:
    """Checks for open redirect vulnerabilities in common redirect parameters."""

    # Common parameter names used for redirects
    REDIRECT_PARAMS = [
        "url", "redirect", "redirect_url", "redirect_uri", "return",
        "returnUrl", "return_url", "next", "target", "rurl", "dest",
        "destination", "redir", "redirect_to", "out", "view", "to",
        "ref", "continue", "callback",
    ]

    EVIL_TARGET = "https://evil-attacker.com"

    def run(self, context):
        findings = []
        url = context["url"]
        session = context["session"]
        timeout = context["timeout"]

        for param in self.REDIRECT_PARAMS:
            test_url = f"{url}?{urlencode({param: self.EVIL_TARGET})}"
            try:
                resp = session.get(
                    test_url,
                    timeout=timeout,
                    allow_redirects=False,
                )
            except Exception:
                continue

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                parsed_location = urlparse(location)
                if parsed_location.netloc and "evil-attacker.com" in parsed_location.netloc:
                    findings.append(
                        Finding(
                            title=f"Open Redirect via '{param}' Parameter",
                            severity=Finding.SEVERITY_MEDIUM,
                            description=(
                                f"The parameter '{param}' can redirect users to an "
                                f"arbitrary external URL. An attacker could craft a link "
                                f"that appears to be on the legitimate site but redirects "
                                f"to a phishing page."
                            ),
                            remediation=(
                                "Validate redirect targets against an allowlist of "
                                "trusted URLs. Only allow relative redirects or "
                                "redirects to known domains."
                            ),
                        )
                    )

        return findings
