"""Security header analysis module."""

from vulnchecker.models import Finding


class HeaderChecker:
    """Checks for missing or misconfigured HTTP security headers."""

    # Headers to check: (header_name, missing_severity, description, remediation)
    SECURITY_HEADERS = [
        (
            "Strict-Transport-Security",
            Finding.SEVERITY_HIGH,
            "HTTP Strict Transport Security (HSTS) header is missing. "
            "This allows downgrade attacks and cookie hijacking.",
            "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header.",
        ),
        (
            "Content-Security-Policy",
            Finding.SEVERITY_MEDIUM,
            "Content-Security-Policy (CSP) header is missing. "
            "This increases the risk of XSS and data injection attacks.",
            "Implement a Content-Security-Policy header with restrictive directives.",
        ),
        (
            "X-Content-Type-Options",
            Finding.SEVERITY_LOW,
            "X-Content-Type-Options header is missing. "
            "Browsers may MIME-sniff responses, leading to XSS.",
            "Add 'X-Content-Type-Options: nosniff' header.",
        ),
        (
            "X-Frame-Options",
            Finding.SEVERITY_MEDIUM,
            "X-Frame-Options header is missing. "
            "The site may be vulnerable to clickjacking attacks.",
            "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' header.",
        ),
        (
            "Referrer-Policy",
            Finding.SEVERITY_LOW,
            "Referrer-Policy header is missing. "
            "The browser may leak referrer information to third parties.",
            "Add 'Referrer-Policy: strict-origin-when-cross-origin' header.",
        ),
        (
            "Permissions-Policy",
            Finding.SEVERITY_LOW,
            "Permissions-Policy header is missing. "
            "Browser features like camera, microphone, geolocation are not restricted.",
            "Add a Permissions-Policy header to restrict unnecessary browser features.",
        ),
        (
            "X-XSS-Protection",
            Finding.SEVERITY_INFO,
            "X-XSS-Protection header is missing. While deprecated in modern browsers, "
            "it can still protect older browser users.",
            "Add 'X-XSS-Protection: 1; mode=block' for legacy browser support.",
        ),
    ]

    def run(self, context):
        findings = []
        response = context["initial_response"]
        headers = response.headers

        for header_name, severity, description, remediation in self.SECURITY_HEADERS:
            if header_name.lower() not in {k.lower() for k in headers.keys()}:
                findings.append(
                    Finding(
                        title=f"Missing Security Header: {header_name}",
                        severity=severity,
                        description=description,
                        remediation=remediation,
                    )
                )

        # Check for information-leaking headers
        leaky_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]
        for h in leaky_headers:
            value = headers.get(h)
            if value:
                findings.append(
                    Finding(
                        title=f"Information Disclosure via {h} Header",
                        severity=Finding.SEVERITY_LOW,
                        description=(
                            f"The '{h}' header exposes server technology: '{value}'. "
                            "Attackers can use this to find known vulnerabilities."
                        ),
                        remediation=f"Remove or suppress the '{h}' response header.",
                    )
                )

        return findings
