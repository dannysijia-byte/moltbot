"""Cookie security checks module."""

from vulnchecker.models import Finding


class CookieChecker:
    """Checks cookies for missing security flags."""

    def run(self, context):
        findings = []
        response = context["initial_response"]
        scheme = context["scheme"]

        cookies = response.cookies
        raw_set_cookie_headers = response.headers.get("Set-Cookie", "")

        if not cookies:
            return findings

        for cookie in cookies:
            issues = []

            if not cookie.secure:
                issues.append(("Secure flag missing", Finding.SEVERITY_MEDIUM))

            if not cookie.has_nonstandard_attr("HttpOnly") and not self._has_httponly(cookie.name, raw_set_cookie_headers):
                issues.append(("HttpOnly flag missing", Finding.SEVERITY_MEDIUM))

            samesite = self._get_samesite(cookie.name, raw_set_cookie_headers)
            if samesite is None:
                issues.append(("SameSite attribute missing", Finding.SEVERITY_LOW))
            elif samesite.lower() == "none" and not cookie.secure:
                issues.append(("SameSite=None without Secure flag", Finding.SEVERITY_MEDIUM))

            for issue_desc, severity in issues:
                findings.append(
                    Finding(
                        title=f"Cookie '{cookie.name}': {issue_desc}",
                        severity=severity,
                        description=(
                            f"The cookie '{cookie.name}' is missing a security attribute. "
                            f"Issue: {issue_desc}."
                        ),
                        remediation=(
                            f"Set the appropriate flags on cookie '{cookie.name}': "
                            "Secure; HttpOnly; SameSite=Lax (or Strict)."
                        ),
                    )
                )

        return findings

    @staticmethod
    def _has_httponly(cookie_name, raw_header):
        """Check if a cookie has HttpOnly by parsing raw Set-Cookie header."""
        if not raw_header:
            return False
        for part in raw_header.split(","):
            if cookie_name in part and "httponly" in part.lower():
                return True
        return False

    @staticmethod
    def _get_samesite(cookie_name, raw_header):
        """Extract SameSite value from raw Set-Cookie header."""
        if not raw_header:
            return None
        for part in raw_header.split(","):
            if cookie_name in part:
                lower = part.lower()
                if "samesite=strict" in lower:
                    return "Strict"
                elif "samesite=lax" in lower:
                    return "Lax"
                elif "samesite=none" in lower:
                    return "None"
        return None
