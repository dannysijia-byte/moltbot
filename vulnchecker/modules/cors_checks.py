"""CORS (Cross-Origin Resource Sharing) misconfiguration checks."""

from vulnchecker.models import Finding


class CORSChecker:
    """Checks for CORS misconfigurations that could allow cross-origin attacks."""

    def run(self, context):
        findings = []
        url = context["url"]
        session = context["session"]
        timeout = context["timeout"]

        # Test 1: Check if arbitrary origins are reflected
        evil_origin = "https://evil-attacker.com"
        try:
            resp = session.get(
                url,
                headers={"Origin": evil_origin},
                timeout=timeout,
            )
        except Exception:
            return findings

        acao = resp.headers.get("Access-Control-Allow-Origin", "")
        acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

        if acao == "*":
            if acac == "true":
                findings.append(
                    Finding(
                        title="CORS: Wildcard Origin with Credentials",
                        severity=Finding.SEVERITY_CRITICAL,
                        description=(
                            "The server sets Access-Control-Allow-Origin: * with "
                            "Access-Control-Allow-Credentials: true. While browsers "
                            "block this combination, it indicates a serious misconfiguration."
                        ),
                        remediation=(
                            "Never combine wildcard origin with credentials. "
                            "Use an explicit allowlist of trusted origins."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="CORS: Wildcard Origin Configured",
                        severity=Finding.SEVERITY_LOW,
                        description=(
                            "The server sets Access-Control-Allow-Origin: *. "
                            "Any website can read responses from this origin."
                        ),
                        remediation=(
                            "If the API serves sensitive data, restrict CORS to "
                            "specific trusted origins instead of using a wildcard."
                        ),
                    )
                )

        elif acao == evil_origin:
            severity = Finding.SEVERITY_HIGH
            desc = (
                f"The server reflects the arbitrary origin '{evil_origin}' in the "
                "Access-Control-Allow-Origin header."
            )
            if acac == "true":
                severity = Finding.SEVERITY_CRITICAL
                desc += (
                    " Combined with Access-Control-Allow-Credentials: true, "
                    "this allows any malicious website to read authenticated "
                    "responses and steal user data."
                )

            findings.append(
                Finding(
                    title="CORS: Origin Reflection Misconfiguration",
                    severity=severity,
                    description=desc,
                    remediation=(
                        "Validate the Origin header against a strict allowlist. "
                        "Never blindly reflect the Origin header value."
                    ),
                )
            )

        # Test 2: Check for null origin acceptance
        try:
            resp_null = session.get(
                url,
                headers={"Origin": "null"},
                timeout=timeout,
            )
            acao_null = resp_null.headers.get("Access-Control-Allow-Origin", "")
            if acao_null == "null":
                findings.append(
                    Finding(
                        title="CORS: Null Origin Accepted",
                        severity=Finding.SEVERITY_MEDIUM,
                        description=(
                            "The server accepts 'null' as a valid origin. "
                            "Sandboxed iframes and local files send null origin, "
                            "which can be exploited for cross-origin attacks."
                        ),
                        remediation="Do not allow 'null' as an accepted origin.",
                    )
                )
        except Exception:
            pass

        return findings
