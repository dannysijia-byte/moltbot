"""SSL/TLS certificate and configuration checks."""

import ssl
import socket
import datetime

from vulnchecker.models import Finding


class SSLChecker:
    """Checks SSL/TLS certificate validity and configuration."""

    def run(self, context):
        findings = []
        hostname = context["hostname"]
        scheme = context["scheme"]

        # Only check SSL for HTTPS targets
        if scheme != "https":
            findings.append(
                Finding(
                    title="Site Not Using HTTPS",
                    severity=Finding.SEVERITY_HIGH,
                    description=(
                        "The target is served over plain HTTP. All traffic "
                        "including credentials and session tokens is sent in cleartext."
                    ),
                    remediation="Enable HTTPS with a valid TLS certificate (e.g., Let's Encrypt).",
                )
            )
            return findings

        try:
            cert_info = self._get_certificate(hostname)
        except Exception as e:
            findings.append(
                Finding(
                    title="SSL/TLS Connection Error",
                    severity=Finding.SEVERITY_HIGH,
                    description=f"Could not establish SSL connection: {e}",
                    remediation="Ensure the server has a valid SSL/TLS configuration.",
                )
            )
            return findings

        # Check expiry
        not_after = cert_info.get("notAfter")
        if not_after:
            expiry = ssl.cert_time_to_seconds(not_after)
            expiry_dt = datetime.datetime.utcfromtimestamp(expiry)
            now = datetime.datetime.utcnow()
            days_left = (expiry_dt - now).days

            if days_left < 0:
                findings.append(
                    Finding(
                        title="SSL Certificate Expired",
                        severity=Finding.SEVERITY_CRITICAL,
                        description=f"The SSL certificate expired {abs(days_left)} days ago ({not_after}).",
                        remediation="Renew the SSL certificate immediately.",
                    )
                )
            elif days_left < 30:
                findings.append(
                    Finding(
                        title="SSL Certificate Expiring Soon",
                        severity=Finding.SEVERITY_MEDIUM,
                        description=f"The SSL certificate expires in {days_left} days ({not_after}).",
                        remediation="Renew the SSL certificate before it expires.",
                    )
                )

        # Check subject alternative names for hostname match
        san = self._get_san(cert_info)
        if san and not self._hostname_matches(hostname, san):
            findings.append(
                Finding(
                    title="SSL Certificate Hostname Mismatch",
                    severity=Finding.SEVERITY_HIGH,
                    description=(
                        f"Certificate SANs {san} do not match the target hostname '{hostname}'."
                    ),
                    remediation="Obtain a certificate that covers the target hostname.",
                )
            )

        return findings

    @staticmethod
    def _get_certificate(hostname, port=443):
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                return tls_sock.getpeercert()

    @staticmethod
    def _get_san(cert_info):
        san_entries = cert_info.get("subjectAltName", ())
        return [value for typ, value in san_entries if typ == "DNS"]

    @staticmethod
    def _hostname_matches(hostname, san_list):
        for san in san_list:
            if san.startswith("*."):
                # Wildcard: *.example.com matches sub.example.com
                wildcard_base = san[2:]
                if hostname.endswith(wildcard_base) and hostname.count(".") == san.count("."):
                    return True
            elif san == hostname:
                return True
        return False
