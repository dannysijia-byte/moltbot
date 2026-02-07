"""Information disclosure checks module."""

from urllib.parse import urljoin

from vulnchecker.models import Finding


class InfoDisclosureChecker:
    """Checks for common information disclosure issues like exposed files and paths."""

    # Common sensitive paths to probe
    SENSITIVE_PATHS = [
        ("/.env", "Environment configuration file"),
        ("/.git/config", "Git repository configuration"),
        ("/.git/HEAD", "Git repository HEAD reference"),
        ("/wp-config.php.bak", "WordPress config backup"),
        ("/phpinfo.php", "PHP info page"),
        ("/server-status", "Apache server status"),
        ("/server-info", "Apache server info"),
        ("/.htaccess", "Apache configuration file"),
        ("/.htpasswd", "Apache password file"),
        ("/web.config", "IIS configuration file"),
        ("/robots.txt", "Robots exclusion file"),
        ("/sitemap.xml", "Sitemap file"),
        ("/.well-known/security.txt", "Security contact file"),
        ("/crossdomain.xml", "Flash cross-domain policy"),
        ("/elmah.axd", "ELMAH error log"),
        ("/trace.axd", "ASP.NET trace"),
        ("/backup.sql", "SQL backup file"),
        ("/dump.sql", "SQL dump file"),
        ("/database.sql", "SQL database file"),
        ("/debug/default/view", "Yii debug panel"),
        ("/.DS_Store", "macOS directory metadata"),
        ("/composer.json", "PHP Composer dependencies"),
        ("/package.json", "Node.js dependencies"),
        ("/Dockerfile", "Docker configuration"),
        ("/docker-compose.yml", "Docker Compose configuration"),
    ]

    # Files that are informational, not necessarily vulnerabilities
    INFO_ONLY_PATHS = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"}

    # Paths that indicate a real exposure (containing secrets/source)
    HIGH_RISK_PATHS = {
        "/.env", "/.git/config", "/.git/HEAD", "/.htpasswd",
        "/backup.sql", "/dump.sql", "/database.sql",
    }

    def run(self, context):
        findings = []
        url = context["url"]
        session = context["session"]
        timeout = context["timeout"]

        for path, description in self.SENSITIVE_PATHS:
            test_url = urljoin(url + "/", path.lstrip("/"))
            try:
                resp = session.get(test_url, timeout=timeout, allow_redirects=False)
            except Exception:
                continue

            if resp.status_code != 200:
                continue

            # Skip very small responses that are likely custom 404 pages
            if len(resp.text) < 10:
                continue

            if path in self.INFO_ONLY_PATHS:
                findings.append(
                    Finding(
                        title=f"Accessible: {path}",
                        severity=Finding.SEVERITY_INFO,
                        description=f"{description} is publicly accessible at {test_url}.",
                        remediation="Review the file contents for sensitive information.",
                    )
                )
            elif path in self.HIGH_RISK_PATHS:
                findings.append(
                    Finding(
                        title=f"Sensitive File Exposed: {path}",
                        severity=Finding.SEVERITY_CRITICAL,
                        description=(
                            f"{description} is publicly accessible at {test_url}. "
                            f"This may expose secrets, credentials, or source code."
                        ),
                        remediation=f"Immediately restrict access to {path} and rotate any exposed credentials.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"Potentially Sensitive File: {path}",
                        severity=Finding.SEVERITY_MEDIUM,
                        description=f"{description} is publicly accessible at {test_url}.",
                        remediation=f"Restrict access to {path} if it should not be public.",
                    )
                )

        return findings
