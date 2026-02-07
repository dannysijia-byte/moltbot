"""SQL Injection detection module."""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from vulnchecker.models import Finding


class SQLiChecker:
    """Tests for SQL injection vulnerabilities using error-based detection.

    Sends benign single-quote probes and checks for database error messages
    in responses. This does NOT attempt to extract data or modify the database.
    """

    # Common SQL error patterns from various database engines
    SQL_ERROR_PATTERNS = [
        re.compile(r"you have an error in your sql syntax", re.I),
        re.compile(r"warning.*mysql_", re.I),
        re.compile(r"unclosed quotation mark", re.I),
        re.compile(r"quoted string not properly terminated", re.I),
        re.compile(r"microsoft ole db provider for sql server", re.I),
        re.compile(r"ora-\d{5}", re.I),
        re.compile(r"pg_query\(\).*error", re.I),
        re.compile(r"sqlite3?\.OperationalError", re.I),
        re.compile(r"SQL syntax.*MySQL", re.I),
        re.compile(r"valid PostgreSQL result", re.I),
        re.compile(r"Npgsql\.", re.I),
        re.compile(r"Microsoft SQL Native Client error", re.I),
        re.compile(r"SQLSTATE\[", re.I),
        re.compile(r"Syntax error.*in query expression", re.I),
    ]

    # Benign probes — these are not destructive
    PROBES = ["'", "''", "' OR '1'='1", "1 OR 1=1", "\" OR \"1\"=\"1"]

    def run(self, context):
        findings = []
        url = context["url"]
        session = context["session"]
        timeout = context["timeout"]

        findings.extend(self._test_url_params(url, session, timeout))
        return findings

    def _test_url_params(self, url, session, timeout):
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        # Get baseline response (without injection) for comparison
        try:
            baseline = session.get(url, timeout=timeout)
            baseline_text = baseline.text
        except Exception:
            return findings

        # Check if baseline already has SQL errors (avoid false positives)
        if self._has_sql_error(baseline_text):
            findings.append(
                Finding(
                    title="SQL Error Messages in Normal Response",
                    severity=Finding.SEVERITY_MEDIUM,
                    description=(
                        "SQL database error messages are visible in the normal page response. "
                        "This leaks internal implementation details."
                    ),
                    remediation=(
                        "Disable detailed error messages in production. "
                        "Use generic error pages instead."
                    ),
                )
            )
            return findings

        for param_name in params:
            found = False
            for probe in self.PROBES:
                if found:
                    break
                test_params = {k: v[0] for k, v in params.items()}
                test_params[param_name] = probe
                test_url = urlunparse(
                    parsed._replace(query=urlencode(test_params))
                )
                try:
                    resp = session.get(test_url, timeout=timeout)
                    if self._has_sql_error(resp.text):
                        findings.append(
                            Finding(
                                title=f"Potential SQL Injection in Parameter '{param_name}'",
                                severity=Finding.SEVERITY_CRITICAL,
                                description=(
                                    f"The parameter '{param_name}' appears vulnerable to "
                                    f"SQL injection. A probe triggered a database error message "
                                    f"in the response."
                                ),
                                remediation=(
                                    "Use parameterized queries / prepared statements. "
                                    "Never concatenate user input into SQL queries. "
                                    "Implement input validation and use an ORM."
                                ),
                            )
                        )
                        found = True
                except Exception:
                    continue

        return findings

    def _has_sql_error(self, text):
        for pattern in self.SQL_ERROR_PATTERNS:
            if pattern.search(text):
                return True
        return False
