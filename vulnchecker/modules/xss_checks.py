"""Reflected XSS detection module."""

import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

from bs4 import BeautifulSoup

from vulnchecker.models import Finding


class XSSChecker:
    """Tests for reflected Cross-Site Scripting (XSS) vulnerabilities.

    Uses benign, non-destructive probe strings (no actual script execution).
    This checker injects harmless canary strings into URL parameters and form
    fields, then checks if they appear unescaped in the response body.
    """

    # Canary strings — these are harmless text probes, NOT executable payloads
    CANARY = "vuln7check3canary"
    PROBES = [
        f'"{CANARY}<>',
        f"'{CANARY}<>",
        f"<{CANARY}>",
    ]

    def run(self, context):
        findings = []
        url = context["url"]
        session = context["session"]
        timeout = context["timeout"]
        response = context["initial_response"]

        # 1. Test existing URL parameters
        findings.extend(self._test_url_params(url, session, timeout))

        # 2. Discover and test HTML forms
        findings.extend(self._test_forms(url, response, session, timeout))

        return findings

    def _test_url_params(self, url, session, timeout):
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        for param_name in params:
            for probe in self.PROBES:
                test_params = {k: v[0] for k, v in params.items()}
                test_params[param_name] = probe
                test_url = urlunparse(
                    parsed._replace(query=urlencode(test_params))
                )
                try:
                    resp = session.get(test_url, timeout=timeout)
                    if probe in resp.text:
                        findings.append(
                            Finding(
                                title=f"Potential Reflected XSS in URL Parameter '{param_name}'",
                                severity=Finding.SEVERITY_HIGH,
                                description=(
                                    f"The parameter '{param_name}' reflects input without "
                                    f"proper encoding. Probe string was found unescaped in "
                                    f"the response body."
                                ),
                                remediation=(
                                    "Sanitize and HTML-encode all user input before "
                                    "reflecting it in the page. Use a Content-Security-Policy."
                                ),
                            )
                        )
                        break  # One finding per param is enough
                except Exception:
                    continue

        return findings

    def _test_forms(self, base_url, response, session, timeout):
        findings = []
        soup = BeautifulSoup(response.text, "html.parser")
        forms = soup.find_all("form")

        for form in forms[:5]:  # Limit to first 5 forms
            action = form.get("action", "")
            method = form.get("method", "get").lower()
            form_url = urljoin(base_url, action) if action else base_url

            inputs = form.find_all(["input", "textarea"])
            text_fields = [
                inp for inp in inputs
                if inp.get("type", "text") in ("text", "search", "email", "url", "")
                and inp.get("name")
            ]

            for field in text_fields[:3]:  # Limit fields per form
                field_name = field["name"]
                for probe in self.PROBES:
                    data = {}
                    for inp in inputs:
                        name = inp.get("name")
                        if not name:
                            continue
                        if name == field_name:
                            data[name] = probe
                        else:
                            data[name] = inp.get("value", "test")

                    try:
                        if method == "post":
                            resp = session.post(form_url, data=data, timeout=timeout)
                        else:
                            resp = session.get(form_url, params=data, timeout=timeout)

                        if probe in resp.text:
                            findings.append(
                                Finding(
                                    title=f"Potential Reflected XSS in Form Field '{field_name}'",
                                    severity=Finding.SEVERITY_HIGH,
                                    description=(
                                        f"The form field '{field_name}' at {form_url} "
                                        f"reflects input without proper encoding."
                                    ),
                                    remediation=(
                                        "Sanitize and HTML-encode all form input before "
                                        "reflecting it in the page."
                                    ),
                                )
                            )
                            break
                    except Exception:
                        continue

        return findings
