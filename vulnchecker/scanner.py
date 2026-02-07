"""Core scanner engine that orchestrates all vulnerability checks."""

import time
from urllib.parse import urlparse

import requests

from vulnchecker.models import ScanResult
from vulnchecker.modules.header_checks import HeaderChecker
from vulnchecker.modules.ssl_checks import SSLChecker
from vulnchecker.modules.xss_checks import XSSChecker
from vulnchecker.modules.sqli_checks import SQLiChecker
from vulnchecker.modules.info_disclosure import InfoDisclosureChecker
from vulnchecker.modules.cors_checks import CORSChecker
from vulnchecker.modules.cookie_checks import CookieChecker
from vulnchecker.modules.redirect_checks import RedirectChecker


class VulnScanner:
    """Main scanner that runs all vulnerability check modules against a target."""

    DEFAULT_TIMEOUT = 10
    DEFAULT_USER_AGENT = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )

    def __init__(self, target_url, timeout=None, user_agent=None, verbose=False):
        self.target_url = self._normalize_url(target_url)
        self.timeout = timeout or self.DEFAULT_TIMEOUT
        self.user_agent = user_agent or self.DEFAULT_USER_AGENT
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.user_agent})
        self.session.verify = True

        self._modules = [
            SSLChecker(),
            HeaderChecker(),
            CookieChecker(),
            CORSChecker(),
            XSSChecker(),
            SQLiChecker(),
            InfoDisclosureChecker(),
            RedirectChecker(),
        ]

    @staticmethod
    def _normalize_url(url):
        """Ensure URL has a scheme."""
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        # Remove trailing slash for consistency
        return url.rstrip("/")

    def _preflight_check(self):
        """Verify the target is reachable before running checks."""
        try:
            resp = self.session.get(self.target_url, timeout=self.timeout)
            resp.raise_for_status()
            return resp
        except requests.RequestException as e:
            raise ConnectionError(
                f"Cannot reach target {self.target_url}: {e}"
            ) from e

    def scan(self):
        """Run all vulnerability checks and return a ScanResult."""
        result = ScanResult(self.target_url)
        result.scan_start = time.time()

        # Preflight
        try:
            initial_response = self._preflight_check()
        except ConnectionError as e:
            result.add_error(str(e))
            result.scan_end = time.time()
            return result

        parsed = urlparse(self.target_url)

        context = {
            "url": self.target_url,
            "hostname": parsed.hostname,
            "scheme": parsed.scheme,
            "session": self.session,
            "timeout": self.timeout,
            "initial_response": initial_response,
            "verbose": self.verbose,
        }

        for module in self._modules:
            module_name = module.__class__.__name__
            if self.verbose:
                print(f"  [*] Running {module_name}...")
            try:
                findings = module.run(context)
                for f in findings:
                    result.add_finding(f)
            except Exception as e:
                result.add_error(f"{module_name} error: {e}")

        result.scan_end = time.time()
        return result
