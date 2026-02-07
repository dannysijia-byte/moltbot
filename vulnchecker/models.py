"""Data models for scan findings and results."""

import time


class Finding:
    """Represents a single vulnerability finding."""

    SEVERITY_CRITICAL = "CRITICAL"
    SEVERITY_HIGH = "HIGH"
    SEVERITY_MEDIUM = "MEDIUM"
    SEVERITY_LOW = "LOW"
    SEVERITY_INFO = "INFO"

    def __init__(self, title, severity, description, remediation=""):
        self.title = title
        self.severity = severity
        self.description = description
        self.remediation = remediation

    def to_dict(self):
        return {
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "remediation": self.remediation,
        }


class ScanResult:
    """Aggregated results from all scan modules."""

    def __init__(self, target_url):
        self.target_url = target_url
        self.findings = []
        self.scan_start = None
        self.scan_end = None
        self.errors = []

    def add_finding(self, finding):
        self.findings.append(finding)

    def add_error(self, error_msg):
        self.errors.append(error_msg)

    @property
    def duration_seconds(self):
        if self.scan_start and self.scan_end:
            return round(self.scan_end - self.scan_start, 2)
        return 0

    def summary(self):
        counts = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
