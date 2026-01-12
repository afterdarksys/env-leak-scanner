"""Core scanning functionality for detecting exposed secrets and environment variables."""

import re
import os
from dataclasses import dataclass
from typing import List, Dict, Optional, Set
from pathlib import Path


@dataclass
class SecretMatch:
    """A detected secret or exposed credential."""
    secret_type: str
    file_path: str
    line_number: int
    line_content: str
    severity: str  # "high", "medium", "low"
    recommendation: str


@dataclass
class ScanResult:
    """Result of scanning a directory or file."""
    total_files_scanned: int
    secrets_found: List[SecretMatch]
    high_severity_count: int
    medium_severity_count: int
    low_severity_count: int

    @property
    def has_secrets(self) -> bool:
        """Check if any secrets were found."""
        return len(self.secrets_found) > 0

    @property
    def severity_score(self) -> int:
        """Calculate overall severity score."""
        return (self.high_severity_count * 10) + (self.medium_severity_count * 5) + (self.low_severity_count * 1)


class SecretScanner:
    """Scanner for detecting exposed secrets and credentials in code."""

    # Secret patterns with descriptions and severity
    SECRET_PATTERNS = {
        'AWS Access Key': {
            'pattern': r'(?:AWS|aws)[\w_-]*(?:key|KEY|Key)[\w_-]*[\'"\s]*[:=]\s*[\'"]?(AKIA[0-9A-Z]{16})[\'"]?',
            'severity': 'high',
            'recommendation': 'Move AWS credentials to ~/.aws/credentials or use IAM roles'
        },
        'AWS Secret Key': {
            'pattern': r'(?:AWS|aws)[\w_-]*(?:secret|SECRET|Secret)[\w_-]*[\'"\s]*[:=]\s*[\'"]?([A-Za-z0-9/+=]{40})[\'"]?',
            'severity': 'high',
            'recommendation': 'Move AWS credentials to ~/.aws/credentials or use IAM roles'
        },
        'GitHub Token': {
            'pattern': r'(?:github|GITHUB|Github)[\w_-]*(?:token|TOKEN|Token)[\w_-]*[\'"\s]*[:=]\s*[\'"]?(ghp_[a-zA-Z0-9]{36})[\'"]?',
            'severity': 'high',
            'recommendation': 'Use GitHub Actions secrets or environment variables'
        },
        'Generic API Key': {
            'pattern': r'(?:api|API)[\w_-]*(?:key|KEY|Key)[\w_-]*[\'"\s]*[:=]\s*[\'"]?([a-zA-Z0-9_\-]{20,})[\'"]?',
            'severity': 'medium',
            'recommendation': 'Store API keys in environment variables or secret management system'
        },
        'Private Key': {
            'pattern': r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
            'severity': 'high',
            'recommendation': 'Never commit private keys. Use SSH agent or secret management'
        },
        'Password in Code': {
            'pattern': r'(?:password|PASSWORD|Password)[\w_-]*[\'"\s]*[:=]\s*[\'"]([^\'"]{4,})[\'"]',
            'severity': 'high',
            'recommendation': 'Use environment variables or secure credential storage'
        },
        'Database Connection String': {
            'pattern': r'(?:postgresql|mysql|mongodb)://[\w]+:[\w]+@',
            'severity': 'high',
            'recommendation': 'Use environment variables for database credentials'
        },
        'Slack Token': {
            'pattern': r'xox[baprs]-[0-9a-zA-Z]{10,48}',
            'severity': 'high',
            'recommendation': 'Use Slack OAuth or environment variables for tokens'
        },
        'Generic Secret': {
            'pattern': r'(?:secret|SECRET|Secret)[\w_-]*[\'"\s]*[:=]\s*[\'"]([^\'"]{8,})[\'"]',
            'severity': 'medium',
            'recommendation': 'Move secrets to environment variables or secret management'
        },
        'Bearer Token': {
            'pattern': r'Bearer\s+[a-zA-Z0-9_\-\.]{20,}',
            'severity': 'high',
            'recommendation': 'Never hardcode authorization tokens'
        },
        'Hardcoded IP with Credentials': {
            'pattern': r'(?:https?://)?[\w]+:[\w]+@\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
            'severity': 'high',
            'recommendation': 'Use environment variables for credentials and endpoints'
        },
    }

    # Files to always ignore
    IGNORE_PATTERNS = [
        r'\.git/',
        r'node_modules/',
        r'venv/',
        r'\.venv/',
        r'__pycache__/',
        r'\.pytest_cache/',
        r'dist/',
        r'build/',
        r'\.egg-info/',
        r'\.tox/',
        r'coverage/',
        r'\.min\.js$',
        r'\.min\.css$',
        r'package-lock\.json$',
        r'yarn\.lock$',
        r'\.jpg$',
        r'\.png$',
        r'\.gif$',
        r'\.svg$',
        r'\.pdf$',
    ]

    def __init__(self, ignore_patterns: Optional[List[str]] = None):
        """Initialize scanner with optional custom ignore patterns."""
        self.ignore_patterns = self.IGNORE_PATTERNS + (ignore_patterns or [])
        self.compiled_patterns = {
            name: re.compile(info['pattern'], re.IGNORECASE)
            for name, info in self.SECRET_PATTERNS.items()
        }

    def should_ignore(self, file_path: str) -> bool:
        """Check if file should be ignored."""
        for pattern in self.ignore_patterns:
            if re.search(pattern, file_path):
                return True
        return False

    def scan_file(self, file_path: Path) -> List[SecretMatch]:
        """Scan a single file for secrets."""
        secrets = []

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    # Check each pattern
                    for secret_type, pattern_info in self.SECRET_PATTERNS.items():
                        pattern = self.compiled_patterns[secret_type]
                        if pattern.search(line):
                            secrets.append(SecretMatch(
                                secret_type=secret_type,
                                file_path=str(file_path),
                                line_number=line_num,
                                line_content=line.strip(),
                                severity=pattern_info['severity'],
                                recommendation=pattern_info['recommendation']
                            ))
        except Exception:
            # Skip files that can't be read
            pass

        return secrets

    def scan_directory(self, directory: str, recursive: bool = True) -> ScanResult:
        """Scan a directory for secrets."""
        secrets_found = []
        files_scanned = 0

        directory_path = Path(directory)

        if recursive:
            files = directory_path.rglob('*')
        else:
            files = directory_path.glob('*')

        for file_path in files:
            if not file_path.is_file():
                continue

            if self.should_ignore(str(file_path)):
                continue

            files_scanned += 1
            file_secrets = self.scan_file(file_path)
            secrets_found.extend(file_secrets)

        # Count by severity
        high_count = sum(1 for s in secrets_found if s.severity == 'high')
        medium_count = sum(1 for s in secrets_found if s.severity == 'medium')
        low_count = sum(1 for s in secrets_found if s.severity == 'low')

        return ScanResult(
            total_files_scanned=files_scanned,
            secrets_found=secrets_found,
            high_severity_count=high_count,
            medium_severity_count=medium_count,
            low_severity_count=low_count
        )

    def get_summary(self, result: ScanResult) -> Dict[str, any]:
        """Get a summary of scan results."""
        return {
            'total_files': result.total_files_scanned,
            'total_secrets': len(result.secrets_found),
            'high_severity': result.high_severity_count,
            'medium_severity': result.medium_severity_count,
            'low_severity': result.low_severity_count,
            'severity_score': result.severity_score,
            'status': 'CRITICAL' if result.high_severity_count > 0 else 'WARNING' if len(result.secrets_found) > 0 else 'SAFE'
        }
