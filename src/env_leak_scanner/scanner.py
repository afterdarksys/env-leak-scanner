"""Core scanning functionality for detecting exposed secrets and environment variables."""

import os
import math
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional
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

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of scan results."""
        return {
            'total_files': self.total_files_scanned,
            'total_secrets': len(self.secrets_found),
            'high_severity': self.high_severity_count,
            'medium_severity': self.medium_severity_count,
            'low_severity': self.low_severity_count,
            'severity_score': self.severity_score,
            'status': 'CRITICAL' if self.high_severity_count > 0 else 'WARNING' if len(self.secrets_found) > 0 else 'SAFE'
        }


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
            'pattern': r'(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}',
            'severity': 'high',
            'recommendation': 'Use GitHub Actions secrets or environment variables'
        },
        'Generic API Key': {
            'pattern': r'(?:api|API)[\w_-]*(?:key|KEY|Key)[\w_-]*[\'"\s]*[:=]\s*[\'"]?([a-zA-Z0-9_\-\.]{20,})[\'"]?',
            'severity': 'medium',
            'recommendation': 'Store API keys in environment variables or secret management system'
        },
        'Private Key': {
            'pattern': r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
            'severity': 'high',
            'recommendation': 'Never commit private keys. Use SSH agent or secret management'
        },
        'Stripe Live Standard Key': {
            'pattern': r'sk_live_[0-9a-zA-Z]{24}',
            'severity': 'high',
            'recommendation': 'Use Stripe secret management'
        },
        'Stripe Restricted Key': {
            'pattern': r'rk_live_[0-9a-zA-Z]{24}',
            'severity': 'high',
            'recommendation': 'Use Stripe secret management'
        },
        'Twilio API Key': {
            'pattern': r'SK[0-9a-fA-F]{32}',
            'severity': 'high',
            'recommendation': 'Use Twilio environment variables'
        },
        'Google GCP API Key': {
            'pattern': r'AIza[0-9A-Za-z\-_]{35}',
            'severity': 'high',
            'recommendation': 'Secure GCP keys via Secret Manager'
        },
        'OpenAI API Key': {
            'pattern': r'sk-(?:proj-)?[a-zA-Z0-9_-]{32,}',
            'severity': 'high',
            'recommendation': 'Use OpenAI environment variables'
        },
        'Anthropic API Key': {
            'pattern': r'sk-ant-api03-[a-zA-Z0-9_-]{70,}',
            'severity': 'high',
            'recommendation': 'Use Anthropic environment variables'
        },
        'OpenRouter API Key': {
            'pattern': r'sk-or-v1-[a-zA-Z0-9]{64,}',
            'severity': 'high',
            'recommendation': 'Use OpenRouter environment variables'
        },
        'Fal.ai API Key': {
            'pattern': r'(?:fal|Fal)[\._]?ai[\w_-]*(?:key|TOKEN|Token)[\w_-]*[\'"\s]*[:=]\s*[\'"]?([a-zA-Z0-9_\-\.]{20,})[\'"]?',
            'severity': 'high',
            'recommendation': 'Move Fal.ai secrets to environment variables'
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

    def __init__(self, ignore_patterns: Optional[List[str]] = None, extensions: Optional[List[str]] = None, use_entropy: bool = True):
        """Initialize scanner with optional custom ignore patterns and file extensions."""
        self.ignore_patterns = self.IGNORE_PATTERNS + (ignore_patterns or [])
        self.extensions = extensions or []
        self.use_entropy = use_entropy
        
        # High entropy base64 assignment regex (e.g. api_key = "aow8dh20ndH08dH_..." len >= 16)
        # Used if use_entropy is True
        self.entropy_regex = re.compile(r'(?:key|secret|token|pass|credential)[\w_-]*\s*[:=]\s*[\'"]([A-Za-z0-9/+=_]{16,64})[\'"]', re.IGNORECASE)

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

    def _shannon_entropy(self, data: str) -> float:
        """Calculate the Shannon entropy of a string."""
        if not data:
            return 0
        entropy = 0
        for x in set(data):
            p_x = float(data.count(x)) / len(data)
            entropy += - p_x * math.log(p_x, 2)
        return entropy

    @staticmethod
    def _redact_match(line: str, match: re.Match) -> str:
        """Redact the credential portion of a matched line.

        Patterns with a capture group use that group for the sensitive value.
        Token-only patterns redact the complete match. This keeps findings useful
        without echoing credentials into terminals or machine-readable reports.
        """
        sensitive_span = next(
            (match.span(index) for index in range(1, len(match.groups()) + 1) if match.group(index) is not None),
            match.span(0),
        )
        start, end = sensitive_span
        return f"{line[:start]}***REDACTED***{line[end:]}".strip()

    def _scan_lines(self, lines: Iterable[str], file_path: str) -> List[SecretMatch]:
        """Scan text lines and return findings with sensitive values redacted."""
        secrets = []

        for line_num, line in enumerate(lines, 1):
            line_stripped = line.strip()
            if not line_stripped or len(line_stripped) > 500:
                continue

            matched = False
            for secret_type, pattern_info in self.SECRET_PATTERNS.items():
                match = self.compiled_patterns[secret_type].search(line)
                if match:
                    secrets.append(SecretMatch(
                        secret_type=secret_type,
                        file_path=file_path,
                        line_number=line_num,
                        line_content=self._redact_match(line, match),
                        severity=pattern_info['severity'],
                        recommendation=pattern_info['recommendation']
                    ))
                    matched = True
                    break

            if not matched and self.use_entropy:
                entropy_match = self.entropy_regex.search(line)
                if entropy_match:
                    candidate = entropy_match.group(1)
                    if self._shannon_entropy(candidate) > 4.3:
                        secrets.append(SecretMatch(
                            "High Entropy String (Potential Secret)",
                            file_path,
                            line_num,
                            self._redact_match(line, entropy_match),
                            "medium",
                            "Verify if this generated string is a credential. If so, move to secrets manager."
                        ))

        return secrets

    def scan_file(self, file_path: Path) -> List[SecretMatch]:
        """Scan a single file for secrets."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return self._scan_lines(f, str(file_path))
        except (OSError, UnicodeError):
            # Skip files that can't be read
            return []

    def scan_directory(self, directory: str, recursive: bool = True) -> ScanResult:
        """Scan a directory for secrets, using concurrent processing."""
        secrets_found = []
        files_scanned = 0

        directory_path = Path(directory)

        if recursive:
            files = directory_path.rglob('*')
        else:
            files = directory_path.glob('*')

        scan_targets = []
        for file_path in files:
            if not file_path.is_file():
                continue

            if self.should_ignore(str(file_path)):
                continue

            if self.extensions and file_path.suffix.lstrip('.') not in self.extensions:
                continue

            scan_targets.append(file_path)

        # ThreadPoolExecutor for IO bound task
        with ThreadPoolExecutor(max_workers=(os.cpu_count() or 1) * 2) as executor:
            future_to_file = {executor.submit(self.scan_file, fp): fp for fp in scan_targets}
            for future in as_completed(future_to_file):
                fp = future_to_file[future]
                try:
                    file_secrets = future.result()
                    secrets_found.extend(file_secrets)
                    files_scanned += 1
                except Exception:
                    pass

        secrets_found.sort(key=lambda finding: (finding.file_path, finding.line_number, finding.secret_type))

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

    def scan_staged_files(self, directory: str) -> ScanResult:
        """Scan file contents from the Git index, not the working tree."""
        secrets_found = []
        files_scanned = 0

        try:
            repo_result = subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=directory,
                capture_output=True,
                text=True,
                check=True
            )
            repo_root = Path(repo_result.stdout.strip())
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
                cwd=directory,
                capture_output=True,
                text=True,
                check=True
            )
        except (subprocess.CalledProcessError, FileNotFoundError):
            # Not a git repo or git not installed
            return ScanResult(0, [], 0, 0, 0)

        staged_files = result.stdout.split('\0')

        for staged_path in staged_files:
            if not staged_path:
                continue

            display_path = repo_root / staged_path
            if self.should_ignore(str(display_path)):
                continue

            if self.extensions and display_path.suffix.lstrip('.') not in self.extensions:
                continue

            try:
                blob = subprocess.run(
                    ["git", "show", f":{staged_path}"],
                    cwd=repo_root,
                    capture_output=True,
                    check=True
                ).stdout.decode('utf-8', errors='ignore')
            except (subprocess.CalledProcessError, OSError):
                continue

            files_scanned += 1
            secrets_found.extend(self._scan_lines(blob.splitlines(keepends=True), str(display_path)))

        secrets_found.sort(key=lambda finding: (finding.file_path, finding.line_number, finding.secret_type))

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

    def scan_environment(self) -> List[SecretMatch]:
        """Scan os.environ for typical leaked secrets."""
        secrets = []
        for env_key, env_val in os.environ.items():
            for secret_type, pattern_info in self.SECRET_PATTERNS.items():
                pattern = self.compiled_patterns[secret_type]
                # Check both the key name (e.g. AWS_SECRET_KEY=something_short) or the value directly
                # To reduce false positives on key names, we primarily look for the pattern in the value.
                if pattern.search(env_val) or (pattern.search(f"{env_key}={env_val}")):
                    secrets.append(SecretMatch(
                        secret_type=secret_type,
                        file_path="os.environ",
                        line_number=0,
                        line_content=f"{env_key}=***",
                        severity=pattern_info['severity'],
                        recommendation="Remove hardcoded secret from runtime environment variables"
                    ))
        return secrets
