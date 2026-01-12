"""Env Leak Scanner - Scan your codebase for exposed secrets and environment variables."""

__version__ = "1.0.0"
__author__ = "After Dark Systems"

from .scanner import SecretScanner, ScanResult, SecretMatch

__all__ = ["SecretScanner", "ScanResult", "SecretMatch", "__version__"]
