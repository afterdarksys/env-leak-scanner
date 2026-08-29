import subprocess
from pathlib import Path

from env_leak_scanner import SecretScanner


def test_scan_file_redacts_captured_secret(tmp_path):
    credential_value = "".join(("abcdefghijklmnop", "qrstuvwxyz123456"))
    target = tmp_path / "settings.py"
    target.write_text(f'api_key = "{credential_value}"\n', encoding="utf-8")

    findings = SecretScanner(use_entropy=False).scan_file(target)

    assert len(findings) == 1
    assert findings[0].secret_type == "Generic API Key"
    assert findings[0].line_content == 'api_key = "***REDACTED***"'
    assert credential_value not in findings[0].line_content


def test_scan_file_redacts_token_only_match(tmp_path):
    credential_value = "".join(("ghp_", "abcdefghijklmnopqrstuvwxyz", "1234567890"))
    target = tmp_path / "token.txt"
    target.write_text(f"token={credential_value}\n", encoding="utf-8")

    findings = SecretScanner(use_entropy=False).scan_file(target)

    assert len(findings) == 1
    assert findings[0].secret_type == "GitHub Token"
    assert findings[0].line_content == "token=***REDACTED***"
    assert credential_value not in findings[0].line_content


def test_scan_staged_files_reads_index_instead_of_worktree(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    target = tmp_path / "config.py"
    credential_value = "".join(("sk_", "live_", "1234567890abcdefghijklmn"))
    target.write_text(f'STRIPE_KEY = "{credential_value}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True)

    # The staged snapshot remains vulnerable even if the working copy is changed.
    target.write_text('STRIPE_KEY = "safe-placeholder"\n', encoding="utf-8")

    result = SecretScanner(use_entropy=False).scan_staged_files(str(tmp_path))

    assert result.total_files_scanned == 1
    assert len(result.secrets_found) == 1
    assert result.secrets_found[0].secret_type == "Stripe Live Standard Key"
    assert credential_value not in result.secrets_found[0].line_content
    assert "***REDACTED***" in result.secrets_found[0].line_content


def test_scan_directory_returns_findings_in_stable_order(tmp_path):
    credential_value = "".join(("abcdefghijklmnop", "qrstuvwxyz123456"))
    for name in ("z.py", "a.py"):
        (tmp_path / name).write_text(f'api_key = "{credential_value}"\n', encoding="utf-8")

    result = SecretScanner(use_entropy=False).scan_directory(str(tmp_path))

    assert [Path(item.file_path).name for item in result.secrets_found] == ["a.py", "z.py"]
