"""CLI interface for env-leak-scanner."""

import argparse
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn
import json
import tomli_w
import stat
import os
from dataclasses import asdict

from . import SecretScanner, __version__
from .os_modules import get_os_module

console = Console()

def install_pre_commit_hook(project_dir: Path):
    """Install a git pre-commit hook that runs env-leak-scanner on staged files."""
    git_dir = project_dir / '.git'
    if not git_dir.exists() or not git_dir.is_dir():
        console.print("[red]Error: Not a git repository. Cannot install pre-commit hook.[/red]")
        return False
        
    hook_path = git_dir / 'hooks' / 'pre-commit'
    hook_content = """#!/usr/bin/env bash
# env-leak-scanner pre-commit hook
echo "🔍 Running env-leak-scanner on staged files..."
env-scan . --staged
if [ $? -ne 0 ]; then
    echo "❌ Secrets found! Please remove them before committing. Use 'git commit --no-verify' ONLY if you know what you are doing."
    exit 1
fi
"""
    try:
        # Create hooks directory if it doesn't exist
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(hook_path, 'w') as f:
            f.write(hook_content)
        
        # Make executable
        st = os.stat(hook_path)
        os.chmod(hook_path, st.st_mode | stat.S_IEXEC)
        console.print("[green]✅ Successfully installed git pre-commit hook![/green]")
        console.print(f"[dim]Hook location: {hook_path}[/dim]")
        return True
    except Exception as e:
        console.print(f"[red]Error installing hook: {e}[/red]")
        return False

def display_results(result, show_details=True, output_format='text', report_file=None):
    """Display scan results in varying formats."""
    # Convert result to dict natively
    data = {
        'summary': result.get_summary(),
        'secrets': [asdict(s) for s in result.secrets_found]
    }

    output_str = ""
    if output_format == 'json':
        output_str = json.dumps(data, indent=2)
        console.print(output_str)
    elif output_format == 'toml':
        output_str = tomli_w.dumps(data)
        console.print(output_str)
    else:
        # Standard rich text format
        if result.has_secrets:
            status_color = "red" if result.high_severity_count > 0 else "yellow"
            status_emoji = "🚨" if result.high_severity_count > 0 else "⚠️"
            status_text = "CRITICAL" if result.high_severity_count > 0 else "WARNING"
        else:
            status_color = "green"
            status_emoji = "✅"
            status_text = "SAFE"

        console.print()
        console.print(Panel(
            f"[bold {status_color}]{status_emoji} {status_text}[/bold {status_color}]\n\n"
            f"📁 Files Scanned: {result.total_files_scanned}\n"
            f"🔍 Secrets Found: {len(result.secrets_found)}\n"
            f"🔴 High Severity: {result.high_severity_count}\n"
            f"🟡 Medium Severity: {result.medium_severity_count}\n"
            f"🟢 Low Severity: {result.low_severity_count}",
            title="[bold cyan]Scan Results[/bold cyan]",
            box=box.ROUNDED
        ))

        if not result.has_secrets:
            console.print("\n[green]✓ No secrets detected in your codebase![/green]\n")
        else:
            # Details table
            if show_details and result.secrets_found:
                console.print()
                table = Table(title="[bold red]🔓 Exposed Secrets[/bold red]", box=box.ROUNDED)
                table.add_column("Severity", style="bold")
                table.add_column("Type", style="cyan")
                table.add_column("File", style="yellow")
                table.add_column("Line", justify="right")

                # Sort by severity
                severity_order = {'high': 0, 'medium': 1, 'low': 2}
                sorted_secrets = sorted(result.secrets_found, key=lambda x: severity_order[x.severity])

                for secret in sorted_secrets:
                    severity_emoji = {"high": "🔴", "medium": "🟡", "low": "🟢"}[secret.severity]
                    severity_text = f"{severity_emoji} {secret.severity.upper()}"

                    # Truncate file path if too long
                    file_path = secret.file_path
                    if len(file_path) > 50:
                        file_path = "..." + file_path[-47:]

                    table.add_row(
                        severity_text,
                        secret.secret_type,
                        file_path,
                        str(secret.line_number)
                    )

                console.print(table)

                # Recommendations
                console.print()
                console.print(Panel(
                    "[bold yellow]📋 Recommendations:[/bold yellow]\n\n"
                    "1. Never commit secrets to version control\n"
                    "2. Use environment variables (.env files + .gitignore)\n"
                    "3. Use secret management tools (AWS Secrets Manager, HashiCorp Vault)\n"
                    "4. Rotate any exposed credentials immediately\n"
                    "5. Add pre-commit hooks to prevent future leaks\n"
                    "6. Review git history for previously committed secrets",
                    title="[bold]Security Best Practices[/bold]",
                    box=box.ROUNDED
                ))

                # Show first few detailed findings
                if len(result.secrets_found) > 0:
                    console.print()
                    console.print("[bold cyan]🔎 Detailed Findings (first 5):[/bold cyan]\n")

                    for i, secret in enumerate(sorted_secrets[:5], 1):
                        severity_color = {"high": "red", "medium": "yellow", "low": "green"}[secret.severity]
                        console.print(f"[bold {severity_color}]{i}. {secret.secret_type}[/bold {severity_color}]")
                        console.print(f"   File: [yellow]{secret.file_path}[/yellow]:{secret.line_number}")
                        console.print(f"   Line: [dim]{secret.line_content[:100]}...[/dim]" if len(secret.line_content) > 100 else f"   Line: [dim]{secret.line_content}[/dim]")
                        console.print(f"   Fix: [cyan]{secret.recommendation}[/cyan]\n")

                    if len(result.secrets_found) > 5:
                        console.print(f"[dim]... and {len(result.secrets_found) - 5} more secrets[/dim]\n")

    if report_file:
        with open(report_file, 'w') as f:
            if report_file.endswith('.json'):
                json.dump(data, f, indent=2)
            elif report_file.endswith('.toml'):
                f.write(tomli_w.dumps(data))
            else:
                f.write(json.dumps(data, indent=2))
        if output_format == 'text':
            console.print(f"[green]Report saved to {report_file}[/green]\n")


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Scan your codebase for exposed secrets and environment variables",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  env-scan .                    # Scan current directory
  env-scan /path/to/project     # Scan specific directory
  env-scan . --no-details       # Quick summary only
  env-scan . --no-recursive     # Scan only top level
        """
    )

    parser.add_argument(
        'path',
        nargs='?',
        default='.',
        help='Directory to scan (default: current directory)'
    )

    parser.add_argument(
        '--no-recursive',
        action='store_true',
        help='Do not scan subdirectories'
    )

    parser.add_argument(
        '--no-details',
        action='store_true',
        help='Show summary only, hide detailed findings'
    )

    parser.add_argument(
        '--ignore',
        action='append',
        help='Additional patterns to ignore (can be used multiple times)'
    )

    parser.add_argument(
        '--extensions',
        type=str,
        help='Comma-separated list of extensions to scan (e.g. py,json,php)'
    )

    parser.add_argument(
        '--format',
        choices=['text', 'json', 'toml'],
        default='text',
        help='Output format to stdout'
    )

    parser.add_argument(
        '--report',
        type=str,
        help='File to save the scan report to (saves as JSON by default, or TOML if ends in .toml)'
    )

    parser.add_argument(
        '--scan-os-defaults',
        action='store_true',
        help='Scan default OS credential paths automatically'
    )

    parser.add_argument(
        '--install-hook',
        action='store_true',
        help='Install a git pre-commit hook to prevent secrets from being committed'
    )

    parser.add_argument(
        '--staged',
        action='store_true',
        help='Only scan files currently staged in git'
    )

    parser.add_argument(
        '--no-entropy',
        action='store_true',
        help='Disable Shannon entropy checks for unknown credentials'
    )

    parser.add_argument(
        '-v', '--version',
        action='version',
        version=f'env-leak-scanner {__version__}'
    )

    args = parser.parse_args()

    # Validate path
    scan_path = Path(args.path)
    if not scan_path.exists():
        console.print(f"[red]Error: Path '{args.path}' does not exist[/red]")
        sys.exit(1)

    if not scan_path.is_dir():
        console.print(f"[red]Error: '{args.path}' is not a directory[/red]")
        sys.exit(1)

    if args.install_hook:
        install_pre_commit_hook(scan_path)
        sys.exit(0)

    # Identify OS
    os_module = get_os_module()
    if args.format == 'text':
        console.print(f"[cyan]OS Detected: {os_module.get_os_name()}[/cyan]")

    # Initialize scanner
    extensions = args.extensions.split(',') if args.extensions else None
    scanner = SecretScanner(
        ignore_patterns=args.ignore or [], 
        extensions=extensions,
        use_entropy=not args.no_entropy
    )

    # Scan with progress indicator
    if args.format == 'text':
        if args.staged:
            console.print(f"\n[cyan]🔍 Scanning staged files in {args.path} for exposed secrets...[/cyan]\n")
        else:
            console.print(f"\n[cyan]🔍 Scanning codebase {args.path} for exposed secrets...[/cyan]\n")

    result = None
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        disable=(args.format != 'text')
    ) as progress:
        task = progress.add_task("Scanning files...", total=None)
        
        if args.staged:
            result = scanner.scan_staged_files(str(scan_path))
        else:
            result = scanner.scan_directory(
                str(scan_path),
                recursive=not args.no_recursive
            )
        
        # Scan OS Defaults if requested
        if args.scan_os_defaults:
            progress.update(task, description=f"Scanning {os_module.get_os_name()} default credential paths...")
            for os_path in os_module.get_default_scan_paths():
                from .scanner import ScanResult # Need to instantiate manually or just use scan_file
                if Path(os_path).is_file():
                    result.secrets_found.extend(scanner.scan_file(Path(os_path)))
                    result.total_files_scanned += 1

            # Scan OS Environment
            progress.update(task, description="Scanning runtime environment variables...")
            result.secrets_found.extend(scanner.scan_environment())

        progress.update(task, completed=True)

    # Recalculate severity counts since we appended elements to secrets_found manually
    result.high_severity_count = sum(1 for s in result.secrets_found if s.severity == 'high')
    result.medium_severity_count = sum(1 for s in result.secrets_found if s.severity == 'medium')
    result.low_severity_count = sum(1 for s in result.secrets_found if s.severity == 'low')

    # Display results
    display_results(
        result, 
        show_details=not args.no_details, 
        output_format=args.format,
        report_file=args.report
    )

    # Exit with appropriate code
    if result.high_severity_count > 0:
        sys.exit(2)  # Critical
    elif result.has_secrets:
        sys.exit(1)  # Warning
    else:
        sys.exit(0)  # Safe


if __name__ == "__main__":
    main()
