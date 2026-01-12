"""CLI interface for env-leak-scanner."""

import argparse
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn

from . import SecretScanner, __version__


console = Console()


def display_results(result, show_details=True):
    """Display scan results in a beautiful format."""
    summary = result

    # Summary panel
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
        return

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

    # Initialize scanner
    scanner = SecretScanner(ignore_patterns=args.ignore or [])

    # Scan with progress indicator
    console.print(f"\n[cyan]🔍 Scanning {args.path} for exposed secrets...[/cyan]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning files...", total=None)
        result = scanner.scan_directory(
            str(scan_path),
            recursive=not args.no_recursive
        )
        progress.update(task, completed=True)

    # Display results
    display_results(result, show_details=not args.no_details)

    # Exit with appropriate code
    if result.high_severity_count > 0:
        sys.exit(2)  # Critical
    elif result.has_secrets:
        sys.exit(1)  # Warning
    else:
        sys.exit(0)  # Safe


if __name__ == "__main__":
    main()
