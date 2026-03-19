"""macOS specific leak detection modules."""

import os
from pathlib import Path

def get_default_scan_paths():
    """Return common OSX paths where secrets might be stored."""
    home = Path.home()
    paths = [
        home / '.aws' / 'credentials',
        home / '.azure' / 'credentials',
        home / '.config' / 'gcloud' / 'credentials.db',
        home / '.ssh' / 'id_rsa',
        home / '.ssh' / 'id_ed25519',
        home / '.netrc',
        home / '.docker' / 'config.json',
        home / '.npmrc',
        home / '.git-credentials',
        home / 'Library' / 'Application Support' / 'Postman' / 'Partitions', # Sometimes contains tokens
    ]
    return [str(p) for p in paths if p.exists() and p.is_file()]

def get_os_name():
    return "macOS (Darwin)"
