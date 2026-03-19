"""Windows specific leak detection modules."""

import os
from pathlib import Path

def get_default_scan_paths():
    """Return common Windows paths where secrets might be stored."""
    user_profile = Path(os.environ.get('USERPROFILE', 'C:\\Users\\Default'))
    app_data = Path(os.environ.get('APPDATA', user_profile / 'AppData' / 'Roaming'))
    local_app_data = Path(os.environ.get('LOCALAPPDATA', user_profile / 'AppData' / 'Local'))

    paths = [
        user_profile / '.aws' / 'credentials',
        user_profile / '.azure' / 'credentials',
        app_data / 'gcloud' / 'credentials.db',
        user_profile / '.ssh' / 'id_rsa',
        user_profile / '.ssh' / 'id_ed25519',
        user_profile / '.netrc',
        user_profile / '.docker' / 'config.json',
        user_profile / '.npmrc',
        user_profile / '.git-credentials',
    ]
    return [str(p) for p in paths if p.exists() and p.is_file()]

def get_os_name():
    return "Windows"
