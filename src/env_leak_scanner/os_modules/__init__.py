"""OS module abstraction for env-leak-scanner."""

import sys

def get_os_module():
    """Return the correct OS specific module based on sys.platform."""
    if sys.platform.startswith('linux'):
        from . import linux
        return linux
    elif sys.platform == 'darwin':
        from . import osx
        return osx
    elif sys.platform == 'win32':
        from . import windows
        return windows
    else:
        # Fallback to linux module for unknown OS
        from . import linux
        return linux
