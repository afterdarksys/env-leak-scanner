#!/usr/bin/env bash
set -e

echo "Building env-leak-scanner..."

# Clean previous builds
rm -rf dist/ build/ *.egg-info/ src/*.egg-info/

# Ensure dependencies are installed
pip install --upgrade build twine

# Build the package
python -m build

echo "Build complete. Preparing to publish to PyPI..."

# Identify the OS
OS_NAME=$(uname -s)
echo "Publishing from OS: $OS_NAME"

# Check if TWINE_USERNAME and TWINE_PASSWORD are set, or ~/.pypirc exists
if [ -z "$TWINE_USERNAME" ] && [ ! -f "$HOME/.pypirc" ]; then
    echo "Warning: TWINE_USERNAME not set and ~/.pypirc not found. Interactive login may be required."
fi

# Upload the package to PyPI
python -m twine upload dist/*

echo "Successfully published to PyPI!"
