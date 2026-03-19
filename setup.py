"""Setup script for env-leak-scanner."""
from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="env-leak-scanner",
    version="1.0.0",
    author="After Dark Systems",
    author_email="info@afterdarksys.com",
    description="Scan your codebase for exposed secrets and environment variables",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/afterdarksys/env-leak-scanner",
    project_urls={
        "Homepage": "https://github.com/afterdarksys/env-leak-scanner",
        "Repository": "https://github.com/afterdarksys/env-leak-scanner",
        "Issues": "https://github.com/afterdarksys/env-leak-scanner/issues",
    },
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
        "Topic :: Utilities",
    ],
    python_requires=">=3.8",
    install_requires=[
        "rich>=13.0.0",
        "tomli-w>=1.0.0",
    ],
    entry_points={
        "console_scripts": [
            "env-scan=env_leak_scanner.cli:main",
            "leak-scan=env_leak_scanner.cli:main",
            "env-leak-scanner=env_leak_scanner.cli:main",
        ],
    },
    keywords=["security", "secrets", "scanning", "environment", "leak", "credentials", "devops"],
    license="MIT",
)
