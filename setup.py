"""Setup configuration for PENTIT."""

from setuptools import setup, find_packages
from pathlib import Path

this_directory = Path(__file__).parent
long_description = ""

try:
    readme_file = this_directory / "README.md"
    if readme_file.exists():
        long_description = readme_file.read_text(encoding="utf-8")
except Exception:
    pass

setup(
    name="pentit",
    version="1.0.0",
    author="PENTIT Team",
    author_email="team@pentit.ai",
    description="Autonomous AI Penetration Testing Framework",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/pentit/pentit",
    packages=find_packages(exclude=["tests", "tests.*", "examples", "docs"]),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.10",
    install_requires=[
        "anthropic>=0.21.0",
        "openai>=1.12.0",
        "httpx>=0.27.0",
        "aiohttp>=3.9.0",
        "pyyaml>=6.0.1",
        "colorlog>=6.8.0",
        "python-dateutil>=2.8.2",
        "pydantic>=2.6.0",
        "click>=8.1.7",
        "rich>=13.7.0",
        "dnspython>=2.6.0",
        "python-nmap>=0.7.1",
    ],
    extras_require={
        "dev": [
            "pytest>=8.0.0",
            "pytest-asyncio>=0.23.0",
            "pytest-cov>=4.1.0",
            "black>=24.2.0",
            "ruff>=0.3.0",
            "mypy>=1.8.0",
        ],
        "reporting": [
            "jinja2>=3.1.0",
            "markdown>=3.5.0",
            "weasyprint>=60.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "pentit=pentit.cli.main:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
