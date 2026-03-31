"""CloudHunter setup configuration."""

from setuptools import find_packages, setup

with open("README.md", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name                          = "cloudhunter",
    version                       = "1.0.0",
    author                        = "Edward Marez",
    description                   = "Cloud Security Assessment & Misconfiguration Detection Tool",
    long_description              = long_description,
    long_description_content_type = "text/markdown",
    url                           = "https://github.com/edwardmarez/cloudhunter",
    packages                      = find_packages(exclude=["tests*"]),
    include_package_data          = True,
    python_requires               = ">=3.9",
    install_requires              = [
        "jinja2>=3.1.0",
        "pyyaml>=6.0",
    ],
    extras_require = {
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
        ],
    },
    entry_points = {
        "console_scripts": [
            "cloudhunter=cloudhunter.main:main",
        ],
    },
    classifiers = [
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
    ],
    keywords = [
        "cloud security", "aws", "azure", "gcp", "misconfiguration",
        "iam", "s3", "security audit", "compliance", "cis", "nist",
        "attack path", "privilege escalation", "devsecops",
    ],
    package_data = {
        "cloudhunter": ["configs/*.json", "configs/*.md"],
    },
)
