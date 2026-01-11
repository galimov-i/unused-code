"""Setup script for unused-code-detector."""

from pathlib import Path
from setuptools import setup

# Read README for long description
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text(encoding="utf-8") if readme_file.exists() else ""

setup(
    name="unused-code-detector",
    version="1.0.0",
    description="A comprehensive static analysis tool for detecting unused code in Python projects",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="Your Name",
    author_email="your.email@example.com",
    url="https://github.com/yourusername/unused-code-detector",
    py_modules=["unused_code_detector"],
    python_requires=">=3.10",
    install_requires=[],
    entry_points={
        "console_scripts": [
            "unused-code=unused_code_detector:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Software Development :: Quality Assurance",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
