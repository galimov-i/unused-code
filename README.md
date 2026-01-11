# Unused Code Detector

A comprehensive static analysis tool for Python projects that identifies unused code, including imports, variables, functions, classes, and parameters.

## Features

- **Unused Imports Detection**: Identifies imports that are never used in the codebase
- **Unused Variables**: Finds variables that are assigned but never read
- **Dead Code Detection**: Discovers functions and classes that are defined but never called
- **Unused Parameters**: Flags function parameters that are never used in the function body
- **Smart False Positive Handling**: Intelligently avoids flagging legitimate code patterns
- **Severity Levels**: Categorizes findings as ERROR, WARNING, or INFO
- **Persistent Storage**: Optionally stores results in SQLite database for historical tracking
- **Multiple Output Formats**: Supports text and JSON output formats

## Installation

### From Source

```bash
git clone <repository-url>
cd unused-code
pip install -e .
```

### Requirements

- Python 3.10 or higher
- No external dependencies (uses only Python standard library)

## Usage

### Basic Usage

Analyze the current directory:

```bash
unused-code
```

Analyze a specific project directory:

```bash
unused-code /path/to/project
```

### Command-Line Options

```bash
unused-code [project_root] [OPTIONS]

Options:
  project_root              Root directory to analyze (default: current directory)
  --output, -o {text,json}  Output format (default: text)
  --db PATH                 Path to SQLite database file
  --save                    Save results to database
  --verbose, -v             Enable verbose logging
  --help, -h                Show help message
```

### Examples

**Analyze project and save results:**

```bash
unused-code /path/to/project --save
```

**Output results as JSON:**

```bash
unused-code --output json
```

**Use custom database location:**

```bash
unused-code --db /path/to/results.db --save
```

## What Gets Detected

### 1. Unused Imports

Flags imports that are never referenced in the code:

```python
import os  # ERROR: Unused import 'os'
import sys
from typing import List  # ERROR: Unused import 'List'

def main():
    print("Hello")
```

### 2. Unused Variables

Detects variables that are assigned but never read:

```python
def process_data():
    data = fetch_data()  # WARNING: Unused variable 'data'
    result = compute()  # Used later, so not flagged
    return result
```

### 3. Dead Functions and Classes

Identifies functions and classes that are never called:

```python
def helper_function():  # ERROR: Unused function 'helper_function'
    return 42

class UnusedClass:  # ERROR: Unused class 'UnusedClass'
    pass
```

### 4. Unused Parameters

Finds function parameters that are never used:

```python
def process(x, y, z):  # WARNING: Unused parameter 'z'
    return x + y
```

## False Positive Handling

The tool intelligently avoids flagging legitimate code patterns:

### Never Flagged as Unused

- **Private names**: Names starting with `_` (e.g., `_unused_var`)
- **Dunder methods**: `__init__`, `__str__`, `__repr__`, etc. (called by Python runtime)
- **Framework decorators**: Functions decorated with `@app.route`, `@cached_function`, etc.
- **`__all__` exports**: Names explicitly listed in `__all__`
- **TYPE_CHECKING imports**: Imports inside `if TYPE_CHECKING:` blocks
- **Entry points**: Functions called in `if __name__ == "__main__"` blocks
- **Dynamic calls**: Code using `getattr()`, `globals()`, `exec()`, etc. (marked as UNCERTAIN)

### Severity Levels

- **ERROR**: High confidence - clearly unused code
  - Unused imports
  - Functions/classes never called anywhere
  
- **WARNING**: Medium confidence - likely unused
  - Unused variables
  - Unused function parameters
  
- **INFO**: Low confidence - possible false positive
  - Code marked with underscore but still reported
  - Dynamic references detected (marked as "UNCERTAIN")

## Excluded Files and Directories

The tool automatically excludes:

### Directories
- `.git`
- `__pycache__`
- `venv`, `env`
- `.pytest_cache`
- `site-packages`
- `.idea`, `.vscode`

### Files
- `test_*.py`, `*_test.py` (test files)
- `conftest.py`
- `__main__.py`
- `__init__.py` (special handling)

## Database Storage

When using `--save`, results are stored in SQLite database with the following schema:

### Tables

**analysis_runs**: Stores metadata about each analysis run
- `id`: Run identifier
- `timestamp`: When the analysis was performed
- `project_root`: Project directory analyzed
- `files_scanned`: Number of files analyzed
- `findings_count`: Total number of findings

**findings**: Stores individual findings
- `id`: Finding identifier
- `run_id`: Reference to analysis run
- `file_path`: Path to file with the issue
- `line_no`: Line number of the issue
- `name`: Name of the unused entity
- `category`: Type (import, variable, function, class, parameter)
- `severity`: ERROR, WARNING, or INFO
- `message`: Description of the issue
- `context`: Additional context or uncertainty reason

## Architecture

The tool uses a two-pass AST analysis algorithm:

### Pass 1: Collection Phase
- **ImportCollector**: Extracts all import statements
- **DefinitionCollector**: Collects function, class, and variable definitions
- **ReferenceCollector**: Tracks all name usages (calls, accesses, etc.)

### Pass 2: Analysis Phase
- Compares definitions against references
- Applies false positive heuristics
- Assigns severity levels
- Generates findings

## Technical Details

- **AST Parsing**: Uses Python's `ast` module for accurate code analysis
- **Scope Resolution**: Tracks nested scopes (module, class, function)
- **Cross-File Analysis**: Detects usage across multiple files
- **Encoding Handling**: Gracefully handles encoding issues (UTF-8, latin-1 fallback)
- **Syntax Error Handling**: Skips files with syntax errors (logs warning)

## Limitations

1. **Dynamic Code**: Cannot detect usage via `exec()`, `eval()`, or dynamic imports
2. **String References**: May miss references in string literals or f-strings
3. **Reflection**: Cannot track usage via `getattr()` or similar reflection mechanisms
4. **Test Files**: Test files are excluded by default
5. **Framework Magic**: Some framework-specific patterns may not be detected

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## License

MIT License

## Author

Created as a comprehensive static analysis tool for Python codebases.
