"""File scanner — discover code files, detect languages, read content."""

import os
from pathlib import Path

# Language detection by extension
EXT_TO_LANG = {
    ".py": "Python",      ".js": "JavaScript",   ".ts": "TypeScript",
    ".tsx": "TypeScript", ".jsx": "JavaScript",   ".java": "Java",
    ".go": "Go",          ".rs": "Rust",          ".php": "PHP",
    ".rb": "Ruby",        ".cs": "C#",            ".swift": "Swift",
    ".kt": "Kotlin",      ".kts": "Kotlin",       ".c": "C",
    ".cpp": "C++",        ".cc": "C++",           ".h": "C",
    ".hpp": "C++",        ".sol": "Solidity",     ".sql": "SQL",
    ".sh": "Bash",        ".bash": "Bash",        ".yaml": "YAML",
    ".yml": "YAML",       ".json": "JSON",        ".xml": "XML",
    ".tf": "Terraform",   ".dockerfile": "Dockerfile",
}

SKIP_DIRS = {
    "node_modules", ".git", "__pycache__", "vendor", "dist", "build",
    ".venv", "venv", "env", ".env", "target", ".next", ".nuxt",
    "coverage", ".pytest_cache", ".mypy_cache", "eggs", ".eggs",
    "bower_components", ".terraform", ".serverless",
}

SKIP_FILES = {
    ".DS_Store", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "Gemfile.lock", "Cargo.lock",
    ".eslintrc", ".prettierrc", ".babelrc",
}

MAX_FILE_BYTES = 200_000   # skip files larger than ~200KB


def detect_language(filepath: str) -> str | None:
    """Detect programming language from file extension."""
    ext = Path(filepath).suffix.lower()
    if ext:
        return EXT_TO_LANG.get(ext)
    # Handle special filenames
    name = Path(filepath).name.lower()
    if name == "dockerfile":
        return "Dockerfile"
    if name == "makefile":
        return "Makefile"
    return None


def should_skip(path: str) -> bool:
    """Check if a file or directory should be skipped."""
    parts = set(Path(path).parts)
    if parts & SKIP_DIRS:
        return True
    name = Path(path).name
    if name in SKIP_FILES:
        return True
    if name.startswith(".") and name not in (".env.example",):
        return True
    return False


def discover_files(root: str, extensions: list[str] | None = None) -> list[tuple[str, str]]:
    """Walk a directory and return list of (filepath, language) tuples.

    Args:
        root: Directory path or single file path.
        extensions: Optional list of extensions to filter (e.g. ['.py', '.js']).

    Returns:
        List of (absolute_path, language_name) tuples.
    """
    root_path = Path(root).resolve()
    results = []

    if root_path.is_file():
        lang = detect_language(str(root_path))
        if lang:
            if extensions is None or root_path.suffix.lower() in extensions:
                results.append((str(root_path), lang))
        return results

    if not root_path.is_dir():
        raise FileNotFoundError(f"Path not found: {root}")

    for dirpath, dirnames, filenames in os.walk(root_path):
        # Filter out skip dirs in-place
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        dirpath_str = str(Path(dirpath))

        if should_skip(dirpath_str):
            continue

        for fname in filenames:
            fpath = os.path.join(dirpath_str, fname)
            if should_skip(fpath):
                continue

            # Check file size
            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue

            lang = detect_language(fname)
            if lang is None:
                continue
            if extensions and Path(fname).suffix.lower() not in extensions:
                continue
            results.append((fpath, lang))

    return results


def read_file(filepath: str, max_lines: int = 600) -> str:
    """Read a file, returning content with line numbers. Truncates large files.

    Args:
        filepath: Absolute path to the file.
        max_lines: Maximum lines to read. Files over this limit are truncated
                   with a note showing how many lines were omitted.

    Returns:
        File content as a string, possibly truncated.
    """
    try:
        with open(filepath, errors="replace") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError) as e:
        return f"[Error reading file: {e}]"

    if len(lines) <= max_lines:
        return "".join(lines)

    # Truncate: show first portion + note
    head = "".join(lines[:max_lines])
    omitted = len(lines) - max_lines
    return f"{head}\n\n... [{omitted} more lines omitted — file is {len(lines)} lines total]\n"


def batch_files(files: list[tuple[str, str]], max_files_per_batch: int = 5) -> list[list[tuple[str, str]]]:
    """Split a file list into batches for API review.

    Small files (< 100 lines) are batched together.
    Large files are reviewed individually.
    """
    batches = []
    current_batch = []

    for fpath, lang in files:
        try:
            line_count = sum(1 for _ in open(fpath, errors="replace"))
        except OSError:
            continue

        if line_count > 300:
            # Large file — review alone
            if current_batch:
                batches.append(current_batch)
                current_batch = []
            batches.append([(fpath, lang)])
        else:
            current_batch.append((fpath, lang))
            if len(current_batch) >= max_files_per_batch:
                batches.append(current_batch)
                current_batch = []

    if current_batch:
        batches.append(current_batch)

    return batches
