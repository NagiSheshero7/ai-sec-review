"""Core security review engine — sends code to LLM, parses structured findings."""

from .api import LLMClient
from .tools import SECURITY_REVIEW_TOOL
from .prompts import SECURITY_REVIEW_PROMPT
from .scanner import discover_files, read_file, batch_files


def review_code(code: str, language: str, filepath: str = "",
                client: LLMClient | None = None) -> dict:
    """Review a single code snippet for security vulnerabilities.

    Args:
        code: Source code to review.
        language: Programming language name (for context).
        filepath: Original file path (for reporting).
        client: LLMClient instance (creates one if None).

    Returns:
        Dict with 'summary' and 'findings' keys.
    """
    if client is None:
        client = LLMClient()

    location = filepath or f"<{language.lower()} code>"
    user_msg = f"""Review the following {language} code for security vulnerabilities.

File: {location}

```{language.lower()}
{code}
```

Analyze this code thoroughly and use the `report_findings` tool to report your findings."""

    resp = client.send_message(
        system=SECURITY_REVIEW_PROMPT,
        user_content=user_msg,
        tools=[SECURITY_REVIEW_TOOL],
        max_tokens=8192,
    )

    result = client.extract_tool_output(resp, "report_findings")
    if result is None:
        # Model didn't use the tool — check if it returned text
        text_blocks = [b for b in resp.get("content", []) if b.get("type") == "text"]
        if text_blocks:
            return {
                "summary": {
                    "total_findings": 0, "critical": 0, "high": 0,
                    "medium": 0, "low": 0, "info": 0,
                    "risk_assessment": text_blocks[0].get("text", "")[:500]
                },
                "findings": [],
            }
        # Check stop reason for clues
        stop = resp.get("stop_reason", "unknown")
        return {
            "summary": {
                "total_findings": 0, "critical": 0, "high": 0,
                "medium": 0, "low": 0, "info": 0,
                "risk_assessment": f"No structured output (stop_reason={stop}). Try re-running."
            },
            "findings": [],
        }

    # Tag findings with the file path
    for f in result.get("findings", []):
        if not f.get("location"):
            f["location"] = location

    return result


def review_file(filepath: str, language: str,
                client: LLMClient | None = None) -> dict:
    """Review a single file."""
    code = read_file(filepath)
    return review_code(code, language, filepath, client)


def review_directory(path: str,
                     client: LLMClient | None = None,
                     extensions: list[str] | None = None,
                     max_files: int = 20) -> dict:
    """Review all code files in a directory, aggregate and deduplicate findings.

    Args:
        path: Directory or file path.
        client: LLMClient instance.
        extensions: Optional file extension filter.
        max_files: Maximum files to review (to control API costs).

    Returns:
        Aggregated dict with merged summary and all findings.
    """
    if client is None:
        client = LLMClient()

    files = discover_files(path, extensions)
    if not files:
        return {
            "summary": {"total_findings": 0, "critical": 0, "high": 0,
                        "medium": 0, "low": 0, "info": 0,
                        "risk_assessment": "No code files found to review."},
            "findings": [],
            "files_reviewed": 0,
        }

    # Limit files for cost control
    if len(files) > max_files:
        print(f"⚠  Found {len(files)} files, reviewing first {max_files} (use --max-files to override)")
        files = files[:max_files]

    batches = batch_files(files, max_files_per_batch=4)

    all_findings = []
    total_summary = {"total_findings": 0, "critical": 0, "high": 0,
                     "medium": 0, "low": 0, "info": 0}

    for i, batch in enumerate(batches, 1):
        print(f"  Reviewing batch {i}/{len(batches)} ({len(batch)} file(s))...", end=" ", flush=True)

        # Combine all files in the batch into one prompt
        combined = []
        for fpath, lang in batch:
            code = read_file(fpath)
            combined.append(f"=== {fpath} ({lang}) ===\n{code}\n")

        full_code = "\n".join(combined)
        result = review_code(full_code, "multiple", f"Batch {i}: {', '.join(f[0] for f in batch)}", client)

        for f in result.get("findings", []):
            all_findings.append(f)

        s = result.get("summary", {})
        total_summary["total_findings"] += s.get("total_findings", 0)
        total_summary["critical"] += s.get("critical", 0)
        total_summary["high"] += s.get("high", 0)
        total_summary["medium"] += s.get("medium", 0)
        total_summary["low"] += s.get("low", 0)
        total_summary["info"] += s.get("info", 0)

        print(f"found {s.get('total_findings', 0)} issue(s)")

    total_summary["risk_assessment"] = (
        f"Reviewed {len(files)} file(s) across {len(batches)} batch(es). "
        f"Found {total_summary['total_findings']} total issue(s)."
    )

    return {
        "summary": total_summary,
        "findings": all_findings,
        "files_reviewed": len(files),
    }
