"""Command-line interface for ai-sec-review."""

import argparse
import sys
import os

from .api import LLMClient
from .reviewer import review_file, review_directory
from .threat_model import generate_threat_model
from .reporter import report


def cmd_scan(args):
    """Handle the 'scan' subcommand."""
    client = LLMClient(model=args.model)

    path = os.path.abspath(args.path)
    if not os.path.exists(path):
        print(f"Error: path not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    extensions = None
    if args.ext:
        extensions = [e.strip() for e in args.ext.split(",")]

    if os.path.isfile(path):
        from .scanner import detect_language
        lang = detect_language(path) or "unknown"
        print(f"\n  Reviewing: {path} ({lang})")
        result = review_file(path, lang, client)
        result["files_reviewed"] = 1
    else:
        print(f"\n  Scanning directory: {path}")
        result = review_directory(path, client, extensions=extensions,
                                  max_files=args.max_files)

    output = report(result, fmt=args.output)

    if args.output_file:
        with open(args.output_file, "w") as f:
            f.write(output)
        print(f"\n  Report saved to: {args.output_file}")
    else:
        print(output)


def cmd_threat_model(args):
    """Handle the 'threat-model' subcommand."""
    client = LLMClient(model=args.model)

    # Read from file or use argument directly
    if os.path.isfile(args.description):
        with open(args.description) as f:
            description = f.read()
        print(f"\n  Generating threat model from: {args.description}")
    else:
        description = args.description
        print(f"\n  Generating threat model...")

    result = generate_threat_model(description, client)
    output = report(result, fmt=args.output)

    if args.output_file:
        with open(args.output_file, "w") as f:
            f.write(output)
        print(f"\n  Report saved to: {args.output_file}")
    else:
        print(output)


def main():
    parser = argparse.ArgumentParser(
        prog="ai-sec-review",
        description="AI-augmented security code review and threat modeling tool.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ai-sec-review scan ./src
  ai-sec-review scan app.py --output json
  ai-sec-review scan ./api --ext .py,.js --output markdown --output-file report.md
  ai-sec-review threat-model "E-commerce app with React frontend, Node.js API, PostgreSQL"
  ai-sec-review threat-model architecture.md --output json
        """,
    )

    parser.add_argument("--model", "-m", default=None,
                        help="Model name (default: from ANTHROPIC_MODEL env)")

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # --- scan ---
    scan = subparsers.add_parser("scan", help="Security review code files or directories")
    scan.add_argument("path", help="File or directory to review")
    scan.add_argument("--output", "-o", choices=["terminal", "json", "markdown"],
                      default="terminal", help="Output format (default: terminal)")
    scan.add_argument("--output-file", "-f", default=None,
                      help="Save output to file instead of stdout")
    scan.add_argument("--ext", "-e", default=None,
                      help="Filter file extensions (comma-separated, e.g. '.py,.js')")
    scan.add_argument("--max-files", "-n", type=int, default=20,
                      help="Maximum files to review (default: 20)")
    scan.set_defaults(func=cmd_scan)

    # --- threat-model ---
    tm = subparsers.add_parser("threat-model", help="Generate STRIDE threat model from description")
    tm.add_argument("description", help="System description text or path to architecture document")
    tm.add_argument("--output", "-o", choices=["terminal", "json", "markdown"],
                    default="terminal", help="Output format (default: terminal)")
    tm.add_argument("--output-file", "-f", default=None,
                    help="Save output to file instead of stdout")
    tm.set_defaults(func=cmd_threat_model)

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()
