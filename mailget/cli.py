"""Command-line interface for the Email Exposure Audit Tool."""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from multiprocessing import cpu_count
from pathlib import Path
from typing import List, Optional

from tqdm import tqdm

from .audit import audit_domain
from .config import AuditConfig
from .models import DomainResult
from .output import result_to_csv_row, result_to_dict

logger = logging.getLogger(__name__)

_DEFAULT_WORKERS = max(1, cpu_count() - 1)


def _configure_logging(verbose: bool, debug: bool) -> None:
    level = logging.DEBUG if debug else (logging.INFO if verbose else logging.WARNING)
    logging.basicConfig(
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        level=level,
        stream=sys.stderr,
    )


def _worker(domain: str, config: AuditConfig) -> DomainResult:
    return audit_domain(domain, config)


def run_single(domain: str, config: AuditConfig, as_json: bool, verbose: bool) -> int:
    print(f"Auditing: {domain}", file=sys.stderr)
    result = audit_domain(domain, config)

    if as_json:
        print(json.dumps(result_to_dict(result), indent=2))
        return 0

    print(f"\nDomain:          {result.domain}")
    print(f"External emails: {len(result.emails)}")
    print(f"Top source:      {result.top_source}")
    print(f"Elapsed:         {result.elapsed_seconds:.1f}s")
    if result.emails:
        print("Found:")
        for email in result.emails:
            print(f"  {email}")
    else:
        print("No external emails found.")

    if verbose and result.sources:
        print("\nPer-source breakdown:")
        for src, emails in result.sources.items():
            if emails:
                print(f"  {src}: {', '.join(emails)}")

    return 0


def run_batch(
    input_file: str,
    output_file: str,
    config: AuditConfig,
    verbose: bool,
) -> int:
    input_path = Path(input_file)
    if not input_path.exists():
        print(f"Error: input file not found: {input_file}", file=sys.stderr)
        return 1

    lines = input_path.read_text(encoding="utf-8").splitlines()
    domains: List[str] = [ln.strip() for ln in lines if ln.strip()]
    if not domains:
        print("Error: no domains found in input file", file=sys.stderr)
        return 1

    workers = config.workers
    total = len(domains)
    total_emails = 0
    domains_with_emails = 0

    print(
        f"Processing {total} domains with {workers} workers "
        f"(of {cpu_count()} CPU cores) …",
        file=sys.stderr,
    )
    print(f"Results → {output_file}", file=sys.stderr)

    with open(output_file, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["domain", "external_emails", "top_source_method"])
        fh.flush()

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(_worker, domain, config): domain
                for domain in domains
            }
            with tqdm(
                total=total, desc="Auditing", unit="domain", file=sys.stderr
            ) as pbar:
                for future in as_completed(futures):
                    domain = futures[future]
                    try:
                        result: DomainResult = future.result()
                    except Exception as exc:
                        logger.error("Unhandled error for %s: %s", domain, exc)
                        result = DomainResult(domain=domain, error=str(exc))

                    writer.writerow(result_to_csv_row(result))
                    fh.flush()

                    if result.emails:
                        total_emails += len(result.emails)
                        domains_with_emails += 1

                    if verbose:
                        icon = "✓" if result.success else "✗"
                        tqdm.write(
                            f"{icon} {domain}: {len(result.emails)} emails "
                            f"[{result.top_source}] {result.elapsed_seconds:.1f}s"
                        )
                    pbar.update(1)

    print(
        f"\nDone. {total_emails} emails across "
        f"{domains_with_emails}/{total} domains → {output_file}",
        file=sys.stderr,
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailget",
        description="Email Exposure Audit Tool — discover publicly exposed emails for domains",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  mailget example.com
  mailget example.com --verbose --json
  mailget --input-file domains.txt --output results.csv
  mailget --input-file domains.txt --workers 10 --verbose
  mailget --input-file domains.txt --max-pages 30 --rate-limit 0.3
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("domain", nargs="?", help="Single domain to audit")
    group.add_argument(
        "--input-file", "-i", metavar="FILE", help="Domain list, one per line"
    )

    parser.add_argument(
        "--output", "-o",
        default="email_audit_results.csv",
        metavar="FILE",
        help="Output CSV path (default: email_audit_results.csv)",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument(
        "--json", dest="as_json", action="store_true",
        help="JSON output (single domain only)",
    )
    parser.add_argument(
        "--workers", "-w",
        type=int, default=_DEFAULT_WORKERS, metavar="N",
        help=f"Parallel workers (default: {_DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--timeout", type=float, default=8.0, metavar="SECS",
        help="HTTP request timeout in seconds (default: 8)",
    )
    parser.add_argument(
        "--rate-limit", type=float, default=0.5, metavar="SECS",
        help="Minimum seconds between HTTP requests per domain (default: 0.5)",
    )
    parser.add_argument(
        "--max-pages", type=int, default=20, metavar="N",
        help="Max pages to crawl per domain (default: 20)",
    )
    parser.add_argument(
        "--no-verify-ssl", action="store_true",
        help="Disable SSL certificate verification",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose, args.debug)

    config = AuditConfig(
        workers=args.workers,
        http_timeout=args.timeout,
        rate_limit_seconds=args.rate_limit,
        crawl_max_pages=args.max_pages,
        verify_ssl=not args.no_verify_ssl,
    )

    try:
        if args.domain:
            return run_single(args.domain, config, args.as_json, args.verbose)
        return run_batch(args.input_file, args.output, config, args.verbose)
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
