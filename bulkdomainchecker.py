#!/usr/bin/env python3

import argparse
import csv
import io
import json
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

RECORD_TYPES = ["SOA", "A", "AAAA", "NS", "MX", "TXT"]

DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

WHOIS_FIELDS = {
    "Registrant": re.compile(
        r"(?:Registrant Organization|Registrant Name|Registrant|org-name):\s*(.+)",
        re.IGNORECASE,
    ),
    "Creation Date": re.compile(
        r"(?:Creation Date|Created Date|Registration Time|created):\s*(.+)",
        re.IGNORECASE,
    ),
    "Expiration Date": re.compile(
        r"(?:Registry Expiry Date|Expiration Date|Registrar Registration Expiration Date|paid-till):\s*(.+)",
        re.IGNORECASE,
    ),
    "Registrar": re.compile(
        r"(?:Registrar(?! )|Sponsoring Registrar):\s*(.+)",
        re.IGNORECASE,
    ),
}

TIMEOUT = 15


def check_dependencies():
    missing = []
    for cmd in ("dig", "whois"):
        if shutil.which(cmd) is None:
            missing.append(cmd)
    if missing:
        print(f"Error: required commands not found: {', '.join(missing)}", file=sys.stderr)
        print("Please install them before running this script.", file=sys.stderr)
        sys.exit(1)


def validate_domain(domain):
    return DOMAIN_RE.match(domain) is not None


def dig(domain, record_type):
    try:
        result = subprocess.run(
            ["dig", "+short", domain, record_type],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        output = result.stdout.strip()
        return output if output else "No records found"
    except subprocess.TimeoutExpired:
        return "Timed out"


def whois_lookup(domain):
    try:
        result = subprocess.run(
            ["whois", domain],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return {"error": "WHOIS lookup timed out."}

    output = result.stdout

    if result.returncode != 0 or not output.strip():
        return {"error": "WHOIS lookup failed for this domain."}

    no_match_patterns = [
        "No match for",
        "NOT FOUND",
        "No Data Found",
        "No entries found",
        "This TLD has no WHOIS server",
        "No whois server is known for this kind of object",
    ]
    for pattern in no_match_patterns:
        if pattern.lower() in output.lower():
            return {"error": "WHOIS data not available for this TLD."}

    parsed = {}
    for label, regex in WHOIS_FIELDS.items():
        match = regex.search(output)
        parsed[label] = match.group(1).strip() if match else "N/A"

    if all(v == "N/A" for v in parsed.values()):
        return {"error": "WHOIS data not available for this TLD."}

    return parsed


def lookup_domain(domain):
    records = {}
    with ThreadPoolExecutor(max_workers=len(RECORD_TYPES) + 1) as pool:
        dig_futures = {
            pool.submit(dig, domain, rt): rt for rt in RECORD_TYPES
        }
        whois_future = pool.submit(whois_lookup, domain)

        for future in as_completed(dig_futures):
            rt = dig_futures[future]
            records[rt] = future.result()

        whois_data = whois_future.result()

    return {"dns": records, "whois": whois_data}


def run_all(domains):
    results = {}
    with ThreadPoolExecutor(max_workers=min(len(domains), 8)) as pool:
        future_map = {pool.submit(lookup_domain, d): d for d in domains}
        for future in as_completed(future_map):
            domain = future_map[future]
            print(f"Completed: {domain}", file=sys.stderr)
            results[domain] = future.result()
    # preserve input order
    return {d: results[d] for d in domains}


# --- formatters ---

def format_markdown(results, timestamp):
    lines = [f"# Domain Checker Report\n\n**Generated:** {timestamp}\n\n"]

    if len(results) > 1:
        lines.append("## Contents\n\n")
        for domain in results:
            anchor = domain.replace(".", "").lower()
            lines.append(f"- [{domain}](#{anchor})\n")
        lines.append("\n")

    for domain, data in results.items():
        anchor = domain.replace(".", "").lower()
        lines.append(f"## [{domain}](#{anchor})\n\n")

        lines.append("### DNS Records\n\n")
        lines.append("| Type | Value |\n|------|-------|\n")
        for rt in RECORD_TYPES:
            value = data["dns"][rt].replace("\n", ", ")
            value = value.replace("|", "\\|").replace("`", "\\`")
            lines.append(f"| {rt} | `{value}` |\n")
        lines.append("\n")

        lines.append("### WHOIS\n\n")
        whois = data["whois"]
        if "error" in whois:
            lines.append(f"_{whois['error']}_\n\n")
        else:
            for label, value in whois.items():
                lines.append(f"- **{label}:** {value}\n")
            lines.append("\n")

        lines.append("---\n\n")

    return "".join(lines)


def format_json(results, timestamp):
    structured = {}
    for domain, data in results.items():
        dns = {rt: data["dns"][rt].split("\n") for rt in RECORD_TYPES}
        structured[domain] = {"dns": dns, "whois": data["whois"]}
    output = {"generated": timestamp, "domains": structured}
    return json.dumps(output, indent=2) + "\n"


def format_csv(results, timestamp):
    buf = io.StringIO()
    writer = csv.writer(buf)
    header = ["Domain"] + RECORD_TYPES + [
        "Registrant", "Created", "Expires", "Registrar",
    ]
    writer.writerow(header)

    for domain, data in results.items():
        row = [domain]
        for rt in RECORD_TYPES:
            row.append(data["dns"][rt].replace("\n", "; "))
        whois = data["whois"]
        if "error" in whois:
            row.extend([""] * 4)
        else:
            row.extend([
                whois.get("Registrant", ""),
                whois.get("Creation Date", ""),
                whois.get("Expiration Date", ""),
                whois.get("Registrar", ""),
            ])
        writer.writerow(row)

    return buf.getvalue()


def format_text(results, timestamp):
    lines = [f"Domain Checker Report — {timestamp}\n\n"]

    for domain, data in results.items():
        lines.append(f"{'=' * 50}\n  {domain}\n{'=' * 50}\n\n")

        lines.append("  DNS Records:\n")
        for rt in RECORD_TYPES:
            value = data["dns"][rt].replace("\n", ", ")
            lines.append(f"    {rt:6s}  {value}\n")

        lines.append("\n  WHOIS:\n")
        whois = data["whois"]
        if "error" in whois:
            lines.append(f"    {whois['error']}\n")
        else:
            for label, value in whois.items():
                lines.append(f"    {label:17s}  {value}\n")
        lines.append("\n")

    return "".join(lines)


FORMATTERS = {
    "markdown": format_markdown,
    "json": format_json,
    "csv": format_csv,
    "text": format_text,
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Bulk DNS and WHOIS checker for multiple domains.",
        epilog="""\
examples:
  %(prog)s example.com example.org
      Check two domains and print results to stdout

  %(prog)s -f domains.txt
      Read domains from a file (one per line, lines starting with # are ignored)

  %(prog)s --format json -o report.json example.com
      Output results as JSON to report.json

  %(prog)s -f domains.txt example.com --format csv -o results.csv
      Combine file and CLI domains, output as CSV to a file

features:
  DNS records    Queries SOA, A, AAAA, NS, MX, and TXT records via dig
  WHOIS summary  Extracts registrant, creation/expiration dates, and registrar
  Parallel       Lookups run concurrently for faster results
  Timeouts       All queries time out after 15 seconds to avoid hanging
  Validation     Domain names are validated before any lookups are performed
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "domains", nargs="*",
        help="One or more domain names to check (can be combined with --file).",
    )
    parser.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="Read domains from a file, one per line. "
             "Blank lines and lines starting with # are ignored.",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="Write results to a file instead of stdout.",
    )
    parser.add_argument(
        "--format",
        choices=FORMATTERS.keys(),
        default="markdown",
        help="Output format: markdown (.md), json (.json), csv (.csv), "
             "or text (.txt). Default: markdown.",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    check_dependencies()

    domains = list(args.domains)
    if args.file:
        try:
            with open(args.file) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        domains.append(line)
        except FileNotFoundError:
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            sys.exit(1)

    domains = list(dict.fromkeys(domains))

    if not domains:
        print("Error: no domains provided.", file=sys.stderr)
        sys.exit(1)

    invalid = [d for d in domains if not validate_domain(d)]
    if invalid:
        print(f"Error: invalid domain names: {', '.join(invalid)}", file=sys.stderr)
        sys.exit(1)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    print(f"Checking {len(domains)} domain(s)...", file=sys.stderr)
    results = run_all(domains)

    formatter = FORMATTERS[args.format]
    content = formatter(results, timestamp)

    if args.output:
        with open(args.output, "w") as f:
            f.write(content)
        print(f"Results written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(content)


if __name__ == "__main__":
    main()
