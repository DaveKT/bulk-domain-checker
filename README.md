# Bulk Domain Checker

A command-line tool that queries DNS records and WHOIS data for one or more domains and produces a clean, consolidated report.

## Features

- **DNS lookups** — SOA, A, AAAA, NS, MX, and TXT records via `dig`
- **WHOIS summary** — Extracts registrant, creation date, expiration date, and registrar
- **Multiple output formats** — Markdown, JSON, CSV, or plain text
- **Parallel lookups** — Domains and record types are queried concurrently
- **Timeouts** — All queries time out after 15 seconds to prevent hanging
- **Input validation** — Domain names are validated before any lookups run
- **File input** — Read domains from a file, one per line

## Requirements

- Python 3.7+
- `dig` (part of [bind-utils](https://www.isc.org/bind/) / `dnsutils`)
- `whois`

On macOS, both are available by default. On Debian/Ubuntu:

```
sudo apt install dnsutils whois
```

## Usage

```
./bulkdomainchecker.py [options] domain1 [domain2 ...]
```

Results are printed to stdout by default. Progress messages go to stderr.

### Options

| Flag | Description |
|------|-------------|
| `-h, --help` | Show help message and exit |
| `-f, --file FILE` | Read domains from a file (one per line, `#` comments supported) |
| `-o, --output FILE` | Write results to a file instead of stdout |
| `--format {markdown,json,csv,text}` | Output format (default: markdown) |

### Examples

Check a single domain:

```
./bulkdomainchecker.py example.com
```

Check multiple domains and save as JSON:

```
./bulkdomainchecker.py --format json -o report.json example.com example.org
```

Read domains from a file:

```
./bulkdomainchecker.py -f domains.txt
```

Combine file and command-line domains, output as CSV:

```
./bulkdomainchecker.py -f domains.txt example.com --format csv -o results.csv
```

Pipe to another tool:

```
./bulkdomainchecker.py --format text example.com | less
```

### Domain file format

One domain per line. Blank lines and lines starting with `#` are ignored:

```
# Production sites
example.com
example.org

# Staging
staging.example.com
```

## Sample Output

```
$ ./bulkdomainchecker.py --format text example.com
Domain Checker Report — 2026-02-15 19:00:00 UTC

==================================================
  example.com
==================================================

  DNS Records:
    SOA     ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400
    A       93.184.216.34
    AAAA    2606:2800:220:1:248:1893:25c8:1946
    NS      a.iana-servers.net., b.iana-servers.net.
    MX      0 .
    TXT     "v=spf1 -all"

  WHOIS:
    Registrant         IANA
    Creation Date      1992-01-01
    Expiration Date    2025-08-13
    Registrar          RESERVED-Internet Assigned Numbers Authority
```

## License

MIT
