import re
import time
import json
import csv
import argparse
import socket
import dns.resolver
import requests
import urllib.robotparser as robotparser
from urllib.parse import urljoin, urlparse
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from multiprocessing import cpu_count
from tqdm import tqdm

USER_AGENT = "EmailExposureAudit/1.0 (+security-research; contact=security@example.com)"
HTTP_TIMEOUT = 8
CRAWL_MAX_PAGES = 20
CRAWL_MAX_DEPTH = 2
RATE_LIMIT_SECONDS = 0.5

# Calculate default workers: all CPUs minus 1, minimum 1
DEFAULT_WORKERS = max(1, cpu_count() - 1)

EMAIL_REGEX = re.compile(
    r"(?:mailto:)?([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})"
)

DEOFUSCATE_PATTERNS = [
    (re.compile(r"\s*\[\s*at\s*\]\s*", re.I), "@"),
    (re.compile(r"\s+at\s+", re.I), "@"),
    (re.compile(r"\s*\(\s*at\s*\)\s*", re.I), "@"),
    (re.compile(r"\s*\[\s*dot\s*\]\s*", re.I), "."),
    (re.compile(r"\s+dot\s+", re.I), "."),
    (re.compile(r"\s*\(\s*dot\s*\)\s*", re.I), "."),
]

def rate_limit():
    time.sleep(RATE_LIMIT_SECONDS)

def normalize_email(s: str) -> str:
    x = s.strip()
    for pat, rep in DEOFUSCATE_PATTERNS:
        x = pat.sub(rep, x)
    if x.lower().startswith("mailto:"):
        x = x[7:]
    # Remove backslashes
    x = x.replace("\\", "")
    return x.strip("<> ,;")

def should_exclude_email(email: str) -> bool:
    """Check if email should be excluded based on keywords."""
    email_lower = email.lower()
    return "abuse" in email_lower or "hosting" in email_lower or "hostmaster" in email_lower or "security@example" in email_lower

def unique_emails(items):
    out = []
    seen = set()
    for e in items:
        e2 = e.lower()
        if e2 not in seen and not should_exclude_email(e) and "@" in e and not e.endswith("@"):
            seen.add(e2)
            out.append(e)
    return out

def same_site(url, root_netloc):
    try:
        return urlparse(url).netloc.endswith(root_netloc)
    except Exception:
        return False

def fetch(url, allow_redirects=True):
    rate_limit()
    return requests.get(
        url,
        headers={"User-Agent": USER_AGENT},
        timeout=HTTP_TIMEOUT,
        allow_redirects=allow_redirects,
        verify=True
    )

def read_robots_txt(base_url):
    rp = robotparser.RobotFileParser()
    robots_url = urljoin(base_url, "/robots.txt")
    try:
        r = fetch(robots_url)
        if r.status_code == 200:
            rp.parse(r.text.splitlines())
        else:
            rp = None
    except Exception:
        rp = None
    return rp

def extract_emails_from_text(text: str):
    raw = EMAIL_REGEX.findall(text or "")
    norm = [normalize_email(x) for x in raw]
    norm = [e for e in norm if "@" in e and not e.endswith("@") and not should_exclude_email(e)]
    return unique_emails(norm)

def dns_soa_email(domain):
    try:
        rate_limit()
        ans = dns.resolver.resolve(domain, "SOA")
        for r in ans:
            rname = str(r.rname).rstrip(".")
            email = rname.replace(".", "@", 1)
            if "@" in email and not should_exclude_email(email):
                return normalize_email(email)
    except Exception:
        return None
    return None

def dmarc_emails(domain):
    found = []
    try:
        rate_limit()
        ans = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        txts = ["".join(b.decode() if isinstance(b, bytes) else b for b in r.strings) for r in ans]
        joined = " ".join(txts)
        found.extend(re.findall(r"mailto:([^\s;,>]+)", joined, flags=re.I))
    except Exception:
        pass
    return unique_emails([normalize_email(e) for e in found])

def spf_emails(domain):
    found = []
    try:
        rate_limit()
        ans = dns.resolver.resolve(domain, "TXT")
        for r in ans:
            txt = "".join(b.decode() if isinstance(b, bytes) else b for b in r.strings)
            found.extend(extract_emails_from_text(txt))
    except Exception:
        pass
    return unique_emails(found)

def mx_hosts(domain):
    hosts = []
    try:
        rate_limit()
        ans = dns.resolver.resolve(domain, "MX")
        for r in ans:
            hosts.append(str(r.exchange).rstrip("."))
    except Exception:
        pass
    return hosts

def try_urls(domain):
    bases = [f"https://{domain}/", f"http://{domain}/"]
    for b in bases:
        try:
            r = fetch(b)
            if r.status_code < 400:
                return b
        except Exception:
            continue
    return None

def pull_security_txt(base_url):
    candidates = [
        urljoin(base_url, "/.well-known/security.txt"),
        urljoin(base_url, "/security.txt"),
    ]
    blob = ""
    for u in candidates:
        try:
            r = fetch(u)
            if r.status_code == 200 and len(r.text) >= 1:
                blob += "\n" + r.text
        except Exception:
            pass
    return extract_emails_from_text(blob)

def crawl_for_emails(base_url, root_netloc):
    emails = []
    visited = set()
    queue = [(base_url, 0)]
    rp = read_robots_txt(base_url)

    def allowed(u):
        if rp is None:
            return True
        try:
            return rp.can_fetch(USER_AGENT, u)
        except Exception:
            return True

    while queue and len(visited) < CRAWL_MAX_PAGES:
        url, depth = queue.pop(0)
        if url in visited or depth > CRAWL_MAX_DEPTH:
            continue
        visited.add(url)

        if not same_site(url, root_netloc):
            continue
        if not allowed(url):
            continue

        try:
            r = fetch(url)
            if r.status_code >= 400:
                continue
            emails.extend(extract_emails_from_text(r.text))

            for m in re.finditer(r'href=["\']([^"\']+)["\']', r.text, flags=re.I):
                href = m.group(1)
                if href.startswith("mailto:"):
                    emails.extend(extract_emails_from_text(href))
                    continue
                nxt = urljoin(url, href)
                if same_site(nxt, root_netloc) and nxt not in visited:
                    if any(x in nxt.lower() for x in ("/contact", "/about", "/team", "/staff")):
                        queue.insert(0, (nxt, depth + 1))
                    else:
                        queue.append((nxt, depth + 1))
        except Exception:
            continue
    return unique_emails(emails)

def sitemap_urls(base_url, root_netloc, limit=30):
    urls = []
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        sm = urljoin(base_url, path)
        try:
            r = fetch(sm)
            if r.status_code == 200 and ("<urlset" in r.text or "<sitemapindex" in r.text):
                for m in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", r.text, flags=re.I):
                    u = m.group(1).strip()
                    if same_site(u, root_netloc):
                        urls.append(u)
            if len(urls) >= limit:
                break
        except Exception:
            continue
    return urls[:limit]

def crawl_sitemap_for_emails(base_url, root_netloc):
    emails = []
    urls = sitemap_urls(base_url, root_netloc)
    for u in urls:
        try:
            r = fetch(u)
            if r.status_code == 200:
                emails.extend(extract_emails_from_text(r.text))
        except Exception:
            pass
    return unique_emails(emails)

def categorize_emails(emails, domain):
    same_domain = []
    external = []
    for e in unique_emails(emails):
        try:
            host = e.split("@", 1)[1].lower()
            if host.endswith(domain.lower()):
                same_domain.append(e)
            else:
                external.append(e)
        except Exception:
            external.append(e)
    return {
        "same_domain": unique_emails(same_domain),
        "external": unique_emails(external),
    }

def audit_domain(domain: str, show_progress: bool = True):
    if show_progress:
        print(f"Auditing domain: {domain}")
    
    sources = {
        "soa_rname": [],
        "dmarc": [],
        "spf": [],
        "security_txt": [],
        "web": [],
        "web_sitemap": [],
    }

    soa = dns_soa_email(domain)
    sources["soa_rname"] = [soa] if soa else []
    
    sources["dmarc"] = dmarc_emails(domain)
    sources["spf"] = spf_emails(domain)

    base = try_urls(domain)
    if base:
        root_netloc = urlparse(base).netloc
        sources["security_txt"] = pull_security_txt(base)
        sources["web"] = crawl_for_emails(base, root_netloc)
        sources["web_sitemap"] = crawl_sitemap_for_emails(base, root_netloc)

    all_emails = []
    for lst in sources.values():
        all_emails.extend(lst)
    all_emails = unique_emails([normalize_email(e) for e in all_emails])

    categorized = categorize_emails(all_emails, domain)
    external_emails = categorized["external"]
    
    # Find source with most emails
    source_counts = {name: len(emails) for name, emails in sources.items()}
    max_count = max(source_counts.values()) if source_counts else 0
    
    if max_count == 0:
        top_source = "none"
    else:
        top_sources = [name for name, count in source_counts.items() if count == max_count]
        top_source = sorted(top_sources)[0]  # First alphabetically if tie
    
    return external_emails, top_source

def audit_single_domain(domain: str, verbose: bool = False):
    try:
        external_emails, top_source = audit_domain(domain, show_progress=True)
        
        if verbose:
            print(f"\nResults for {domain}:")
            print(f"External emails found: {len(external_emails)}")
            print(f"Top source method: {top_source}")
            if external_emails:
                for email in external_emails:
                    print(f"  - {email}")
        
        return {
            'domain': domain,
            'emails': external_emails,
            'top_source': top_source
        }
    except Exception as e:
        print(f"Error auditing {domain}: {e}")
        return {
            'domain': domain,
            'emails': [],
            'top_source': 'error'
        }

def process_domain_worker(domain: str):
    """Worker function for parallel processing."""
    try:
        external_emails, top_source = audit_domain(domain, show_progress=False)
        return {
            'domain': domain,
            'emails': external_emails,
            'top_source': top_source
        }
    except Exception as e:
        return {
            'domain': domain,
            'emails': [],
            'top_source': 'error'
        }

def process_file(input_file: str, output_file: str, verbose: bool = False, workers: int = None):
    """Process domains from input file and save results to CSV with parallel execution."""
    input_path = Path(input_file)
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")
    
    with input_path.open('r', encoding='utf-8') as f:
        domains = [line.strip() for line in f if line.strip()]
    
    if not domains:
        raise ValueError("No domains found in input file")
    
    # Use default workers if not specified
    if workers is None:
        workers = DEFAULT_WORKERS
    
    total_domains = len(domains)
    total_emails_count = 0
    domains_with_emails_count = 0
    
    print(f"Processing {total_domains} domains with {workers} parallel workers...")
    print(f"(Using {workers} of {cpu_count()} available CPU cores)")
    print(f"Writing results in real-time to: {output_file}")
    
    # Open CSV file for writing immediately with headers
    with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(['domain', 'external_emails', 'top_source_method'])
        csvfile.flush()  # Ensure header is written immediately
        
        # Parallel processing with progress bar
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(process_domain_worker, domain): domain for domain in domains}
            
            with tqdm(total=total_domains, desc="Processing domains", unit="domain") as pbar:
                for future in as_completed(futures):
                    domain = futures[future]
                    try:
                        result = future.result()
                        
                        # Write result immediately to CSV
                        emails_str = ';'.join(result['emails']) if result['emails'] else ''
                        writer.writerow([result['domain'], emails_str, result['top_source']])
                        csvfile.flush()  # Force write to disk immediately
                        
                        # Update statistics
                        if result['emails']:
                            total_emails_count += len(result['emails'])
                            domains_with_emails_count += 1
                        
                        if verbose:
                            tqdm.write(f"✓ {domain}: {len(result['emails'])} emails found → written to CSV")
                    except Exception as e:
                        tqdm.write(f"✗ Error processing {domain}: {e}")
                        # Write error result to CSV
                        writer.writerow([domain, '', 'error'])
                        csvfile.flush()
                    
                    pbar.update(1)
    
    print(f"\n✓ Results saved to: {output_file}")
    print(f"Summary: {total_emails_count} emails found across {domains_with_emails_count}/{total_domains} domains")

def main():
    parser = argparse.ArgumentParser(
        description="Email Exposure Audit Tool - Discover publicly exposed email addresses for domains",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s example.com
  %(prog)s --input-file domains.txt --output results.csv
  %(prog)s --input-file domains.txt --output results.csv --verbose
  %(prog)s --input-file domains.txt --workers 8
        """
    )
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('domain', nargs='?', help='Single domain to audit')
    group.add_argument('--input-file', '-i', help='Text file with domains (one per line)')
    
    parser.add_argument('--output', '-o', default='email_audit_results.csv',
                       help='Output CSV file (default: email_audit_results.csv)')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Show detailed output')
    parser.add_argument('--json', action='store_true',
                       help='Output results in JSON format (single domain only)')
    parser.add_argument('--workers', '-w', type=int, default=None,
                       help=f'Number of parallel workers (default: {DEFAULT_WORKERS} = CPU cores - 1)')
    
    args = parser.parse_args()
    
    try:
        if args.domain:
            result = audit_single_domain(args.domain, args.verbose)
            
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"\nDomain: {result['domain']}")
                print(f"External emails: {len(result['emails'])}")
                print(f"Top source: {result['top_source']}")
                if result['emails']:
                    print("Found emails:")
                    for email in result['emails']:
                        print(f"  {email}")
                else:
                    print("No external emails found.")
        
        elif args.input_file:
            process_file(args.input_file, args.output, args.verbose, args.workers)
    
    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
    except Exception as e:
        print(f"Error: {e}")
        return 1
    
    return 0

if __name__ == "__main__":
    exit(main())