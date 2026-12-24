import http.client
import ssl
import urllib.parse

# Simulated domain to check for exposed staging environments
# AI attackers use automated subdomain enumeration to find these weak entry points.
TARGET_DOMAIN = "example.com"

COMMON_STAGING_PREFIXES = [
    "staging",
    "test",
    "dev",
    "beta",
    "uat",
    "preview",
    "internal"
]

def check_subdomain(prefix):
    subdomain = f"{prefix}.{TARGET_DOMAIN}"
    context = ssl._create_unverified_context()
    
    # Try HTTPS first, then HTTP
    for proto in ["https", "http"]:
        url = f"{proto}://{subdomain}"
        try:
            parsed = urllib.parse.urlparse(url)
            conn = http.client.HTTPSConnection(parsed.netloc, timeout=3) if proto == "https" else http.client.HTTPConnection(parsed.netloc, timeout=3)
            conn.request("HEAD", "/")
            response = conn.getresponse()
            
            if response.status < 400:
                print(f"[!] EXPOSED STAGING FOUND: {url} (Status: {response.status})")
                print(f"    -> AI attackers target this unsecured environment for reconnaissance.")
                return True
        except Exception:
            # Connection failed or domain does not exist
            pass
    return False

def main():
    print(f"[*] Scanning {TARGET_DOMAIN} for exposed staging subdomains...")
    print(f"[*] Note: Always protect test environments with IP whitelist, HTTP Basic Auth, or VPN.\n")
    
    found_count = 0
    for prefix in COMMON_STAGING_PREFIXES:
        if check_subdomain(prefix):
            found_count += 1
            
    print(f"\n[*] Scan complete. Found {found_count} exposed staging endpoint(s).")

if __name__ == "__main__":
    main()