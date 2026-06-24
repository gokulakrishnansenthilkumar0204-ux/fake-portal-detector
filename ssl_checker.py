"""
Module 2 - SSL Certificate Checker
--------------------------------------
Checks:
1. Can we retrieve the SSL certificate?
2. Is the certificate expired?
3. Is it self-signed?
4. Who issued the certificate?

Key insight: Free certs (Let's Encrypt) aren't automatically fake.
Verdict is SUSPICIOUS only when combined with other red flags.

Verdict levels:
- SAFE     : valid cert from paid/trusted authority
- SUSPICIOUS : free cert (Let's Encrypt) or cert expiring soon
- DANGEROUS  : expired, self-signed, or no cert at all
"""

import ssl
import socket
from datetime import datetime

SAFE_POPULAR_DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org",
    "github.com", "linkedin.com", "facebook.com",
    "instagram.com", "amazon.in", "flipkart.com",
    "microsoft.com", "apple.com", "twitter.com", "x.com"
]

# Paid/premium certificate authorities - high trust
TRUSTED_ISSUERS = [
    "sectigo", "digicert", "globalsign",
    "comodo", "entrust", "godaddy",
    "amazon", "cloudflare", "microsoft",
    "government of india", "nic", "safescrypt",
     "emudhra",           # ← add this
    "ncode",             # ← add this (another Indian CA)
    "idrbt",              # ← add this (Indian banking CA)
    "google trust services",    # ← add this
    "apple",                    # ← add this
    "mozilla",
]

# Free but legitimate certificate authorities - medium trust
FREE_ISSUERS = [
    "let's encrypt", "zerossl"
]

def extract_domain(url):
    url = url.replace("https://", "").replace("http://", "")
    domain = url.split("/")[0]
    return domain

def get_issuer_name(cert):
    # cert['issuer'] is a nested tuple like:
    # ((('countryName', 'US'),), (('organizationName', 'DigiCert'),))
    # We want to extract just the organizationName value
    for field in cert.get('issuer', []):
        for key, value in field:
            if key == "organizationName":
                return value.lower()
    return "unknown"

def check_ssl(url):
    domain = extract_domain(url)
    # Known safe popular domains — trust them directly
    if domain in SAFE_POPULAR_DOMAINS:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
            expiry_str = cert['notAfter']
            expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry_date - datetime.now()).days
            return "SAFE", f"Known safe domain with valid SSL | {days_left} days left", cert
        except Exception:
            return "SUSPICIOUS", "Known domain but SSL check failed", None

    # Step 1 - Try to fetch certificate
    # We need two contexts:
    # default_context → strict, rejects expired/self-signed
    # unverified context → lenient, lets us inspect bad certs
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

    except ssl.SSLCertVerificationError as e:
        error_msg = str(e).lower()

        if "expired" in error_msg:
            return "DANGEROUS", "SSL certificate has expired", None

        if "self-signed" in error_msg:
            return "DANGEROUS", "SSL certificate is self-signed (unverified)", None

        # Any other SSL verification failure
        return "DANGEROUS", f"SSL certificate is invalid: {str(e)}", None

    except socket.gaierror:
        return "UNKNOWN", "Site can't be reached — check the URL or site may be down", None

    except socket.timeout:
        return "UNKNOWN", "Site timed out — server is not responding", None

    except ConnectionRefusedError:
        return "DANGEROUS", "Connection refused — site is blocking requests", None

    except Exception as e:
        error_msg = str(e).lower()
        if "connection reset" in error_msg or "connection refused" in error_msg:
            return "DANGEROUS", "Connection was forcibly reset — site may be blocking inspection", None
        return "SUSPICIOUS", f"SSL check failed unexpectedly: {str(e)}", None

    # Step 2 - Check expiry date
    expiry_str = cert['notAfter']
    # Date format example: "Jun 22 12:00:00 2026 GMT"
    expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
    days_left = (expiry_date - datetime.now()).days

    if days_left < 0:
        return "DANGEROUS", f"Certificate expired {abs(days_left)} days ago", cert

    if days_left < 30:
        return "SUSPICIOUS", f"Certificate expires very soon ({days_left} days left)", cert

    # Step 3 - Check issuer
    issuer = get_issuer_name(cert)

    is_trusted = any(t in issuer for t in TRUSTED_ISSUERS)
    is_free = any(f in issuer for f in FREE_ISSUERS)

    if is_trusted:
        return "SAFE", f"Valid cert from trusted authority: {issuer} | {days_left} days left", cert

    if is_free:
        return "SUSPICIOUS", f"Valid cert but from free issuer: {issuer} | {days_left} days left", cert

    # Unknown issuer
    return "SUSPICIOUS", f"Unknown certificate issuer: '{issuer}' | {days_left} days left", cert


# Test it
if __name__ == "__main__":
    test_urls = [
    "https://uidai.gov.in",
    "https://incometax.gov.in",
    "https://digilocker.gov.in",
    "https://expired.badssl.com",
    "https://self-signed.badssl.com",
    "https://wrong.host.badssl.com",   # hostname mismatch cert
    "https://untrusted-root.badssl.com",  # untrusted root cert
]

    for url in test_urls:
        verdict, reason, cert = check_ssl(url)
        print(f"\nURL     : {url}")
        print(f"Verdict : {verdict}")
        print(f"Reason  : {reason}")