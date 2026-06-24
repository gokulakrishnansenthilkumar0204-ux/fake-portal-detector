# Module 1 - Domain Similarity Checker
# Goal: Check if a visited domain looks similar to a real govt domain

"""
Module 1 - Domain Similarity Checker
--------------------------------------
Techniques used:
1. Exact match against known real govt domains
2. Whitelist check for popular safe domains  
3. Unicode normalization (catches Cyrillic lookalike attacks)
4. Levenshtein distance (catches typosquatting like uid4i)
5. Contains check (catches keyword stuffing like uidai-update-aadhaar)

Verdict levels:
- SAFE     : trusted domain or no similarity found
- SUSPICIOUS : looks similar, warn the user
- DANGEROUS  : very close match to real govt domain, likely fake
"""

import Levenshtein

REAL_GOV_DOMAINS = [
    # Identity & Aadhaar
    "uidai.gov.in",
    "resident.uidai.gov.in",
    
    # Tax
    "incometax.gov.in",
    "gst.gov.in",
    "tin.tin.nsdl.com",
    
    # Documents
    "digilocker.gov.in",
    "passportindia.gov.in",
    "pan.utiitsl.com",
    
    # Employment & Finance
    "epfindia.gov.in",
    "npscra.nsdl.co.in",
    
    # Travel & Transport
    "irctc.co.in",
    "driving.gov.in",
    "parivahan.gov.in",
    
    # Government Portals
    "india.gov.in",
    "mca.gov.in",
    "digitalindia.gov.in",
    "umang.gov.in",
    
    # Health
    "cowin.gov.in",
    "nhp.gov.in",
    
    # Education
    "nta.ac.in",
    "cbse.gov.in",
    "ugc.ac.in",
]

SAFE_POPULAR_DOMAINS = [
    "google.com", "youtube.com", "facebook.com",
    "instagram.com", "amazon.in", "flipkart.com",
    "wikipedia.org", "github.com", "stackoverflow.com",
    "linkedin.com", "twitter.com", "x.com",
    "whatsapp.com", "zoom.us", "microsoft.com",
    "apple.com", "razorpay.com", "paytm.com"
]

def normalize_domain(domain):
    # Convert unicode lookalike characters to ASCII
    # This catches Cyrillic 'а' pretending to be Latin 'a'
    import unicodedata
    return unicodedata.normalize('NFKD', domain).encode('ascii', 'ignore').decode('ascii')

def extract_domain(url):
    url = url.replace("https://", "").replace("http://", "")
    domain = url.split("/")[0]
    domain = normalize_domain(domain)
    return domain

def extract_main_part(domain):
    return domain.split(".")[0]

def check_domain(url):
    # Handle local file URLs
    if url.startswith("file://"):
        return "SUSPICIOUS", "Local file — not a real website", None
    visited = extract_domain(url)

    if visited in SAFE_POPULAR_DOMAINS:
        return "SAFE", f"{visited} is a known safe domain", None

    if visited in REAL_GOV_DOMAINS:
        return "SAFE", f"{visited} is a known real government domain", None

    # Contains check
    for real_domain in REAL_GOV_DOMAINS:
        real_main = extract_main_part(real_domain)
        if real_main in visited and visited != real_domain:
            return "SUSPICIOUS", f"{visited} contains govt keyword '{real_main}' but is not the real site", real_domain

    # Levenshtein distance check
    closest_match = None
    smallest_distance = float('inf')
    visited_main = extract_main_part(visited)

    for real_domain in REAL_GOV_DOMAINS:
        full_distance = Levenshtein.distance(visited, real_domain)
        real_main = extract_main_part(real_domain)
        main_distance = Levenshtein.distance(visited_main, real_main)
        distance = min(full_distance, main_distance)

        if distance < smallest_distance:
            smallest_distance = distance
            closest_match = real_domain

    if smallest_distance <= 3:
        return "DANGEROUS", f"{visited} looks very similar to {closest_match}", closest_match
    elif smallest_distance <= 7:
        return "SUSPICIOUS", f"{visited} is somewhat similar to {closest_match}", closest_match
    else:
        return "SAFE", f"{visited} doesn't resemble any govt domain", None


if __name__ == "__main__":
    test_urls = [
        "https://incometax.gov.in/home",
        "https://incometax-gov-india.com",
        "https://uidai-update-aadhaar.com",
        "https://google.com",
        "https://uid4i.gov.in",
        "uidаi.gov.in"
    ]

    for url in test_urls:
        verdict, reason, matched = check_domain(url)
        print(f"\nURL     : {url}")
        print(f"Verdict : {verdict}")
        print(f"Reason  : {reason}")