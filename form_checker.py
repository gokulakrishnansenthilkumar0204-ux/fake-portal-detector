"""
Module 4 - Form Destination Checker
--------------------------------------
How it works:
1. Loads the page using Selenium
2. Finds all <form> tags on the page
3. Checks where each form sends data (action attribute)
4. If form sends data to a different domain → DANGEROUS

This catches the most dangerous attack:
A fake site that looks real but steals your login credentials
by sending form data to a criminal's server.

Verdict levels:
- SAFE     : all forms post to same domain
- SUSPICIOUS : forms have no action (hidden destination)
- DANGEROUS  : forms post to a completely different domain
"""
import os
import time
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from urllib.parse import urlparse

def extract_domain(url):
    url = url.replace("https://", "").replace("http://", "")
    domain = url.split("/")[0]
    return domain

def get_base_domain(url):
    """
    Extracts the base domain from any URL.
    
    Why do we need this separately from extract_domain?
    Because form action URLs look like full URLs:
    "https://uidai.gov.in/verify/submit"
    
    We need to extract just "uidai.gov.in" from that.
    urlparse handles this cleanly.
    
    Examples:
    "https://uidai.gov.in/verify" → "uidai.gov.in"
    "https://steal-data.ru/collect" → "steal-data.ru"
    "/verify" (relative URL) → "" (empty, same domain)
    """
    parsed = urlparse(url)
    return parsed.netloc  # netloc = network location = domain

def normalize_domain(domain):
    """
    Removes www. prefix before comparing domains.
    wikipedia.org == www.wikipedia.org → same site
    google.com    == www.google.com    → same site
    """
    if domain.startswith("www."):
        domain = domain[4:]  # remove first 4 characters "www."
    return domain

def check_forms(url):
    visited_domain = normalize_domain(extract_domain(url))
    
    # Step 1 - Load page with Selenium
    options = Options()
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    
    driver = webdriver.Chrome(options=options)
    
    try:
        driver.get(url)
        time.sleep(2)  # wait for page to load
        
        # Step 2 - Find all form tags
        # By.TAG_NAME tells Selenium to search by HTML tag name
        forms = driver.find_elements(By.TAG_NAME, "form")
        
        if not forms:
            return "SAFE", "No forms found on this page", []
        
        # Step 3 - Check each form's action attribute
        form_results = []
        overall_verdict = "SAFE"
        
        for i, form in enumerate(forms):
            action = form.get_attribute("action")  # where does form send data?
            method = form.get_attribute("method")  # POST or GET
            
            # Analyze the action URL
            if not action or action == "":
                # No action = form posts to current page (usually safe)
                # But could also mean destination is set by JavaScript
                status = "SUSPICIOUS"
                reason = "Form has no action attribute — destination unknown"
                
            else:
                action_domain = get_base_domain(action)
                
                if action_domain == "":
                    # Relative URL like "/submit" or "verify.php"
                    # This means same domain → safe
                    status = "SAFE"
                    reason = f"Form posts to same domain (relative URL: {action})"
                    
                elif normalize_domain(action_domain) == normalize_domain(visited_domain):
                    # Same domain after stripping www. → safe
                    status = "SAFE"
                    reason = f"Form posts to same domain: {action_domain}"

                else:
                    # Truly different domain → dangerous
                    status = "DANGEROUS"
                    reason = f"Form posts to DIFFERENT domain: {action_domain} (visited: {visited_domain})"
            
            form_results.append({
                "form_number": i + 1,
                "action": action,
                "method": method,
                "status": status,
                "reason": reason
            })
            
            # Overall verdict = worst individual verdict
            if status == "DANGEROUS":
                overall_verdict = "DANGEROUS"
            elif status == "SUSPICIOUS" and overall_verdict != "DANGEROUS":
                overall_verdict = "SUSPICIOUS"
        
        return overall_verdict, f"Checked {len(forms)} form(s) on page", form_results
    
    except Exception as e:
        # Extract just first line of error, not full stacktrace
        short_error = str(e).split('\n')[0]
        return "SUSPICIOUS", f"Could not analyze forms: {short_error}", []
    
    finally:
        driver.quit()


# Test it
if __name__ == "__main__":
    test_urls = [
    "https://github.com/login",      # real login - SAFE
    "https://wikipedia.org",         # no login form - SAFE
    "https://google.com",            # search form - SAFE
    "https://www.w3schools.com",     # posts to same domain - SAFE
    "https://accounts.google.com",   # google login - SAFE
    "https://login.yahoo.com",
    "http://www.hackertyper.net",
    f"file://{os.path.abspath('fake_site.html')}",   # fun site, check where forms go       # yahoo login - SAFE
]
    
    for url in test_urls:
        verdict, reason, forms = check_forms(url)
        print(f"\nURL     : {url}")
        print(f"Verdict : {verdict}")
        print(f"Reason  : {reason}")
        
        # Show details of each form found
        for form in forms:
            print(f"\n  Form {form['form_number']}:")
            print(f"    Action : {form['action']}")
            print(f"    Method : {form['method']}")
            print(f"    Status : {form['status']}")
            print(f"    Reason : {form['reason']}")

