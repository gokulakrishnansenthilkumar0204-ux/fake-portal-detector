"""
Module 3 - Visual Structure Checker
--------------------------------------
How it works:
1. Takes a screenshot of the URL being checked using Selenium
2. Compares it with reference screenshots of real govt sites
3. Uses SSIM (Structural Similarity Index) to measure similarity
4. High similarity + different domain = clone attack

Verdict levels:
- SAFE     : low similarity or same domain as reference
- SUSPICIOUS : medium similarity with different domain
- DANGEROUS  : high similarity with different domain
"""

import os
import cv2
import numpy as np
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from skimage.metrics import structural_similarity as ssim
from PIL import Image

# Similarity thresholds
DANGEROUS_THRESHOLD  = 0.92   # must be 92%+ to be flagged dangerous
SUSPICIOUS_THRESHOLD = 0.85   # must be 85%+ to be flagged suspicious

# Folder where reference screenshots are stored
REFERENCES_FOLDER = "references"

def extract_domain(url):
    url = url.replace("https://", "").replace("http://", "")
    domain = url.split("/")[0]
    return domain

def take_screenshot(url, save_path):
    """
    Opens URL in headless Chrome and saves a screenshot.
    Headless means Chrome runs in background, no window appears.
    """
    options = Options()
    options.add_argument("--headless")          # no visible window
    options.add_argument("--window-size=1280,800")  # fixed size important for comparison
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")

    driver = webdriver.Chrome(options=options)

    try:
        driver.get(url)
        # Wait 2 seconds for page to fully load
        import time
        time.sleep(2)
        driver.save_screenshot(save_path)
        return True
    except Exception as e:
        print(f"Screenshot failed: {e}")
        return False
    finally:
        driver.quit()  # Always close browser even if error occurs

def load_and_prepare_image(path):
    """
    Loads image, converts to grayscale, resizes to standard size.
    Why grayscale? SSIM works on single channel.
    Why resize? Both images must be same dimensions to compare.
    """
    img = cv2.imread(path)
    img = cv2.resize(img, (1280, 800))    # standardize size
    img = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)  # convert to grayscale
    return img

def compare_screenshots(img1_path, img2_path):
    """
    Compares two screenshots using SSIM.
    Returns score between 0.0 and 1.0
    """
    img1 = load_and_prepare_image(img1_path)
    img2 = load_and_prepare_image(img2_path)
    score, _ = ssim(img1, img2, full=True)
    return score

def check_visual(url):
    domain = extract_domain(url)

    # Step 1 - Check if we have any reference screenshots
    if not os.path.exists(REFERENCES_FOLDER):
        return "SAFE", "No reference screenshots found, skipping visual check", None

    reference_files = os.listdir(REFERENCES_FOLDER)
    reference_files = [f for f in reference_files if f.endswith(".png")]

    if not reference_files:
        return "SAFE", "No reference screenshots found, skipping visual check", None

    # Step 2 - Take screenshot of the URL being checked
    temp_screenshot = "temp_check.png"
    success = take_screenshot(url, temp_screenshot)

    if not success:
        return "SUSPICIOUS", "Could not take screenshot of the site", None

    # Step 3 - Compare against every reference screenshot
    best_score = 0
    best_match = None

    for ref_file in reference_files:
        ref_path = os.path.join(REFERENCES_FOLDER, ref_file)
        score = compare_screenshots(temp_screenshot, ref_path)

        if score > best_score:
            best_score = score
            best_match = ref_file

    # Clean up temp screenshot
    os.remove(temp_screenshot)

    # Step 4 - Get domain of the best matching reference
    # Reference files are named like "uidai.gov.in.png"
    # So we remove .png to get the domain
    matched_domain = best_match.replace(".png", "")

    # Step 5 - Apply verdict logic
    similarity_percent = round(best_score * 100, 1)

    # Same domain as reference = it's the real site
    if domain == matched_domain:
        return "SAFE", f"Domain matches reference | Similarity: {similarity_percent}%", best_match

    # Different domain but looks very similar = clone
    if best_score >= DANGEROUS_THRESHOLD:
        return "DANGEROUS", f"Site looks {similarity_percent}% similar to {matched_domain} but domain is different — likely a clone!", best_match

    if best_score >= SUSPICIOUS_THRESHOLD:
        return "SUSPICIOUS", f"Site looks {similarity_percent}% similar to {matched_domain} but domain is different", best_match

    return "SAFE", f"Site doesn't visually match any known govt portal (best match: {similarity_percent}%)", best_match


# Test it
if __name__ == "__main__":
    # First we need to save reference screenshots
    # Run this once to build your reference database
    print("=== Saving Reference Screenshots ===")

    real_sites = [
    "https://github.com",
    "https://wikipedia.org",
    "https://uidai.gov.in",
    "https://digilocker.gov.in",
    "https://passportindia.gov.in",
    "https://epfindia.gov.in",    # ← add this
    "https://gst.gov.in",         # ← add this
]

    for site_url in real_sites:
        domain = extract_domain(site_url)
        ref_path = os.path.join(REFERENCES_FOLDER, f"{domain}.png")

        if not os.path.exists(ref_path):
            print(f"Saving reference for {domain}...")
            take_screenshot(site_url, ref_path)
            print(f"Saved: {ref_path}")
        else:
            print(f"Reference already exists: {ref_path}")

    print("\n=== Testing Visual Checker ===")

    test_urls = [
        "https://github.com",        # same as reference = SAFE
        "https://wikipedia.org",     # same as reference = SAFE
        "https://google.com",
        "https://uidai.gov.in",          # same as reference = SAFE
        "https://digilocker.gov.in",     # same as reference = SAFE
        f"file://{os.path.abspath('fake_uidai.html')}",       # completely different = SAFE
    ]

    for url in test_urls:
        verdict, reason, match = check_visual(url)
        print(f"\nURL     : {url}")
        print(f"Verdict : {verdict}")
        print(f"Reason  : {reason}")