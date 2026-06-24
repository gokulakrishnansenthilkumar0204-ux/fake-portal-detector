"""
Fake Government Portal Detector — Main Analyzer
-------------------------------------------------
Combines all 4 detection modules:
1. Domain Similarity Check
2. SSL Certificate Check
3. Visual Structure Check
4. Form Destination Check

Final verdict = worst result across all modules
SAFE < SUSPICIOUS < UNKNOWN < DANGEROUS
"""
import os
from domain_checker import check_domain
from ssl_checker import check_ssl
from visual_checker import check_visual
from form_checker import check_forms

# Verdict priority — higher number = worse
VERDICT_PRIORITY = {
    "SAFE": 0,
    "SUSPICIOUS": 1,
    "UNKNOWN": 2,
    "DANGEROUS": 3
}

def get_worst_verdict(verdicts):
    """
    Takes a list of verdicts and returns the worst one.
    Example: ["SAFE", "SUSPICIOUS", "DANGEROUS"] → "DANGEROUS"
    """
    return max(verdicts, key=lambda v: VERDICT_PRIORITY.get(v, 0))

def analyze(url):
    """
    Runs all 4 modules on the given URL.
    Returns a complete report dictionary.
    """
    print(f"\n{'='*55}")
    print(f"  Analyzing: {url}")
    print(f"{'='*55}")

    report = {
        "url": url,
        "modules": {}
    }

    # Module 1 — Domain Check
    print("\n[1/4] Running Domain Similarity Check...")
    try:
        verdict, reason, match = check_domain(url)
    except Exception as e:
        verdict, reason, match = "UNKNOWN", f"Domain check failed: {e}", None
    
    report["modules"]["domain"] = {
        "verdict": verdict,
        "reason": reason
    }
    print(f"      Verdict : {verdict}")
    print(f"      Reason  : {reason}")

    # Module 2 — SSL Check
    print("\n[2/4] Running SSL Certificate Check...")
    try:
        verdict, reason, cert = check_ssl(url)
    except Exception as e:
        verdict, reason = "UNKNOWN", f"SSL check failed: {e}"
    
    report["modules"]["ssl"] = {
        "verdict": verdict,
        "reason": reason
    }
    print(f"      Verdict : {verdict}")
    print(f"      Reason  : {reason}")

    # Module 3 — Visual Check
    print("\n[3/4] Running Visual Structure Check...")
    try:
        verdict, reason, match = check_visual(url)
    except Exception as e:
        verdict, reason = "UNKNOWN", f"Visual check failed: {e}"
    
    report["modules"]["visual"] = {
        "verdict": verdict,
        "reason": reason
    }
    print(f"      Verdict : {verdict}")
    print(f"      Reason  : {reason}")

    # Module 4 — Form Check
    print("\n[4/4] Running Form Destination Check...")
    try:
        verdict, reason, forms = check_forms(url)
    except Exception as e:
        verdict, reason = "UNKNOWN", f"Form check failed: {e}"
    
    report["modules"]["form"] = {
        "verdict": verdict,
        "reason": reason
    }
    print(f"      Verdict : {verdict}")
    print(f"      Reason  : {reason}")

    # Calculate final verdict
    all_verdicts = [m["verdict"] for m in report["modules"].values()]
    final_verdict = get_worst_verdict(all_verdicts)
    report["final_verdict"] = final_verdict

    # Print final result
    print(f"\n{'='*55}")
    print(f"  FINAL VERDICT : {final_verdict}")
    print(f"{'='*55}")

    # Show which modules triggered
    print("\n  Module Summary:")
    for module_name, result in report["modules"].items():
        emoji = "✅" if result["verdict"] == "SAFE" else "⚠️" if result["verdict"] == "SUSPICIOUS" else "❓" if result["verdict"] == "UNKNOWN" else "🚨"
        print(f"  {emoji} {module_name.upper():<10} → {result['verdict']}")

    return report


# Test it
if __name__ == "__main__":
    test_urls = [
        "https://uidai.gov.in",       # real govt site
        "https://digilocker.gov.in",  # real govt site
        "https://google.com", 
        f"file://{os.path.abspath('fake_uidai.html')}",        # unrelated safe site
    ]

    for url in test_urls:
        report = analyze(url)
        print("\n")