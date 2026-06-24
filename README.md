---

## 🔍 Detection Modules

### Module 1 — Domain Similarity Checker
- Unicode normalization (catches Cyrillic lookalike attacks)
- Levenshtein distance algorithm (catches typosquatting like `uid4i.gov.in`)
- Keyword contains check (catches `uidai-update-aadhaar.com`)
- Exact match against 20+ real Indian govt domains

### Module 2 — SSL Certificate Checker
- Verifies certificate validity and expiry
- Checks certificate issuer (trusted vs free vs unknown)
- Detects self-signed and expired certificates
- Distinguishes between unreachable and dangerous sites

### Module 3 — Visual Structure Checker
- Takes screenshot of visited site using Selenium
- Compares with reference screenshots of real govt sites
- Uses SSIM (Structural Similarity Index) via OpenCV
- Similarity > 92% with different domain = clone attack detected

### Module 4 — Form Destination Checker
- Loads page in headless Chrome via Selenium
- Extracts all HTML form tags and their action attributes
- Checks if form posts data to a different domain
- Catches credential theft (e.g. form posting to `steal-data.ru`)

---

## 🎯 Verdict System

| Verdict | Meaning |
| ✅ SAFE | Trusted domain, valid SSL, no suspicious behavior |
| ⚠️ SUSPICIOUS | Some red flags — proceed with caution |
| ❓ UNKNOWN | Site unreachable — cannot determine safety |
| 🚨 DANGEROUS | Confirmed fake — do not proceed |

---

## 🆚 How It Compares to Existing Tools

| Feature | Existing Antiviruses | This Tool |
| Catches known fake sites | ✅ | ✅ |
| Catches NEW fake sites | ❌ | ✅ |
| Visual layout comparison | ❌ | ✅ |
| Form destination check | ❌ | ✅ |
| India govt domain focus | ❌ | ✅ |
| Works before site is indexed | ❌ | ✅ |

---

## 🛠️ Tech Stack

| Component | Technology |
| Backend | Python 3.14, Flask |
| Domain Analysis | python-Levenshtein |
| SSL Analysis | Python ssl, socket |
| Visual Comparison | Selenium, OpenCV, scikit-image |
| Form Analysis | Selenium, BeautifulSoup |
| Frontend | HTML, CSS, JavaScript |
| Database | Reference screenshots (PNG) |

---

## 📁 Project Structure
fake-portal-detector/

├── domain_checker.py      # Module 1 - Domain similarity

├── ssl_checker.py         # Module 2 - SSL certificate

├── visual_checker.py      # Module 3 - Visual structure

├── form_checker.py        # Module 4 - Form destination

├── analyzer.py            # Combines all 4 modules

├── app.py                 # Flask web server

├── templates/

│   └── index.html         # Web UI

├── references/            # Reference screenshots of real govt sites

└── README.md

---

## ⚙️ Installation & Setup

**Step 1 — Clone the repository**
```bash
git clone https://github.com/yourusername/fake-portal-detector.git
cd fake-portal-detector
```

**Step 2 — Create virtual environment**
```bash
python3 -m venv venv
source venv/bin/activate        # Mac/Linux
venv\Scripts\activate           # Windows
```

**Step 3 — Install dependencies**
```bash
pip install python-Levenshtein requests flask selenium opencv-python scikit-image Pillow
```

**Step 4 — Save reference screenshots**
```bash
python visual_checker.py
```

**Step 5 — Run the web server**
```bash
python app.py
```

**Step 6 — Open in browser**
http://localhost:5000

---

## 🧪 Test Cases

| URL | Expected Verdict | Attack Type |
| `uidai.gov.in` | ✅ SAFE | Real site |
| `digilocker.gov.in` | ✅ SAFE | Real site |
| `uid4i.gov.in` | 🚨 DANGEROUS | Typo attack |
| `uidai-update-aadhaar.com` | ⚠️ SUSPICIOUS | Keyword stuffing |
| `incometax-refund-india.com` | ⚠️ SUSPICIOUS | Keyword stuffing |

---

## ⚠️ Limitations

- Analysis takes 30-60 seconds due to Selenium opening Chrome twice
- Visual comparison requires pre-saved reference screenshots
- Cannot detect fake sites that use completely different layouts
- Network-dependent — unreachable sites show UNKNOWN

---

## 🔮 Future Improvements

- Share single Chrome session between visual and form modules (2x speedup)
- Add community reporting database for crowdsourced blacklist
- Browser extension version for real-time protection
- Expand reference database to 50+ govt portals
- Add machine learning model for visual comparison

---

## 👨‍💻 Author

**Gokulakrishnan S**
B.Tech Information Science and Technology
College of Engineering, Guindy

---

## 📄 License

This project is for educational purposes.