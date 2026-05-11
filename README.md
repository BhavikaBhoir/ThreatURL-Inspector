# 🛡️ ThreatURL Inspector

> **Multi-layer URL threat analysis platform for cybersecurity analysts**

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-black?style=flat-square&logo=flask)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

ThreatURL Inspector is a professional-grade URL security scanner that performs **8+ analysis vectors** in real-time to determine whether a URL is safe, suspicious, or malicious — with an accurate weighted scoring engine that avoids false positives on trusted domains.

---

## 🎯 Features

| Feature | Description |
|---|---|
| 🔐 SSL/TLS Analysis | Certificate validity, issuer, expiry, days remaining |
| 📅 WHOIS Domain Age | Newly registered domain detection (< 90 days = high risk) |
| 🌐 DNS Resolution | A, MX, NS record checks |
| 🎭 Brand Impersonation | Detects PayPal, Google, Apple etc. used in fake domains |
| 🎯 Phishing Keywords | 50+ phishing terms in URL path analysis |
| 🔀 HTTP Redirect Tracing | Full redirect chain with hop count |
| 🧪 URL Structure Analysis | IP URLs, subdomain depth, URL encoding, Unicode tricks |
| 🛡️ VirusTotal API | Optional 70+ engine scan integration |
| 👤 User Auth | Secure login/register with session management |
| 📊 Scan History | Full history log per user |
| 📱 Responsive UI | Works on desktop and mobile |

---

## 🚀 Quick Start

```bash
# 1. Clone the repo
git clone https://github.com/yourusername/ThreatURL-Inspector.git
cd ThreatURL-Inspector

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py

# 4. Open in browser
# http://localhost:5000
```

---

## 🔑 VirusTotal API (Optional)

1. Create a free account at [virustotal.com](https://www.virustotal.com)
2. Go to your profile → API Key
3. Paste the key in the scanner page (not stored — entered per scan)

---

## 📁 Project Structure

```
ThreatURL-Inspector/
├── app.py                  # Flask app + routes + DB models
├── utils/
│   └── analyzer.py         # Core analysis engine (8+ checks)
├── templates/
│   ├── base.html           # Base layout with sidebar nav
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── scanner.html        # Main URL scanner UI
│   ├── history.html
│   └── about.html
├── static/
│   ├── css/main.css        # Full dark cybersecurity theme
│   └── js/main.js
├── requirements.txt
└── README.md
```

---

## 🧠 Scoring Engine

The risk score (0–100) is calculated using weighted signals:

| Signal | Risk Added |
|---|---|
| No HTTPS | +15 |
| Invalid SSL | +20 |
| Domain < 90 days old | +25 |
| High-risk TLD (.tk, .ml, .xyz, etc.) | +20 |
| Brand impersonation | +25 |
| Phishing keywords (3+) | +20 |
| IP address as hostname | +20 |
| URL shortener detected | +15 |
| Excessive redirects | +8 |
| VirusTotal: 5+ engines flagged | +40 |
| Trusted whitelisted domain | −30 (bonus) |

**Verdict Thresholds:**
- ✅ `0–34` → **Safe**
- ⚠️ `35–64` → **Suspicious**
- ❌ `65–100` → **Malicious**

---

## 🛠️ Tech Stack

- **Backend:** Python 3, Flask, SQLAlchemy, SQLite
- **Analysis:** `dnspython`, `python-whois`, `tldextract`, `validators`, `ssl`, `requests`
- **Frontend:** HTML5, CSS3, Vanilla JS, Font Awesome, Google Fonts
- **API:** VirusTotal v3

---

## 📸 Screenshots

> Dashboard, Scanner, and History views with dark cybersecurity theme

---

## 📜 License

MIT License — free to use, modify, and distribute.

---

## 👨‍💻 Author

Built for cybersecurity research and academic demonstration purposes.  
B.Voc. Cyber Security & Forensics
