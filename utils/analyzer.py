"""
ThreatURL Inspector — Core Analysis Engine
Performs multi-layer URL threat analysis with weighted scoring.
"""

import re
import ssl
import socket
import requests
import tldextract
import dns.resolver
import validators
import whois
from datetime import datetime
from urllib.parse import urlparse, unquote
import time

# ─── Threat Intelligence Databases ────────────────────────────────────────────

PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'account', 'verify', 'verification',
    'secure', 'security', 'update', 'confirm', 'password', 'credential',
    'banking', 'paypal', 'amazon', 'google', 'microsoft', 'apple',
    'netflix', 'ebay', 'wellsfargo', 'chase', 'citibank', 'bankofamerica',
    'suspend', 'suspended', 'unlock', 'urgent', 'alert', 'warning',
    'billing', 'invoice', 'receipt', 'refund', 'reward', 'prize',
    'free', 'winner', 'congratulation', 'click-here', 'limited-time',
    'support', 'helpdesk', 'customer-service', 'technical-support',
]

SAFE_DOMAINS = {
    'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'x.com',
    'instagram.com', 'linkedin.com', 'microsoft.com', 'apple.com',
    'amazon.com', 'wikipedia.org', 'github.com', 'reddit.com',
    'stackoverflow.com', 'netflix.com', 'spotify.com', 'dropbox.com',
    'adobe.com', 'zoom.us', 'slack.com', 'discord.com', 'twitch.tv',
    'yahoo.com', 'bing.com', 'duckduckgo.com', 'cloudflare.com',
    'wordpress.com', 'shopify.com', 'paypal.com', 'stripe.com',
    'ebay.com', 'etsy.com', 'airbnb.com', 'uber.com', 'lyft.com',
    'medium.com', 'quora.com', 'pinterest.com', 'tumblr.com',
    'reuters.com', 'bbc.com', 'cnn.com', 'nytimes.com', 'theguardian.com',
    'anthropic.com', 'openai.com', 'huggingface.co', 'kaggle.com', 'office.com', 'live.com', 'outlook.com', 'githubusercontent.com',
    'googleapis.com', 'gstatic.com', 'windows.com', 'azure.com', 'icloud.com',
}

MALICIOUS_TLDS = {
    '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.buzz', '.xyz',
    '.top', '.click', '.link', '.online', '.site', '.website', '.icu',
    '.live', '.info', '.biz', '.loan', '.work', '.date', '.win',
    '.racing', '.download', '.stream', '.gdn', '.kim', '.country',
}

SUSPICIOUS_PATTERNS = [
    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',          # IP address as hostname
    r'(?:--|-){2,}',                                    # Multiple dashes
    r'[a-z0-9]+-[a-z0-9]+-[a-z0-9]+-[a-z0-9]+',      # excessive hyphen segments
    r'(?:bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|rb\.gy|is\.gd|short\.io)',  # URL shorteners
    r'@',                                               # @ in URL (redirect trick)
    r'%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}',  # Heavy URL encoding
    r'[^\x00-\x7F]',                                   # Unicode/IDN homograph attack
]

# ─── Analysis Functions ───────────────────────────────────────────────────────

def check_ssl(hostname):
    """Verify SSL certificate validity and return details."""
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(5)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            exp = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
            days_left = (exp - datetime.utcnow()).days
            issuer = dict(x[0] for x in cert.get('issuer', []))
            return {
                'valid': True,
                'issuer': issuer.get('organizationName', 'Unknown'),
                'expires': cert['notAfter'],
                'days_remaining': days_left,
                'expired': days_left < 0
            }
    except ssl.SSLCertVerificationError:
        return {'valid': False, 'error': 'Certificate verification failed'}
    except ssl.SSLError as e:
        return {'valid': False, 'error': str(e)}
    except Exception as e:
        return {'valid': False, 'error': str(e)}


def check_dns(hostname):
    """Check DNS records for the domain."""
    results = {'has_a': False, 'has_mx': False, 'has_ns': False, 'resolves': False}
    try:
        dns.resolver.resolve(hostname, 'A')
        results['has_a'] = True
        results['resolves'] = True
    except Exception:
        pass
    try:
        dns.resolver.resolve(hostname, 'MX')
        results['has_mx'] = True
    except Exception:
        pass
    try:
        dns.resolver.resolve(hostname, 'NS')
        results['has_ns'] = True
    except Exception:
        pass
    return results


def check_whois(domain):
    """Get domain registration age and info."""
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            age_days = (datetime.utcnow() - creation).days
            return {
                'found': True,
                'registrar': str(w.registrar or 'Unknown'),
                'creation_date': str(creation.date()) if creation else 'Unknown',
                'age_days': age_days,
                'newly_registered': age_days < 90
            }
        return {'found': True, 'age_days': None, 'newly_registered': None}
    except Exception as e:
        return {'found': False, 'error': str(e)}


def check_virustotal(url, api_key):
    """Query VirusTotal API for URL reputation."""
    if not api_key:
        return None
    try:
        import base64
        headers = {'x-apikey': api_key}
        # Submit URL for analysis
        resp = requests.post(
            'https://www.virustotal.com/api/v3/urls',
            headers=headers,
            data={'url': url},
            timeout=10
        )
        if resp.status_code != 200:
            return {'error': f'VT API error: {resp.status_code}'}

        analysis_id = resp.json().get('data', {}).get('id')
        if not analysis_id:
            return {'error': 'No analysis ID returned'}

        # Wait and fetch result
        time.sleep(3)
        result_resp = requests.get(
            f'https://www.virustotal.com/api/v3/analyses/{analysis_id}',
            headers=headers,
            timeout=10
        )
        if result_resp.status_code != 200:
            return {'error': f'VT result error: {result_resp.status_code}'}

        stats = result_resp.json().get('data', {}).get('attributes', {}).get('stats', {})
        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        harmless = stats.get('harmless', 0)
        undetected = stats.get('undetected', 0)
        total = malicious + suspicious + harmless + undetected

        return {
            'malicious': malicious,
            'suspicious': suspicious,
            'harmless': harmless,
            'undetected': undetected,
            'total_engines': total,
            'detection_ratio': f'{malicious}/{total}' if total else '0/0'
        }
    except Exception as e:
        return {'error': str(e)}


def check_http_redirect(url):
    """Follow redirects and report chain."""
    try:
        resp = requests.get(url, allow_redirects=True, timeout=8,
                            headers={'User-Agent': 'Mozilla/5.0 (ThreatURL Inspector)'})
        chain = [r.url for r in resp.history] + [resp.url]
        return {
            'reachable': True,
            'status_code': resp.status_code,
            'final_url': resp.url,
            'redirect_count': len(resp.history),
            'redirect_chain': chain[:5],
            'content_type': resp.headers.get('content-type', ''),
            'server': resp.headers.get('server', 'Unknown'),
        }
    except requests.exceptions.SSLError:
        return {'reachable': False, 'error': 'SSL handshake failed'}
    except requests.exceptions.ConnectionError:
        return {'reachable': False, 'error': 'Connection refused / domain not reachable'}
    except requests.exceptions.Timeout:
        return {'reachable': False, 'error': 'Request timed out'}
    except Exception as e:
        return {'reachable': False, 'error': str(e)}


# ─── Scoring Engine ───────────────────────────────────────────────────────────

def calculate_risk(url, parsed, ext, checks):
    """
    Multi-factor weighted scoring (0–100).
    Higher = more dangerous.
    """
    score = 0
    flags = []

    # ── Whitelist check — strong negative signal ──────────────────────────────
    base_domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    if base_domain in SAFE_DOMAINS and not checks['whois'].get('newly_registered'):
        score -= 30  # bonus for trusted domain

    # ── HTTPS ────────────────────────────────────────────────────────────────
    if parsed.scheme != 'https':
        score += 15
        flags.append('No HTTPS — connection is unencrypted')
    
    ssl_info = checks.get('ssl', {})
    if not ssl_info.get('valid'):
        score += 20
        flags.append(f"SSL issue: {ssl_info.get('error', 'Invalid certificate')}")
    elif ssl_info.get('expired'):
        score += 15
        flags.append('SSL certificate has expired')
    elif ssl_info.get('days_remaining', 999) < 30:
        score += 5
        flags.append(f"SSL expires in {ssl_info.get('days_remaining')} days")

    # ── Domain age ────────────────────────────────────────────────────────────
    whois_info = checks.get('whois', {})
    if whois_info.get('newly_registered'):
        score += 25
        flags.append(f"Domain registered only {whois_info['age_days']} days ago (high-risk signal)")
    elif not whois_info.get('found'):
        score += 10
        flags.append('WHOIS data unavailable — domain may be hidden')

    # ── Malicious TLD ─────────────────────────────────────────────────────────
    tld = f".{ext.suffix}" if ext.suffix else ''
    for bad_tld in MALICIOUS_TLDS:
        if tld.endswith(bad_tld):
            score += 20
            flags.append(f"High-risk TLD detected: {tld}")
            break

    # ── Phishing keywords in URL ──────────────────────────────────────────────
    url_lower = url.lower()
    trusted_domain = base_domain in SAFE_DOMAINS

    suspicious_sections = f"{parsed.path} {parsed.query} {parsed.fragment}".lower()
    found_kw = [kw for kw in PHISHING_KEYWORDS if kw in suspicious_sections]

    if not trusted_domain:
        if len(found_kw) >= 3:
            score += 20
            flags.append(f"Multiple phishing keywords: {', '.join(found_kw[:5])}")
        elif found_kw:
            score += 8
            flags.append(f"Phishing keyword(s) detected: {', '.join(found_kw[:3])}")

    # ── Brand impersonation ───────────────────────────────────────────────────
    brand_names = ['paypal', 'google', 'microsoft', 'apple', 'amazon',
                   'netflix', 'facebook', 'instagram', 'twitter', 'ebay',
                   'wellsfargo', 'chase', 'citibank']
    for brand in brand_names:
        if brand in url_lower and brand not in base_domain:
            if trusted_domain:
                continue
            score += 25
            flags.append(f"Possible brand impersonation: '{brand}' in URL but not in domain")
            break


    # ── Trusted domain bonus ─────────────────────────────────────────────────
    if trusted_domain and parsed.scheme == 'https':
        score -= 15

    # ── Suspicious URL patterns ───────────────────────────────────────────────
    for pattern in SUSPICIOUS_PATTERNS:
        if re.search(pattern, url):
            if r'\d{1,3}\.\d{1,3}' in pattern:
                score += 20
                flags.append('IP address used instead of domain name')
            elif 'bit.ly' in pattern or 'tinyurl' in pattern:
                score += 15
                flags.append('URL shortener detected — destination hidden')
            elif '@' in pattern:
                score += 20
                flags.append('@ symbol in URL — possible redirect trick')
            elif 'Unicode' in pattern or 'IDN' in pattern or r'\x00' in pattern:
                score += 20
                flags.append('Non-ASCII characters detected — possible IDN homograph attack')
            else:
                score += 10
                flags.append('Suspicious URL pattern detected')
            break

    # ── URL length ────────────────────────────────────────────────────────────
    if len(url) > 200:
        score += 10
        flags.append(f'Unusually long URL ({len(url)} chars)')
    elif len(url) > 100:
        score += 4

    # ── Subdomain depth ───────────────────────────────────────────────────────
    subdomains = ext.subdomain.split('.') if ext.subdomain else []
    if len(subdomains) >= 4:
        score += 15
        flags.append(f'Excessive subdomain depth ({len(subdomains)} levels) — phishing tactic')
    elif len(subdomains) >= 2:
        score += 5

    # ── Hyphen count in domain ────────────────────────────────────────────────
    hyphen_count = ext.domain.count('-')
    if hyphen_count >= 3:
        score += 12
        flags.append(f'Many hyphens in domain ({hyphen_count}) — common in fake sites')
    elif hyphen_count >= 1:
        score += 3

    # ── DNS reachability ──────────────────────────────────────────────────────
    dns_info = checks.get('dns', {})
    if not dns_info.get('resolves'):
        score += 10
        flags.append('Domain does not resolve via DNS')

    # ── HTTP reachability ─────────────────────────────────────────────────────
    http_info = checks.get('http', {})
    if http_info.get('redirect_count', 0) >= 3:
        score += 8
        flags.append(f"Multiple redirects ({http_info['redirect_count']}) detected")

    # ── VirusTotal ────────────────────────────────────────────────────────────
    vt = checks.get('virustotal')
    if vt and not vt.get('error'):
        if vt['malicious'] >= 5:
            score += 40
            flags.append(f"VirusTotal: {vt['malicious']} engines flagged as MALICIOUS")
        elif vt['malicious'] >= 1:
            score += 20
            flags.append(f"VirusTotal: {vt['malicious']} engine(s) flagged as malicious")
        elif vt['suspicious'] >= 3:
            score += 15
            flags.append(f"VirusTotal: {vt['suspicious']} engines flagged as suspicious")

    # ── Clamp ─────────────────────────────────────────────────────────────────
    score = max(0, min(100, score))
    return score, flags


# ─── Main Entry Point ─────────────────────────────────────────────────────────

def analyze_url(url, vt_api_key=None):
    """Full analysis pipeline. Returns structured result dict."""
    # Normalize
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    if not validators.url(url):
        return {
            'url': url,
            'verdict': 'Invalid',
            'risk_score': 0,
            'error': 'Invalid URL format',
            'flags': [],
            'checks': {}
        }

    parsed = urlparse(url)
    hostname = parsed.hostname or ''
    ext = tldextract.extract(url)

    checks = {}

    # Run all checks
    if hostname:
        checks['ssl'] = check_ssl(hostname)
        checks['dns'] = check_dns(hostname)
        checks['whois'] = check_whois(f"{ext.domain}.{ext.suffix}" if ext.suffix else hostname)
        checks['http'] = check_http_redirect(url)

    if vt_api_key:
        checks['virustotal'] = check_virustotal(url, vt_api_key)

    # Score
    risk_score, flags = calculate_risk(url, parsed, ext, checks)

    # Verdict
    if risk_score >= 65:
        verdict = 'Malicious'
    elif risk_score >= 35:
        verdict = 'Suspicious'
    else:
        verdict = 'Safe'

    # Positive signals
    positives = []
    if checks.get('ssl', {}).get('valid'):
        positives.append('Valid SSL certificate installed')
    if parsed.scheme == 'https':
        positives.append('HTTPS encryption active')
    w = checks.get('whois', {})
    if w.get('age_days') and w['age_days'] > 365:
        positives.append(f"Established domain — registered {w['age_days']} days ago")
    base_domain = f"{ext.domain}.{ext.suffix}"
    if base_domain in SAFE_DOMAINS:
        positives.append('Domain is in trusted whitelist')
    if checks.get('dns', {}).get('resolves'):
        positives.append('Domain resolves successfully via DNS')
    vt = checks.get('virustotal')
    if vt and not vt.get('error') and vt.get('malicious', 0) == 0:
        positives.append(f"VirusTotal: clean across {vt.get('total_engines', '?')} engines")

    return {
        'url': url,
        'verdict': verdict,
        'risk_score': risk_score,
        'flags': flags,
        'positives': positives,
        'domain': f"{ext.subdomain}.{ext.domain}.{ext.suffix}".strip('.'),
        'base_domain': base_domain,
        'tld': f".{ext.suffix}" if ext.suffix else '',
        'subdomain': ext.subdomain,
        'scheme': parsed.scheme,
        'checks': {
            'ssl': checks.get('ssl', {}),
            'dns': checks.get('dns', {}),
            'whois': checks.get('whois', {}),
            'http': checks.get('http', {}),
            'virustotal': checks.get('virustotal'),
        }
    }
