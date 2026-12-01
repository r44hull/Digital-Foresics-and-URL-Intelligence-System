import os
import re
import math
from urllib.parse import urlparse
from pypdf import PdfReader
from PIL import Image
from PIL.ExifTags import TAGS

PHISHING_KEYWORDS = [
    'login', 'verify', 'banking', 'secure', 'password', 'account', 'update', 'paypal',
]
SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.gq', '.tk', '.ml']
URL_SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl']
IP_HOST_PATTERN = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')

def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(text.count(chr(x))) / len(text)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def extract_metadata(file_path, file_type):
    metadata = {
        "file_size": f"{os.path.getsize(file_path)} bytes",
    }
    
    if file_type == '.pdf':
        try:
            reader = PdfReader(file_path)
            info = reader.metadata
            if info:
                for key, value in info.items():
                    metadata[key.replace('/', '')] = str(value)
        except:
            pass
            
    elif file_type in ['.jpg', '.jpeg', '.png']:
        try:
            img = Image.open(file_path)
            exif_data = img._getexif()
            if exif_data:
                for tag, value in exif_data.items():
                    tag_name = TAGS.get(tag, tag)
                    metadata[str(tag_name)] = str(value)
        except:
            pass
            
    return metadata

def perform_forensic_analysis(file_path):
    filename = os.path.basename(file_path)
    extension = os.path.splitext(filename)[1].lower()
    
    content = ""
    if extension in ['.txt', '.log', '.env', '.json', '.csv']:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
    elif extension == '.pdf':
        try:
            reader = PdfReader(file_path)
            for page in reader.pages:
                content += page.extract_text() + "\n"
        except:
            pass
            
    # Pattern Detection
    emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', content)))
    urls = list(set(re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', content)))
    ips = list(set(re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', content)))
    
    # Suspicious Keywords
    suspicious_keywords = ['password', 'secret', 'api_key', 'token', 'confidential', 'private', 'admin']
    found_keywords = [kw for kw in suspicious_keywords if kw in content.lower()]
    
    # Risk Scoring Logic
    score = 0
    explanation = []
    
    # Extension Risk
    if extension in ['.env', '.php', '.exe', '.sh']:
        score += 40
        explanation.append(f"High-risk file extension ({extension})")
    elif extension in ['.log', '.json', '.sql']:
        score += 20
        explanation.append(f"Medium-risk data file extension ({extension})")
        
    # Content Risk
    if emails:
        score += min(len(emails) * 5, 20)
        explanation.append(f"Detected {len(emails)} email addresses")
    if urls:
        score += min(len(urls) * 5, 20)
        explanation.append(f"Detected {len(urls)} URLs")
    if ips:
        score += min(len(ips) * 10, 30)
        explanation.append(f"Detected {len(ips)} IP addresses")
    if found_keywords:
        score += 15
        explanation.append(f"Found suspicious keywords: {', '.join(found_keywords[:3])}")
        
    # Entropy Check
    entropy = calculate_entropy(content[:5000]) # Sample first 5000 chars
    if entropy > 4.5:
        score += 20
        explanation.append(f"High data entropy ({entropy:.2f}) - potential encrypted/encoded data")
        
    # Classification
    score = min(score, 100)
    if score >= 70:
        category = 'HIGH'
    elif score >= 30:
        category = 'MEDIUM'
    else:
        category = 'LOW'
        
    if not explanation:
        explanation = ["No significant forensic risks detected in initial scan."]
        
    return {
        "risk_score": score,
        "risk_category": category,
        "risk_explanation": ". ".join(explanation),
        "metadata": extract_metadata(file_path, extension),
        "emails": emails,
        "urls": urls,
        "ips": ips
    }


def analyze_url(url_string):
    """Threat Intelligence Scanner — score a URL against phishing heuristics."""
    url_string = url_string.strip()
    if not url_string.startswith(('http://', 'https://')):
        url_string = 'https://' + url_string

    parsed = urlparse(url_string)
    hostname = (parsed.hostname or '').lower()
    full_url_lower = url_string.lower()

    score = 0
    reasons = []

    if len(url_string) > 75:
        score += 10
        reasons.append(f'Excessive URL length ({len(url_string)} characters)')

    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in full_url_lower]
    if found_keywords:
        score += 20
        for keyword in found_keywords:
            reasons.append(f'Phishing keyword detected ({keyword})')

    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            score += 15
            reasons.append(f'Suspicious TLD detected ({tld})')
            break

    if hostname and IP_HOST_PATTERN.match(hostname):
        score += 25
        reasons.append('URL contains an IP address instead of a domain')

    for shortener in URL_SHORTENERS:
        if hostname == shortener or hostname.endswith('.' + shortener):
            score += 20
            reasons.append(f'URL shortener detected ({shortener})')
            break

    if hostname.count('-') > 3:
        score += 10
        reasons.append('Excessive hyphen usage in domain')

    if parsed.scheme == 'https':
        score -= 5
        reasons.append('HTTPS protocol detected (risk reduced)')

    score = max(0, min(score, 100))

    if score >= 70:
        category = 'HIGH'
    elif score >= 30:
        category = 'MEDIUM'
    else:
        category = 'LOW'

    if not reasons:
        reasons = ['No significant risk indicators detected.']

    analysis_result = 'Reasons:\n\n' + '\n'.join(f'* {reason}' for reason in reasons)

    return {
        'url': url_string,
        'risk_score': score,
        'risk_category': category,
        'analysis_result': analysis_result,
        'reasons': reasons,
    }
