from __future__ import annotations

import re
from urllib.parse import urlparse
from difflib import SequenceMatcher


SUSPICIOUS_WORDS = [
    "urgent",
    "verify your account",
    "verify your details",
    "suspended",
    "suspension",
    "within 24 hours",
    "act now",
    "password",
    "bank",
]

DANGEROUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".zip",
    ".iso",
}

KNOWN_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "meta": "meta.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "linkedin": "linkedin.com",
    "dropbox": "dropbox.com",
}

LOOKALIKE_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
    }
)

#---------------------------------------------- helper functions - START ----------------------------------------------

def _is_ip_address(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def _build_finding(category: str, points: int, message: str) -> dict:
    '''Builds a finding dictionary with the specified category, points, and message.'''
    return {
        "category": category,
        "points": points,
        "message": message,
    }

def _compute_verdict(risk_score: int) -> tuple[str, str]:    
    '''Computes the verdict and risk level based on the risk score.'''
    if risk_score >= 70:
        risk_level = "HIGH"
        verdict = "PHISHING"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
        verdict = "SUSPICIOUS"
    else:
        risk_level = "LOW"
        verdict = "BENIGN"

    return verdict, risk_level


def _normalize_lookalikes(text: str) -> str:
    '''Normalizes lookalike characters in the text to their standard equivalents for comparison purposes.'''
    return text.translate(LOOKALIKE_MAP)

#---------------------------------------------- helper functions - END ----------------------------------------------


#---------------------------------------------- extract functions - START ----------------------------------------------

def _extract_header_value(text: str, header_name: str) -> str:
    match = re.search(
        rf"^{re.escape(header_name)}:\s*(.+)$",
        text,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    return match.group(1).strip() if match else ""


def extract_sender(text: str) -> str:
    return _extract_header_value(text, "From")


def extract_subject(text: str) -> str:
    return _extract_header_value(text, "Subject")


def extract_attachment(text: str) -> str:
    return _extract_header_value(text, "Attachment")


def _extract_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s<>\"']+", text, flags=re.IGNORECASE)

#---------------------------------------------- extract functions - END ----------------------------------------------


#---------------------------------------------- check functions - START ----------------------------------------------

def _check_sender(sender_header: str) -> tuple[int, list[dict]]:
    findings: list[dict] = []
    score = 0

    match = re.search(r"[\w.+-]+@([\w.-]+)", sender_header)
    if not match:
        return score, findings

    domain = match.group(1).lower()
    normalized_domain = _normalize_lookalikes(domain)
    domain_labels = [part for part in re.split(r"[.-]", domain) if part]
    normalized_labels = [part for part in re.split(r"[.-]", normalized_domain) if part]

    for brand, official_domain in KNOWN_BRANDS.items():
        if domain == official_domain or normalized_domain == official_domain:
            continue

        direct_match = brand in domain or brand in normalized_domain
        high_similarity = any(
            SequenceMatcher(None, label, brand).ratio() >= 0.8
            for label in (domain_labels + normalized_labels)
        )

        if direct_match or high_similarity:
            points = 25
            score += points
            findings.append(
                _build_finding(
                    category="sender",
                    points=points,
                    message=(
                        f"Suspicious sender domain '{domain}' resembles '{brand}' "
                        f"(expected '{official_domain}')"
                    ),
                )
            )
            break

    return score, findings

def _check_urls(text: str) -> tuple[int, list[dict]]:
    findings: list[dict] = []
    score = 0

    for raw_url in _extract_urls(text):
        cleaned_url = raw_url.rstrip(".,);]")
        parsed = urlparse(cleaned_url)
        host = (parsed.hostname or "").lower()

        if not host:
            continue

        if _is_ip_address(host):
            points = 30
            score += points
            findings.append(
                _build_finding(
                    category="urls",
                    points=points,
                    message=f"URL uses a raw IP address instead of a domain: {cleaned_url}",
                )
            )
        elif len(host) > 35 or host.count("-") >= 3:
            points = 15
            score += points
            findings.append(
                _build_finding(
                    category="urls",
                    points=points,
                    message=f"Uncommon or complex URL host detected: {cleaned_url}",
                )
            )

    return score, findings


def _check_wording(text: str) -> tuple[int, list[dict]]:
    findings: list[dict] = []
    score = 0
    lower_text = text.lower()

    matched_phrases = [phrase for phrase in SUSPICIOUS_WORDS if phrase in lower_text]
    if matched_phrases:
        points = min(30, len(matched_phrases) * 10)
        score += points
        findings.append(
            _build_finding(
                category="wording",
                points=points,
                message=f"Suspicious/urgent wording detected: {', '.join(matched_phrases)}",
            )
        )

    return score, findings


def _check_attachments(attachment_header: str, text: str) -> tuple[int, list[dict]]:
    findings: list[dict] = []
    score = 0

    raw_candidates: list[str] = []
    if attachment_header:
        raw_candidates.append(attachment_header.lower())
    raw_candidates.extend(
        re.findall(r"\b[\w.-]+\.(?:exe|scr|bat|cmd|vbs|js|zip|iso)\b", text.lower())
    )

    candidates = list(dict.fromkeys(raw_candidates))

    for item in candidates:
        for ext in DANGEROUS_EXTENSIONS:
            if item.endswith(ext):
                points = 25
                score += points
                findings.append(
                    _build_finding(
                        category="attachments",
                        points=points,
                        message=f"Potentially risky attachment extension '{ext}' found in '{item}'",
                    )
                )
                break

    return score, findings

#---------------------------------------------- check functions - END ----------------------------------------------


def analyze_email(raw_text: str) -> dict:
    '''Analyzes the raw email text and returns a structured result including sender, subject, attachment, risk score, risk level, verdict, and findings.'''
    sender = extract_sender(raw_text)
    subject = extract_subject(raw_text)
    attachment = extract_attachment(raw_text)

    total_score = 0
    all_findings: list[dict] = []

    checks = [
        _check_sender(sender),
        _check_urls(raw_text),
        _check_wording(raw_text),
        _check_attachments(attachment, raw_text),
    ]

    for partial_score, findings in checks:
        total_score += partial_score
        all_findings.extend(findings)

    risk_score = min(100, total_score)
    verdict, risk_level = _compute_verdict(risk_score)

    return {
        "sender": sender or "Unknown",
        "subject": subject or "(No subject)",
        "attachment": attachment or None,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "findings": all_findings,
    }