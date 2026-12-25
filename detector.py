"""Transparent, offline URL checks for the phishing-awareness dashboard."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit


SHORTENER_HOSTS = {
    "bit.ly",
    "buff.ly",
    "is.gd",
    "ow.ly",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "tinyurl.com",
}
SUSPICIOUS_KEYWORDS = (
    "account",
    "billing",
    "confirm",
    "login",
    "password",
    "secure",
    "signin",
    "update",
    "verify",
    "wallet",
)


@dataclass(frozen=True)
class Feature:
    name: str
    finding: str
    points: int


@dataclass(frozen=True)
class Analysis:
    url: str
    hostname: str
    score: int
    risk_level: str
    classification: str
    features: tuple[Feature, ...]

    @property
    def signals(self) -> tuple[Feature, ...]:
        return tuple(feature for feature in self.features if feature.points > 0)

    def to_report(self) -> dict[str, object]:
        return {
            "url": self.url,
            "hostname": self.hostname,
            "risk_score": self.score,
            "risk_level": self.risk_level,
            "classification": self.classification,
            "signals": [asdict(feature) for feature in self.signals],
            "feature_checks": [asdict(feature) for feature in self.features],
            "method": "Offline, rule-based URL pattern checks; not a reputation lookup.",
        }


def analyze_url(raw_url: str) -> Analysis:
    """Analyze URL text without making a network request."""
    value = raw_url.strip()
    if not value:
        raise ValueError("Enter a URL to analyze.")
    if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("The URL cannot contain whitespace or control characters.")

    try:
        parsed_input = urlsplit(value)
        candidate = value if parsed_input.scheme else f"https://{value}"
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        parsed.port  # Validate a supplied port instead of silently accepting it.
    except ValueError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from error

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")

    hostname = hostname.rstrip(".").lower()
    if not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")

    try:
        ipaddress.ip_address(hostname)
        host_is_ip = True
    except ValueError:
        host_is_ip = False

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.") from error

    labels = ascii_hostname.split(".")
    if not host_is_ip and (
        len(ascii_hostname) > 253
        or any(
            len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")

    subdomain_count = max(0, len(labels) - 2) if not host_is_ip else 0
    has_punycode = any(label.startswith("xn--") for label in labels)
    suspicious_words = [
        word for word in SUSPICIOUS_KEYWORDS
        if re.search(rf"(?i){re.escape(word)}", candidate)
    ]
    is_shortener = hostname in SHORTENER_HOSTS
    hyphen_count = sum(
        label.count("-") for label in labels if not label.startswith("xn--")
    )
    has_userinfo = "@" in parsed.netloc
    uses_https = parsed.scheme.lower() == "https"
    url_length = len(candidate)

    features = (
        Feature("HTTPS", "HTTPS is not used" if not uses_https else "HTTPS is used", int(not uses_https)),
        Feature(
            "URL length",
            f"{url_length} characters" + (" (unusually long)" if url_length > 75 else ""),
            2 if url_length > 150 else 1 if url_length > 75 else 0,
        ),
        Feature("IP address host", "Host is an IP address" if host_is_ip else "Host is a domain name", 3 if host_is_ip else 0),
        Feature("Embedded credentials", "An @ symbol appears in the authority" if has_userinfo else "No @ symbol in the authority", 2 if has_userinfo else 0),
        Feature("Punycode", "Host contains an xn-- label" if has_punycode else "No xn-- host label", 2 if has_punycode else 0),
        Feature(
            "Subdomains",
            f"{subdomain_count} subdomain(s)" + (" (many)" if subdomain_count >= 3 else ""),
            1 if subdomain_count >= 3 else 0,
        ),
        Feature(
            "Sensitive terms",
            "Found: " + ", ".join(suspicious_words) if suspicious_words else "No common sensitive terms found",
            1 if suspicious_words else 0,
        ),
        Feature("URL shortener", "Known shortening domain" if is_shortener else "Not a listed shortening domain", 2 if is_shortener else 0),
        Feature(
            "Hyphens in hostname",
            f"{hyphen_count} hyphen(s)" + (" (unusually many)" if hyphen_count >= 3 else ""),
            1 if hyphen_count >= 3 else 0,
        ),
    )

    score = sum(feature.points for feature in features)
    if score >= 4:
        risk_level = "High"
        classification = "Potentially phishing"
    elif score >= 2:
        risk_level = "Moderate"
        classification = "Review with caution"
    else:
        risk_level = "Low"
        classification = "No strong phishing indicators"

    return Analysis(
        url=candidate,
        hostname=hostname,
        score=score,
        risk_level=risk_level,
        classification=classification,
        features=features,
    )
