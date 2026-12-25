import pytest

from detector import analyze_url


def test_plain_https_domain_has_no_strong_indicators():
    result = analyze_url("https://example.com")

    assert result.url == "https://example.com"
    assert result.risk_level == "Low"
    assert result.classification == "No strong phishing indicators"
    assert result.signals == ()


def test_missing_scheme_is_normalized_without_network_access():
    result = analyze_url("example.com")

    assert result.url == "https://example.com"
    assert result.hostname == "example.com"


def test_combined_warning_signals_raise_high_risk():
    result = analyze_url("http://user@192.0.2.10/login-account-verify-now")

    assert result.risk_level == "High"
    assert result.classification == "Potentially phishing"
    assert {feature.name for feature in result.signals} >= {
        "HTTPS",
        "IP address host",
        "Embedded credentials",
        "Sensitive terms",
    }


@pytest.mark.parametrize(
    "url",
    [
        "",
        "javascript:alert(1)",
        "https://",
        "https://[",
        "https://example.com:invalid",
        "https://[not-an-ipv6-address]",
        "https://example.com/with space",
    ],
)
def test_invalid_or_non_http_urls_are_rejected(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_shortener_and_punycode_are_reported():
    result = analyze_url("http://xn--e1afmkfd.xn--p1ai/path")

    assert result.risk_level == "Moderate"
    assert {feature.name for feature in result.signals} >= {"HTTPS", "Punycode"}
    assert "Hyphens in hostname" not in {feature.name for feature in result.signals}

    shortener = analyze_url("https://bit.ly/example")
    assert "URL shortener" in {feature.name for feature in shortener.signals}


def test_unicode_domain_is_detected_as_punycode():
    result = analyze_url("https://раypal.com")

    assert "Punycode" in {feature.name for feature in result.signals}


def test_many_hostname_hyphens_are_reported():
    result = analyze_url("https://a-b-c-d.example.com")

    assert "Hyphens in hostname" in {feature.name for feature in result.signals}
