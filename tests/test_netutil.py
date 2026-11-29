import pytest

from unplugcheck.netutil import find_urls, host_of, is_local_host, safe_url


@pytest.mark.parametrize("host,local", [
    ("localhost", True), ("127.0.0.1", True), ("::1", True), ("10.1.2.3", True), ("192.168.0.4", True),
    ("100.100.1.1", True), ("ollama", True), ("pypi.internal.lan", True), ("box.local", True),
    ("api.openai.com", False), ("8.8.8.8", False), ("", False),
])
def test_is_local_host(host, local):
    assert is_local_host(host) is local


def test_safe_url_strips_credentials_and_query():
    assert safe_url("https://user:pw@api.example.com:8443/v1?key=abc#x") == "https://api.example.com:8443/v1"


def test_find_urls_and_host():
    urls = find_urls("http://a.example/v1;https://b.example/x")
    assert urls == ["http://a.example/v1", "https://b.example/x"]
    assert host_of(urls[1]) == "b.example"
