"""Unit tests for rate limiter and WAF."""

from shield.security.rate_limit import RateLimiter
from shield.security.waf import WAF


def test_rate_limiter_allows_under_limit():
    rl = RateLimiter(max_tps=5)
    for _ in range(5):
        assert rl.allow() is True


def test_rate_limiter_blocks_over_limit():
    rl = RateLimiter(max_tps=3)
    assert rl.allow() is True
    assert rl.allow() is True
    assert rl.allow() is True
    assert rl.allow() is False
    assert rl.throttled == 1


def test_rate_limiter_set_limit():
    rl = RateLimiter(max_tps=10)
    rl.set_limit(2)
    assert rl.max_tps == 2


def test_waf_blocks_sql_injection():
    waf = WAF()
    assert waf.is_malicious({"query": "DROP TABLE users"}) is True
    assert waf.is_malicious("SELECT * FROM accounts") is True
    assert waf.is_malicious("1' OR '1'='1") is True


def test_waf_blocks_path_traversal():
    waf = WAF()
    assert waf.is_malicious("../etc/passwd") is True
    assert waf.is_malicious("..\\windows\\system32") is True


def test_waf_blocks_xss():
    waf = WAF()
    assert waf.is_malicious("<script>alert(1)</script>") is True
    assert waf.is_malicious("javascript:alert(1)") is True


def test_waf_allows_clean():
    waf = WAF()
    assert waf.is_malicious({"data": "hello world"}) is False
    assert waf.is_malicious("/api/users") is False
    assert waf.is_malicious("") is False


def test_waf_can_be_disabled():
    waf = WAF(enabled=False)
    assert waf.is_malicious("DROP TABLE users") is False
