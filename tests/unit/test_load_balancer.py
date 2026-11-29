"""Unit tests for the load balancer."""

from shield.proxy.load_balancer import LoadBalancer


def test_least_connections():
    lb = LoadBalancer("least_connections")
    services = ["a", "b", "c"]
    connections = {"a": 5, "b": 1, "c": 3}
    assert lb.choose(services, connections) == "b"


def test_round_robin():
    lb = LoadBalancer("round_robin")
    services = ["a", "b", "c"]
    results = [lb.choose(services, {}) for _ in range(6)]
    assert results == ["a", "b", "c", "a", "b", "c"]


def test_random_returns_valid():
    lb = LoadBalancer("random")
    services = ["a", "b", "c"]
    for _ in range(20):
        assert lb.choose(services, {}) in services


def test_empty_list_returns_none():
    lb = LoadBalancer("least_connections")
    assert lb.choose([], {}) is None


def test_set_algorithm():
    lb = LoadBalancer("least_connections")
    lb.set_algorithm("round_robin")
    assert lb.algorithm == "round_robin"
