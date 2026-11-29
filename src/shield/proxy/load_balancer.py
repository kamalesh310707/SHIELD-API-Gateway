"""
Load balancing strategies for S.H.I.E.L.D.
"""

import itertools
import random


class LoadBalancer:
    """Selects an upstream service using the configured algorithm."""

    def __init__(self, algorithm: str = "least_connections"):
        self.algorithm = algorithm
        self._rr_counter = itertools.count()

    def set_algorithm(self, algorithm: str) -> None:
        if algorithm in ("least_connections", "round_robin", "random"):
            self.algorithm = algorithm

    def choose(
        self,
        services: list[str],
        connections: dict[str, int],
    ) -> str | None:
        """
        Choose one service from the available list.
        Returns None if the list is empty.
        """
        if not services:
            return None

        if self.algorithm == "round_robin":
            idx = next(self._rr_counter) % len(services)
            return services[idx]

        if self.algorithm == "random":
            return random.choice(services)

        # Default: least_connections
        return min(services, key=lambda s: connections.get(s, 0))
