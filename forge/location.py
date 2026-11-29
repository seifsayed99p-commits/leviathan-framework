from __future__ import annotations
# forge/location.py
# Root cause of 451 (Unavailable For Legal Reasons):
# Some APIs enforce server-side geo-validation. Requests without matching
# location headers for a supported region are rejected with 451.
#
# Fix: inject location + locale headers that match the target delivery area.

from dataclasses import dataclass

@dataclass(frozen=True)
class DeliveryArea:
    country:   str
    city:      str
    latitude:  float
    longitude: float
    language:  str   # Accept-Language value
    timezone:  str

    def headers(self) -> dict[str, str]:
        """Headers the target API uses for region validation."""
        return {
            "x-country":        self.country,
            "x-city":           self.city,
            "x-latitude":       str(self.latitude),
            "x-longitude":      str(self.longitude),
            "x-timezone":       self.timezone,
            "Accept-Language":  self.language,
        }


# ── built-in areas ──────────────────────────────────────────────────────────
# EXAMPLE VALUES ONLY — placeholders for demonstration. In a real engagement,
# define the areas that match the authorized test scope.

AREA_A = DeliveryArea(
    country   = "EX",
    city      = "Example City A",
    latitude  = 10.0,
    longitude = 20.0,
    language  = "en-US,en;q=0.9",
    timezone  = "UTC",
)

AREA_B = DeliveryArea(
    country   = "EX",
    city      = "Example City B",
    latitude  = 11.0,
    longitude = 21.0,
    language  = "en-US,en;q=0.9",
    timezone  = "UTC",
)

AREA_C = DeliveryArea(
    country   = "EX",
    city      = "Example City C",
    latitude  = 12.0,
    longitude = 22.0,
    language  = "en-US,en;q=0.9",
    timezone  = "UTC",
)

AREA_D = DeliveryArea(
    country   = "EX",
    city      = "Example City D",
    latitude  = 13.0,
    longitude = 23.0,
    language  = "en-US,en;q=0.9",
    timezone  = "UTC",
)

_REGISTRY: dict[str, DeliveryArea] = {
    "area_a": AREA_A,
    "area_b": AREA_B,
    "area_c": AREA_C,
    "area_d": AREA_D,
}


def area_for(name: str) -> DeliveryArea:
    key = name.lower().replace(" ", "_")
    if key not in _REGISTRY:
        raise ValueError(
            f"unknown area '{name}'; available: {sorted(_REGISTRY)}"
        )
    return _REGISTRY[key]
