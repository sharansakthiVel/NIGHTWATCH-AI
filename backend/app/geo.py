"""City coordinate catalog and Haversine distance utility for geographical anomaly detection."""

from math import radians, sin, cos, sqrt, atan2
from typing import Optional, Tuple

EARTH_RADIUS_KM = 6371.0

# Curated synthetic/standard city coordinates (latitude, longitude)
CITY_COORDINATES: dict[str, Tuple[float, float]] = {
    # India
    "chennai": (13.0827, 80.2707),
    "bengaluru": (12.9716, 77.5946),
    "bangalore": (12.9716, 77.5946),
    "mumbai": (19.0760, 72.8777),
    "delhi": (28.6139, 77.2090),
    "new delhi": (28.6139, 77.2090),
    "hyderabad": (17.3850, 78.4867),
    "kolkata": (22.5726, 88.3639),
    "pune": (18.5204, 73.8567),
    "ahmedabad": (23.0225, 72.5714),
    "coimbatore": (11.0168, 76.9558),
    "kochi": (9.9312, 76.2673),
    "jaipur": (26.9124, 75.7873),
    # Europe
    "london": (51.5074, -0.1278),
    "paris": (48.8566, 2.3522),
    "berlin": (52.5200, 13.4050),
    "frankfurt": (50.1109, 8.6821),
    "amsterdam": (52.3676, 4.9041),
    "dublin": (53.3498, -6.2603),
    "madrid": (40.4168, -3.7038),
    "moscow": (55.7558, 37.6173),
    "zurich": (47.3769, 8.5417),
    "stockholm": (59.3293, 18.0686),
    "warsaw": (52.2297, 21.0122),
    "istanbul": (41.0082, 28.9784),
    # Americas
    "new york": (40.7128, -74.0060),
    "san francisco": (37.7749, -122.4194),
    "los angeles": (34.0522, -118.2437),
    "chicago": (41.8781, -87.6298),
    "seattle": (47.6062, -122.3321),
    "toronto": (43.6532, -79.3832),
    "mexico city": (19.4326, -99.1332),
    "sao paulo": (-23.5505, -46.6333),
    "buenos aires": (-34.6037, -58.3816),
    # Asia-Pacific & Middle East
    "singapore": (1.3521, 103.8198),
    "dubai": (25.2048, 55.2708),
    "tokyo": (35.6762, 139.6503),
    "seoul": (37.5665, 126.9780),
    "hong kong": (22.3193, 114.1694),
    "shanghai": (31.2304, 121.4737),
    "beijing": (39.9042, 116.4074),
    "bangkok": (13.7563, 100.5018),
    "sydney": (-33.8688, 151.2093),
    "melbourne": (-37.8136, 144.9631),
    "jakarta": (-6.2088, 106.8456),
    "manila": (14.5995, 120.9842),
    "riyadh": (24.7136, 46.6753),
    # Africa
    "lagos": (6.5244, 3.3792),
    "cairo": (30.0444, 31.2357),
    "johannesburg": (-26.2041, 28.0473),
    "nairobi": (-1.2921, 36.8219),
    "cape town": (-33.9249, 18.4241),
}

# Friendly canonical display names for known cities
CITY_DISPLAY_NAMES: dict[str, str] = {
    "bengaluru": "Bengaluru",
    "bangalore": "Bangalore",
    "new york": "New York",
    "new delhi": "New Delhi",
    "san francisco": "San Francisco",
    "los angeles": "Los Angeles",
    "mexico city": "Mexico City",
    "sao paulo": "Sao Paulo",
    "buenos aires": "Buenos Aires",
    "hong kong": "Hong Kong",
    "cape town": "Cape Town",
}


def get_city_coordinates(city: Optional[str]) -> Optional[Tuple[float, float]]:
    """Return (latitude, longitude) for a known city name, or None if unknown."""
    if not city or not isinstance(city, str):
        return None
    normalized = city.strip().lower()
    if not normalized:
        return None
    return CITY_COORDINATES.get(normalized)


def haversine_km(
    coord1: Tuple[float, float],
    coord2: Tuple[float, float],
) -> float:
    """Calculate great-circle distance in kilometers using the Haversine formula."""
    lat1, lon1 = coord1
    lat2, lon2 = coord2

    d_lat = radians(lat2 - lat1)
    d_lon = radians(lon2 - lon1)

    a = (
        sin(d_lat / 2.0) ** 2
        + cos(radians(lat1)) * cos(radians(lat2)) * sin(d_lon / 2.0) ** 2
    )
    c = 2.0 * atan2(sqrt(a), sqrt(max(0.0, 1.0 - a)))
    return round(EARTH_RADIUS_KM * c, 2)


def city_distance_km(city_a: Optional[str], city_b: Optional[str]) -> Optional[float]:
    """Return Haversine distance in km between two cities, or None if either is unknown."""
    coord_a = get_city_coordinates(city_a)
    coord_b = get_city_coordinates(city_b)
    if coord_a is None or coord_b is None:
        return None
    return haversine_km(coord_a, coord_b)


def list_known_cities() -> list[dict]:
    """Return structured list of supported cities and coordinates."""
    seen = set()
    items = []
    for key, (lat, lon) in sorted(CITY_COORDINATES.items()):
        if key == "bangalore":
            continue
        label = CITY_DISPLAY_NAMES.get(key, key.title())
        if label in seen:
            continue
        seen.add(label)
        items.append({"city": label, "lat": lat, "lon": lon})
    return items
