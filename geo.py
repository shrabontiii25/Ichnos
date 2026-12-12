import math

IP_GEO = {
    # Kuala Lumpur, MY
    "198.51.100.10": ("Kuala Lumpur", 3.1390, 101.6869),
    "198.51.100.11": ("Kuala Lumpur", 3.1390, 101.6869),
    "198.51.100.12": ("Kuala Lumpur", 3.1390, 101.6869),
    # Singapore, SG (~315 km from KL)
    "198.51.100.20": ("Singapore", 1.3521, 103.8198),
    "198.51.100.21": ("Singapore", 1.3521, 103.8198),
    # Tokyo, JP (~5,320 km from KL)
    "203.0.113.10": ("Tokyo", 35.6762, 139.6503),
    "203.0.113.11": ("Tokyo", 35.6762, 139.6503),
    # Seoul, KR (~4,610 km from KL)
    "203.0.113.20": ("Seoul", 37.5665, 126.9780),
    # London, UK (~10,550 km from KL)
    "192.0.2.10": ("London", 51.5074, -0.1278),
    "192.0.2.11": ("London", 51.5074, -0.1278),
    # Frankfurt, DE (~9,980 km from KL)
    "192.0.2.20": ("Frankfurt", 50.1109, 8.6821),
    # New York, US (~15,180 km from KL)
    "198.51.100.50": ("New York", 40.7128, -74.0060),
    # Sydney, AU (~6,600 km from KL)
    "203.0.113.50": ("Sydney", -33.8688, 151.2093),
    # Attacker-only IPs
    "45.33.32.10": ("Frankfurt", 50.1109, 8.6821),
    "185.220.101.4": ("London", 51.5074, -0.1278),
    "91.189.91.15": ("New York", 40.7128, -74.0060),
    "103.21.244.8": ("Tokyo", 35.6762, 139.6503),
    "172.67.188.9": ("Sydney", -33.8688, 151.2093),
}

ATTACKER_IPS = [
    "45.33.32.10",
    "185.220.101.4",
    "91.189.91.15",
    "103.21.244.8",
    "172.67.188.9",
]


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two (lat, lon) coordinates."""
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)

    a = (
        math.sin(d_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    )
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))
