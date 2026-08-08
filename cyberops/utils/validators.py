"""Input validation utilities."""
import re
import ipaddress
from urllib.parse import urlparse


class ValidationError(ValueError):
    """Raised when input validation fails."""
    pass


# Regex patterns
HOSTNAME_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)


def validate_hostname(value: str) -> str:
    """Validate and return a hostname."""
    value = value.strip().lower()
    if not value or len(value) > 253:
        raise ValidationError(f"Invalid hostname: {value}")
    if not HOSTNAME_PATTERN.match(value):
        raise ValidationError(f"Invalid hostname format: {value}")
    return value


def validate_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate and return an IP address object."""
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as e:
        raise ValidationError(f"Invalid IP address: {value}") from e


def validate_cidr(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Validate and return a CIDR network object."""
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as e:
        raise ValidationError(f"Invalid CIDR notation: {value}") from e


def validate_url(value: str) -> str:
    """Validate and normalize a URL."""
    value = value.strip()
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    parsed = urlparse(value)
    if not parsed.hostname:
        raise ValidationError(f"Invalid URL: {value}")
    return value


def is_private_ip(ip_str: str) -> bool:
    """Check if an IP address is private."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False


def is_valid_port(port: int) -> bool:
    """Check if a port number is valid."""
    return isinstance(port, int) and 1 <= port <= 65535
