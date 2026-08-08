"""CyberOps custom exceptions."""


class CyberOpsError(Exception):
    """Base exception for CyberOps."""
    pass


class ConfigError(CyberOpsError):
    """Configuration error."""
    pass


class DatabaseError(CyberOpsError):
    """Database operation failed."""
    pass


class ScanError(CyberOpsError):
    """Scan operation failed."""
    pass


class ValidationError(CyberOpsError):
    """Input validation failed."""
    pass


class PlatformError(CyberOpsError):
    """Platform compatibility issue."""
    pass


class NetworkError(CyberOpsError):
    """Network operation failed."""
    pass
