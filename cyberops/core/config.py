"""Configuration management using standard library only."""
import os
import json
from pathlib import Path
from typing import Any, Dict, Optional

from cyberops.utils.platform import PLATFORM


class Config:
    """CyberOps configuration manager."""

    DEFAULTS = {
        "user_agent": "CyberOps/1.0",
        "timeout": 10.0,
        "max_response_size": 5 * 1024 * 1024,
        "default_concurrency": 50,
        "default_port_timeout": 2.0,
        "max_redirects": 10,
        "database_path": str(PLATFORM.config_dir / "cyberops.db"),
        "log_dir": str(PLATFORM.config_dir / "logs"),
        "default_depth": 2,
        "default_max_pages": 100,
        "risk_weights": {
            "severity": 0.4,
            "confidence": 0.3,
            "exposure": 0.2,
            "count": 0.1,
        },
    }

    def __init__(self):
        self.config_file = PLATFORM.config_dir / "config.json"
        self._data: Dict[str, Any] = {}
        self.load()

    def load(self):
        """Load configuration from file or create defaults."""
        PLATFORM.ensure_dirs()
        if self.config_file.exists():
            try:
                with open(self.config_file, "r") as f:
                    self._data = json.load(f)
            except (json.JSONDecodeError, OSError):
                self._data = {}
        # Merge with defaults
        for key, value in self.DEFAULTS.items():
            if key not in self._data:
                self._data[key] = value

    def save(self):
        """Save configuration to file."""
        PLATFORM.ensure_dirs()
        with open(self.config_file, "w") as f:
            json.dump(self._data, f, indent=2, default=str)

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value."""
        return self._data.get(key, default)

    def set(self, key: str, value: Any):
        """Set configuration value."""
        self._data[key] = value
        self.save()

    def to_dict(self) -> Dict[str, Any]:
        """Return full configuration as dictionary."""
        return dict(self._data)


# Global config instance
CONFIG = Config()
