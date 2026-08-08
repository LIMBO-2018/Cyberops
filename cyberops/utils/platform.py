"""Platform detection for Android/Termux environments."""
import os
import sys
import platform
import shutil
from pathlib import Path


class PlatformInfo:
    """Detect and expose platform capabilities."""

    def __init__(self):
        self.system = platform.system()
        self.machine = platform.machine().lower()
        self.python_version = sys.version
        self.python_executable = sys.executable
        self.is_android = self._detect_android()
        self.is_termux = self._detect_termux()
        self.is_aarch64 = self.machine in ("aarch64", "arm64")
        self.is_arm = self.machine.startswith("arm") or self.is_aarch64
        self.termux_prefix = os.environ.get("PREFIX", "")
        self.home = Path.home()
        self.config_dir = self.home / ".config" / "cyberops"
        self.data_dir = self.home / ".local" / "share" / "cyberops"

    def _detect_android(self) -> bool:
        """Detect Android OS."""
        # Check common Android indicators
        if self.system == "Linux":
            # Android typically has these properties
            if os.path.exists("/system/build.prop"):
                return True
            if "ANDROID_ROOT" in os.environ:
                return True
            if "ANDROID_DATA" in os.environ:
                return True
            # Check for Android-specific system properties
            try:
                with open("/proc/version", "r") as f:
                    version = f.read().lower()
                    if "android" in version:
                        return True
            except (OSError, IOError):
                pass
        return False

    def _detect_termux(self) -> bool:
        """Detect Termux environment."""
        if os.environ.get("TERMUX_VERSION"):
            return True
        if self.termux_prefix and "termux" in self.termux_prefix.lower():
            return True
        if os.path.exists("/data/data/com.termux"):
            return True
        # Check if we're in the Termux prefix structure
        if self.python_executable and "com.termux" in self.python_executable:
            return True
        return False

    def has_binary(self, name: str) -> bool:
        """Check if a binary is available in PATH."""
        return shutil.which(name) is not None

    def has_module(self, name: str) -> bool:
        """Check if a Python module is importable."""
        try:
            __import__(name)
            return True
        except ImportError:
            return False

    def ensure_dirs(self):
        """Ensure configuration and data directories exist."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def to_dict(self) -> dict:
        """Return platform info as dictionary."""
        return {
            "system": self.system,
            "machine": self.machine,
            "is_android": self.is_android,
            "is_termux": self.is_termux,
            "is_aarch64": self.is_aarch64,
            "python_version": platform.python_version(),
            "python_executable": self.python_executable,
            "termux_prefix": self.termux_prefix,
            "config_dir": str(self.config_dir),
            "data_dir": str(self.data_dir),
        }


# Global instance
PLATFORM = PlatformInfo()
