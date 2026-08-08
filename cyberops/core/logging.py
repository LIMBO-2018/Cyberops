"""Logging setup for CyberOps."""
import logging
import logging.handlers
from pathlib import Path
from datetime import datetime

from cyberops.utils.platform import PLATFORM
from cyberops.core.config import CONFIG


def setup_logging(debug: bool = False) -> logging.Logger:
    """Configure CyberOps logging."""
    log_dir = Path(CONFIG.get("log_dir"))
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("cyberops")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)

    # Clear existing handlers
    logger.handlers = []

    # File handler with rotation
    log_file = log_dir / f"cyberops_{datetime.now().strftime('%Y%m%d')}.log"
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=5*1024*1024, backupCount=5
    )
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG if debug else logging.WARNING)
    console_formatter = logging.Formatter("%(levelname)s: %(message)s")
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    return logger


# Filter sensitive data
class SensitiveDataFilter(logging.Filter):
    """Filter out sensitive data from logs."""
    SENSITIVE_KEYS = ["password", "token", "authorization", "api_key", "secret", "cookie"]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = str(record.getMessage()).lower()
        for key in self.SENSITIVE_KEYS:
            if key in msg:
                record.msg = "[REDACTED - sensitive data]"
                record.args = ()
                break
        return True


# Apply filter to root cyberops logger
logger = setup_logging()
logger.addFilter(SensitiveDataFilter())
