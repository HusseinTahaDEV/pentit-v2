"""Logging system for PENTIT."""

import logging
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler

class Colors:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"

class LogLevel:
    TRACE = 5
    DEBUG = logging.DEBUG
    INFO = logging.INFO
    WARNING = logging.WARNING
    ERROR = logging.ERROR
    CRITICAL = logging.CRITICAL

class ColoredFormatter(logging.Formatter):
    """Colored log formatter for console output."""

    COLORS = {
        "TRACE": Colors.CYAN,
        "DEBUG": Colors.GRAY,
        "INFO": Colors.WHITE,
        "WARNING": Colors.YELLOW,
        "ERROR": Colors.RED,
        "CRITICAL": Colors.MAGENTA,
    }

    def format(self, record):
        levelname = record.levelname
        if levelname in self.COLORS:
            record.levelname = f"{self.COLORS[levelname]}{levelname}{Colors.RESET}"
        return super().format(record)

class Logger:
    """Centralized logging system for PENTIT."""

    _instances: dict = {}
    _default_logger: Optional[logging.Logger] = None

    def __init__(self, name: str = "pentit"):
        self.name = name
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.DEBUG)
        self._setup_handlers()

    def _setup_handlers(self):
        """Setup console and file handlers."""
        if self.logger.handlers:
            return

        console_handler = self._create_console_handler()
        file_handler = self._create_file_handler()

        self.logger.addHandler(console_handler)
        self.logger.addHandler(file_handler)

    def _create_console_handler(self) -> logging.StreamHandler:
        """Create colored console handler."""
        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(logging.INFO)
        try:
            handler.stream.reconfigure(encoding='utf-8')
        except Exception:
            pass
        
        colored_formatter = ColoredFormatter(
            fmt="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        handler.setFormatter(colored_formatter)
        return handler

    def _create_file_handler(self) -> logging.FileHandler:
        """Create file handler with rotation."""
        log_dir = Path.home() / ".pentit" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        log_file = log_dir / f"pentit_{datetime.now().strftime('%Y%m%d')}.log"
        
        handler = RotatingFileHandler(
            filename=str(log_file),
            maxBytes=10_000_000,  # 10MB
            backupCount=5,
            encoding="utf-8"
        )
        handler.setLevel(logging.DEBUG)
        
        file_formatter = logging.Formatter(
            fmt="%(asctime)s [%(name)s] [%(levelname)s] %(filename)s:%(lineno)d - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        handler.setFormatter(file_formatter)
        return handler

    @classmethod
    def get_logger(cls, name: str = "pentit") -> "Logger":
        """Get or create a logger instance."""
        if name not in cls._instances:
            cls._instances[name] = cls(name)
        return cls._instances[name]

    @classmethod
    def get_default_logger(cls) -> logging.Logger:
        """Get the default logger."""
        if cls._default_logger is None:
            cls._default_logger = cls.get_logger("pentit").logger
        return cls._default_logger

    def trace(self, message: str, *args, **kwargs):
        """Log trace message."""
        self.logger.log(LogLevel.TRACE, message, *args, **kwargs)

    def debug(self, message: str, *args, **kwargs):
        """Log debug message."""
        self.logger.debug(message, *args, **kwargs)

    def info(self, message: str, *args, **kwargs):
        """Log info message."""
        self.logger.info(message, *args, **kwargs)

    def success(self, message: str, *args, **kwargs):
        """Log success message (custom level)."""
        self.logger.info(f"{Colors.GREEN}✓{Colors.RESET} {message}", *args, **kwargs)

    def warning(self, message: str, *args, **kwargs):
        """Log warning message."""
        self.logger.warning(message, *args, **kwargs)

    def error(self, message: str, *args, **kwargs):
        """Log error message."""
        self.logger.error(message, *args, **kwargs)

    def critical(self, message: str, *args, **kwargs):
        """Log critical message."""
        self.logger.critical(message, *args, **kwargs)

    def banner(self, message: str):
        """Print a banner message."""
        self.info(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        self.info(f"{Colors.CYAN}{message.center(60)}{Colors.RESET}")
        self.info(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}")

def get_logger(name: str = "pentit") -> Logger:
    """Convenience function to get a logger."""
    return Logger.get_logger(name)
