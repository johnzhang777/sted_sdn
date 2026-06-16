import logging
import os
from logging.handlers import QueueHandler, QueueListener, RotatingFileHandler
from queue import Queue


class LoggerConfig:
    """Configure shared logging for controller and experiment scripts."""

    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(LoggerConfig, cls).__new__(cls)
        return cls._instance

    def __init__(
        self,
        log_file='./log/mininet.log',
        level=logging.DEBUG,
        mode='w',
        max_bytes=5 * 1024 * 1024,
        backup_count=10,
    ):
        self.log_file = log_file
        self.level = level
        self.mode = mode
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.ryu_level = logging.WARNING
        self.queue = Queue()
        self._ensure_log_directory_exists()
        self._setup_logging()

    def _ensure_log_directory_exists(self):
        """Ensure the directory for the log file exists."""

        log_dir = os.path.dirname(self.log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir)

    def _setup_logging(self):
        logger = logging.getLogger()
        logger.setLevel(self.level)

        for handler in list(logger.handlers):
            logger.removeHandler(handler)

        queue_handler = QueueHandler(self.queue)
        logger.addHandler(queue_handler)

        file_handler = RotatingFileHandler(
            self.log_file,
            mode='w',
            backupCount=self.backup_count,
        )
        file_handler.setLevel(self.level)
        formatter = logging.Formatter('')
        file_handler.setFormatter(formatter)

        console_handler = logging.StreamHandler()
        console_handler.setLevel(self.level)
        console_handler.setFormatter(formatter)

        self.listener = QueueListener(self.queue, file_handler, console_handler)
        self.listener.start()

        ryu_logger = logging.getLogger("ryu")
        ryu_logger.setLevel(self.ryu_level)
        ryu_logger.propagate = False

        controller_logger = logging.getLogger("controller")
        controller_logger.setLevel(self.ryu_level)
        controller_logger.propagate = False

    @classmethod
    def get_logger(cls, name=__name__):
        if not cls._instance:
            cls()
        return logging.getLogger(name)

    def stop_listener(self):
        """Stop the queue listener when the process exits cleanly."""

        if hasattr(self, 'listener'):
            self.listener.stop()
