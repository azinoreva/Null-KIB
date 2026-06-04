import logging

# Logger configuration
logger = logging.getLogger("worker_logger")
logger.setLevel(logging.INFO)

# --- Console Handler (only) ---
console_handler = logging.StreamHandler()
console_format = logging.Formatter(
    "[%(asctime)s] [%(levelname)s] [%(name)s]: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
console_handler.setFormatter(console_format)
logger.addHandler(console_handler)

# Example usage
if __name__ == "__main__":
    logger.info("Logger initialized successfully.")
    logger.warning("This is a warning example.")
    logger.error("This is an error example.")

