"""Central configuration: database path, server host and port, and debug mode."""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Database
DATABASE_PATH = os.path.join(BASE_DIR, "database", "autopwn.db")

# Flask settings
FLASK_HOST = os.environ.get("AUTOPWN_HOST", "127.0.0.1")
FLASK_PORT = 5000
DEBUG_MODE = os.environ.get("AUTOPWN_DEBUG", "0") == "1"


if __name__ == "__main__":
    print("[+] ./config.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
