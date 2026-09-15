import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Database
DATABASE_PATH = os.path.join(BASE_DIR, "database", "autopwn.db")

# Metasploit RPC settings (msfrpcd default)
MSF_RPC_HOST = "127.0.0.1"
MSF_RPC_PORT = 55553
MSF_RPC_SSL = False   # msfrpcd default uses SSL

# Flask settings
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
DEBUG_MODE = True
