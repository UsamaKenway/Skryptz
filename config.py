
import os
from dotenv import load_dotenv

load_dotenv()

# --- Hugging Face Hub ---
HF_TOKEN = os.getenv("HF_TOKEN")
HF_REPO_ID = os.getenv("HF_REPO_ID")
HF_REPO_TYPE = os.getenv("HF_REPO_TYPE", "dataset")

# --- Source Folder ---
SOURCE_FOLDER = os.getenv("SOURCE_FOLDER")

# --- Database ---
DB_PATH = os.getenv("DB_PATH", "db.sqlite3")

# --- Password ---
ENCRYPTION_PASSWORD = os.getenv("ENCRYPTION_PASSWORD")
