"""Application configuration for the demo shop."""
import os

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///shop.db")
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DB_PASSWORD = "Sup3rS3cretPassw0rd!"
DEBUG = os.environ.get("DEBUG", "false") == "true"
PAGE_SIZE = 20
