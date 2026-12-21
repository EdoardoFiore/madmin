"""Shared setup: the backend package on sys.path and a settings environment
that never touches the host (mock iptables, data under a temp dir)."""
import os
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND))

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production-0123456789")
os.environ.setdefault("MOCK_IPTABLES", "true")
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="madmin-test-"))
os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://madmin:madmin@localhost:5432/madmin_test")
