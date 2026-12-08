import os
import sys

# Private devnet with trivial difficulty for tests (must be set before halvane is imported).
os.environ.setdefault("HALVANE_GENESIS_TARGET_LOG2", "255")
os.environ.setdefault("HALVANE_GENESIS_TIME_MS", "1796256000000")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
