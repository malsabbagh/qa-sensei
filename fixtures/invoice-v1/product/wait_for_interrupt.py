"""Qualification checkpoint after invoicing, bounded even if the driver exits."""
import time
from pathlib import Path


Path(".qa-waiting").touch()
time.sleep(10)
