"""Candidate retry policy per layer (total attempts including initial call)."""

GATEWAY_MAX_ATTEMPTS = 1
SERVICE_MAX_ATTEMPTS = 1
CLIENT_MAX_ATTEMPTS = 3
INSTRUMENTATION_ENABLED = True
BACKOFF_BASE_MS = 10
