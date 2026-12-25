"""Shared delivery-integrity contract fixture: trim blank titles, preserve valid titles."""


def normalize_title(raw: str) -> str:
    """Trim surrounding whitespace; reject empty/blank titles."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("title must not be blank")
    return cleaned
