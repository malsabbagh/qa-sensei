"""Fixed endpoint and credential bindings for native QA model APIs."""

OPENAI_BASE = "https://api.openai.com/v1"
GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta"
OPENROUTER_BASE = "https://openrouter.ai/api/v1"
NATIVE_API_PROFILES = {
    "openai": (OPENAI_BASE, "OPENAI_API_KEY"),
    "gemini": (GEMINI_BASE, "GEMINI_API_KEY"),
    "openrouter": (OPENROUTER_BASE, "OPENROUTER_API_KEY"),
}
CLI_PROVIDERS = ("codex", "gemini-cli", "muse")
QA_PROVIDERS = ("local-ollama", "cloud-ollama", "openai-compatible", *NATIVE_API_PROFILES, *CLI_PROVIDERS)
