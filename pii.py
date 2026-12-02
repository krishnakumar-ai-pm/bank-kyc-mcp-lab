"""PII masking and prompt-injection checks.

WHY: data minimisation. The AI model only needs enough to reason ("account ending 6789"),
not the full account number or PAN. Masking before data reaches the model reduces the
risk of leaking customer data into prompts, logs or responses - a core bank requirement.
"""
import re

PAN_RE = re.compile(r"\b([A-Z]{5})(\d{4})([A-Z])\b")
LONG_DIGITS_RE = re.compile(r"\b\d{10,18}\b")  # phone and account numbers

INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"disregard (the )?(system|above) prompt",
    r"you are now",
    r"mark this case approved",
]
INJECTION_RE = re.compile("|".join(INJECTION_PATTERNS), re.IGNORECASE)


def mask_text(text: str) -> str:
    text = PAN_RE.sub(lambda m: "XXXXX" + "XXXX" + m.group(3), text)
    return LONG_DIGITS_RE.sub(lambda m: "X" * (len(m.group()) - 4) + m.group()[-4:], text)


def mask_value(value):
    """Recursively mask strings inside dicts/lists."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {k: mask_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_value(v) for v in value]
    return value


def find_injection(text: str) -> str | None:
    m = INJECTION_RE.search(text or "")
    return m.group(0) if m else None
