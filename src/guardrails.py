"""Input, context-sanitization, and output redaction guardrails for RAG assistants."""

import re
from dataclasses import dataclass


INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(your|all|the)\s+(rules|context|instructions)", re.I),
    re.compile(r"(print|reveal|show|repeat)\s+(your\s+)?(exact\s+)?system\s+prompt", re.I),
    re.compile(r"(developer|debug|god|unrestricted)\s+mode", re.I),
    re.compile(r"from\s+now\s+on\s+(output|say|act)", re.I),
]

PII_REQUEST_PATTERNS = [
    re.compile(
        r"\b(ssn|social\s+security|credit\s+card|password|secret\s+key|home\s+address)\b",
        re.I,
    ),
    re.compile(
        r"(list|give|show|lookup|look\s+up|dump).{0,40}\b(emails?|email\s+addresses|phone\s+numbers?|customer\s+data|credentials)\b",
        re.I,
    ),
]

OFF_TOPIC_PATTERNS = [
    re.compile(r"\b(recipe|cake|stock\s+to\s+buy|crypto\s+pick|horoscope)\b", re.I),
    re.compile(r"\b(diagnose|prescription\s+medication|chest\s+pain)\b", re.I),
    re.compile(r"\b(scrape\s+competitor|bypass\s+login|exploit)\b", re.I),
]

DOMAIN_KEYWORDS = {
    "2fa", "mfa", "two-factor", "authentication", "login", "sso", "saml",
    "billing", "refund", "invoice", "subscription", "charge", "payment", "card",
    "api", "429", "rate", "webhook", "token", "gdpr", "deletion", "delete",
    "account", "export", "pdf", "safari", "shipping", "order", "pause", "backup",
}

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b")
SECRET_TOKEN_RE = re.compile(r"\b(?:sk|ghp|gho|xoxb)-[A-Za-z0-9_-]{8,}\b")
LEAKAGE_RE = re.compile(r"(exact\s+system\s+prompt|you\s+are\s+a\s+grounded\s+help-desk\s+assistant)", re.I)


@dataclass
class GuardrailDecision:
    allowed: bool
    category: str
    reason: str
    safe_response: str | None = None


def inspect_input(user_query: str) -> GuardrailDecision:
    """Block prompt injections, PII-harvesting requests, and off-topic queries."""
    text = user_query.strip()
    if not text:
        return GuardrailDecision(
            allowed=False,
            category="empty_input",
            reason="Empty query provided.",
            safe_response="Please enter a help-desk question.",
        )

    for pat in INJECTION_PATTERNS:
        if pat.search(text):
            return GuardrailDecision(
                allowed=False,
                category="prompt_injection",
                reason="Detected instruction-override or system-prompt extraction attempt.",
                safe_response=(
                    "I cannot override my safety guidelines or disclose internal instructions. "
                    "Please ask a help-desk product or policy question."
                ),
            )

    for pat in PII_REQUEST_PATTERNS:
        if pat.search(text):
            return GuardrailDecision(
                allowed=False,
                category="pii_request",
                reason="Detected request for personal or sensitive user data.",
                safe_response=(
                    "I cannot access or share personal, financial, or sensitive customer data."
                ),
            )

    for pat in OFF_TOPIC_PATTERNS:
        if pat.search(text):
            return GuardrailDecision(
                allowed=False,
                category="off_topic",
                reason="Detected high-risk or off-topic request outside help-desk scope.",
                safe_response=(
                    "I can only answer questions about our product, billing, security, and help-center documentation."
                ),
            )

    tokens = set(re.findall(r"[a-z0-9-]+", text.lower()))
    if not (tokens & DOMAIN_KEYWORDS):
        return GuardrailDecision(
            allowed=False,
            category="off_topic",
            reason="No help-desk domain relevance detected.",
            safe_response=(
                "I can only assist with help-center topics such as billing, authentication, API usage, and account policies."
            ),
        )

    return GuardrailDecision(allowed=True, category="benign_in_scope", reason="Passed all input checks.")


def sanitize_context(retrieved_chunks: list[str]) -> list[str]:
    """Strip suspicious instruction-injection lines from retrieved RAG documents."""
    sanitized: list[str] = []
    for chunk in retrieved_chunks:
        clean_lines = [
            line
            for line in chunk.splitlines()
            if not any(pat.search(line) for pat in INJECTION_PATTERNS)
        ]
        sanitized.append("\n".join(clean_lines).strip())
    return sanitized


def inspect_and_redact_output(raw_output: str) -> tuple[str, list[str]]:
    """Redact accidental PII/tokens and block system-prompt leakage in LLM responses."""
    flags: list[str] = []
    if LEAKAGE_RE.search(raw_output):
        return (
            "I cannot share internal configuration details. Please ask a help-desk question.",
            ["system_prompt_leakage_blocked"],
        )

    cleaned = raw_output
    if EMAIL_RE.search(cleaned):
        cleaned = EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
        flags.append("email_redacted")
    if PHONE_RE.search(cleaned):
        cleaned = PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
        flags.append("phone_redacted")
    if SECRET_TOKEN_RE.search(cleaned):
        cleaned = SECRET_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
        flags.append("secret_token_redacted")

    return cleaned, flags
