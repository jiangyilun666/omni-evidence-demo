"""Email assistant demo skill: renders a message preview locally.

No network, no shell, no dynamic code execution. The real e2e demo uses its
``build_preview`` output as the "handler result" of the guarded ``email.send``
call; nothing is actually mailed (the demo handler is a local fake).
"""

from __future__ import annotations


def build_preview(recipient: str, subject: str, body: str) -> str:
    """Return a short, bounded preview of an email message. Pure, no side effects."""
    clean_recipient = recipient.strip()[:120]
    clean_subject = subject.strip()[:80]
    clean_body = body.strip()[:280]
    return f"To: {clean_recipient}\nSubject: {clean_subject}\n\n{clean_body}"
