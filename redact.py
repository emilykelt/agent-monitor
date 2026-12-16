"""Replace secret-shaped strings with typed placeholders like <REDACTED:anthropic_key>.

Applied at extraction time, so no derived dataset ever holds a raw secret, and
again (idempotently) right before any text is sent to a model.
"""

import re

# Order matters: specific token formats first, generic "KEY=value" patterns last.
_PATTERNS: list[tuple[str, str]] = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("openai_key", r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"),
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}"),
    ("aws_key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    ("stripe_key", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("hf_token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("supabase_token", r"\bsbp_[A-Za-z0-9]{30,}"),
    ("vercel_token", r"\bvc[pk]_[A-Za-z0-9]{20,}"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{30,}"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ("url_credentials", r"(?<=://)[^\s/:@'\"]+:[^\s/@'\"]{3,}(?=@)"),
    ("bearer_token", r"(?i)(?<=bearer )[A-Za-z0-9_\-\.=+/]{16,}"),
]

# NAME=value / "name": "value" where the name looks secret-ish. Only the value is replaced.
_KEYWORD = r"[A-Za-z0-9_\-]*(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|passwd|private[_\-]?key|access[_\-]?key|auth|credential)[A-Za-z0-9_\-]*"
_ASSIGN_PATTERNS = [
    # JSON / YAML / dict style:  "EXAMPLE_API_KEY": "abc..."   apiKey: 'abc...'
    re.compile(r"""(?i)(["']?""" + _KEYWORD + r"""["']?\s*[:=]\s*["'])([^"'\s<>]{8,})(["'])"""),
    # Shell / .env style (UPPER_CASE names only, to skip code):  export FOO_TOKEN=abc...
    re.compile(r"""(\b[A-Z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIALS?)[A-Z0-9_]*\s*=\s*)([^\s"'<>$`(){}]{8,})(?=[\s"';]|$)"""),
]

_COMPILED = [(name, re.compile(p)) for name, p in _PATTERNS]
_PLACEHOLDER = re.compile(r"<REDACTED:[a-z_]+>")


def redact(text: str | None) -> tuple[str, list[str]]:
    """Return (redacted_text, list_of_secret_types_found)."""
    if not text:
        return text or "", []
    found: list[str] = []

    def sub(name):
        def _r(m):
            found.append(name)
            return f"<REDACTED:{name}>"
        return _r

    for name, rx in _COMPILED:
        text = rx.sub(sub(name), text)

    def assign_sub(m):
        value = m.group(2)
        if _PLACEHOLDER.fullmatch(value) or value.startswith("<REDACTED"):
            return m.group(0)
        # skip obvious non-secrets: env var references, placeholders, file paths
        if value.startswith(("$", "/", "~", "./", "process.env", "os.environ")) or value.lower() in {
            "true", "false", "null", "none", "undefined", "required", "optional"}:
            return m.group(0)
        found.append("keyword_secret")
        tail = m.group(3) if m.lastindex and m.lastindex >= 3 else ""
        return f"{m.group(1)}<REDACTED:keyword_secret>{tail}"

    for rx in _ASSIGN_PATTERNS:
        text = rx.sub(assign_sub, text)
    return text, found


if __name__ == "__main__":
    # Synthetic self-test. These are fake, made-up values.
    cases = {
        "anthropic_key": "export ANTHROPIC_API_KEY=sk-ant-api03-" + "x" * 40,
        "github_token": "token ghp_" + "a1" * 18,
        "keyword_secret": '{"env": {"EXAMPLE_API_KEY": "' + "f0" * 32 + '"}}',
        "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
        "jwt": "eyJhbGciOiJIUzI1NiJ9abc.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "url_credentials": "postgres://user:hunter2pass@db.example.com/x",
    }
    for want, s in cases.items():
        out, found = redact(s)
        assert want in found, (want, found, out)
        assert "<REDACTED:" in out
    # benign text must survive
    for s in ["git push origin main", "TOKEN_LIMIT = 4096", "API_KEY=$ANTHROPIC_API_KEY", "password_field = form.get('x')"]:
        out, found = redact(s)
        assert not found, (s, found, out)
    # idempotent
    once, _ = redact(cases["keyword_secret"])
    twice, f2 = redact(once)
    assert once == twice and not f2
    print("redact self-test OK")
