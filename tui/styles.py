MUTED = "$foreground-muted"
VERDICT_TOKEN = {"MALICIOUS": "error", "SUSPICIOUS": "warning", "BENIGN": "success"}


def verdict_style(label: str) -> str:
    token = VERDICT_TOKEN.get(label)
    return f"bold ${token}" if token else MUTED
