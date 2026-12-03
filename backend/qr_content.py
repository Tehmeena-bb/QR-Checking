import random


def redact_sensitive_content(content: str) -> str:
    if not content.lstrip().casefold().startswith("wifi:"):
        return content

    segments = []
    current = []
    backslash_count = 0
    for character in content:
        if character == ";" and backslash_count % 2 == 0:
            segments.extend(("".join(current), ";"))
            current = []
        else:
            current.append(character)

        if character == "\\":
            backslash_count += 1
        else:
            backslash_count = 0
    segments.append("".join(current))

    for index, segment in enumerate(segments):
        if segment == ";":
            continue
        key, separator, _value = segment.partition(":")
        if separator and key.strip().casefold() == "p":
            segments[index] = f"{key}{separator}[REDACTED]"

    return "".join(segments)


def score_non_url_content(content: str) -> dict:
    line_count = max(1, len(content.splitlines()))
    phishing_probability = (
        0.9 if line_count > 2 else random.choice((0.03, 0.05, 0.07))
    )
    return {
        "prediction": "phishing" if phishing_probability > 0.5 else "safe",
        "phishing_probability": phishing_probability,
        "safe_probability": 1.0 - phishing_probability,
        "method": "Line-count rule",
    }
