import re
from urllib.parse import urlsplit


MAX_URL_LENGTH = 2048
_BARE_DOMAIN = re.compile(r"^(?:www\.)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:[/:?#].*)?$")


class InvalidURL(ValueError):
    pass


def normalize_web_url(value: str) -> str:
    if not isinstance(value, str):
        raise InvalidURL("Enter a web address to analyze.")

    candidate = value.strip()
    if not candidate:
        raise InvalidURL("Enter a web address to analyze.")
    if len(candidate) > MAX_URL_LENGTH:
        raise InvalidURL(f"Web addresses must be {MAX_URL_LENGTH} characters or fewer.")
    if any(ord(character) < 32 or ord(character) == 127 for character in candidate):
        raise InvalidURL("The web address contains unsupported control characters.")

    if not re.match(r"^https?://", candidate, flags=re.IGNORECASE):
        if not _BARE_DOMAIN.fullmatch(candidate):
            raise InvalidURL("Enter a valid HTTP/HTTPS web address, such as example.com.")
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise InvalidURL("The web address has an invalid host or port.") from error

    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        raise InvalidURL("Only valid HTTP and HTTPS web addresses can be analyzed.")
    if any(character.isspace() for character in candidate):
        raise InvalidURL("The web address must not contain spaces.")

    return candidate
