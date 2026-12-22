from collections import deque
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from pathlib import Path


# --------------------------------------------------
# Sliding Window Rate Limiter
# --------------------------------------------------

class SlidingWindowLimiter:

    def __init__(self, maximum=30, window=60):
        self.maximum = maximum
        self.window = window
        self.requests = {}
        self.lock = Lock()

    def allow(self, key):
        now = monotonic()

        with self.lock:
            timestamps = self.requests.setdefault(
                key, deque()
            )

            while timestamps and now - timestamps[0] >= self.window:
                timestamps.popleft()

            if len(timestamps) >= self.maximum:
                return False

            timestamps.append(now)
            return True

    def admit(self, key):
        now = monotonic()

        with self.lock:
            timestamps = self.requests.setdefault(
                key, deque()
            )

            while timestamps and now - timestamps[0] >= self.window:
                timestamps.popleft()

            if len(timestamps) >= self.maximum:
                wait = self.window - (
                    now - timestamps[0]
                )

                return False, max(1, int(wait) + 1)

            timestamps.append(now)
            return True, 0


# --------------------------------------------------
# Origin Validation
# --------------------------------------------------

def origin_allowed(origin, sec_fetch_site, expected_origin):

    if sec_fetch_site == "cross-site":
        return False

    if origin == "null":
        return sec_fetch_site == "same-origin"

    if origin:
        try:
            supplied = urlsplit(origin)
            expected = urlsplit(expected_origin)

            return (
                supplied.scheme == expected.scheme
                and supplied.hostname == expected.hostname
                and supplied.port == expected.port
                and supplied.username is None
                and supplied.password is None
            )

        except ValueError:
            return False

    return sec_fetch_site in (
        None,
        "",
        "same-origin",
        "none"
    )


# --------------------------------------------------
# Private Storage Validation
# --------------------------------------------------

def ensure_private_storage(storage_root, static_folder):

    root = Path(storage_root).expanduser().resolve()
    static = Path(static_folder).expanduser().resolve()

    if (
        root == static
        or root in static.parents
        or static in root.parents
    ):
        raise ValueError(
            "Private storage must be separate from the static folder."
        )

    root.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700
    )

    root.chmod(0o700)

    return root


# --------------------------------------------------
# Security Headers
# --------------------------------------------------

def apply_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    return response