from __future__ import annotations
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs


def validate_presigned_url(url: str) -> dict:
    """Check if S3/GCS presigned URL is still valid based on expiry params."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    # AWS S3 presigned
    amz_date = params.get("X-Amz-Date", params.get("x-amz-date", [None]))[0]
    amz_expires = params.get("X-Amz-Expires", params.get("x-amz-expires", [None]))[0]

    if amz_date and amz_expires:
        try:
            created = datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            expires_at = created.timestamp() + int(amz_expires)
            now = datetime.now(timezone.utc).timestamp()
            still_valid = now < expires_at
            return {
                "passed": True,
                "details": f"S3 presigned URL {'STILL VALID' if still_valid else 'expired'}",
                "metadata": {
                    "still_valid": still_valid,
                    "expires_at": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
                },
            }
        except Exception as e:
            return {"passed": True, "details": f"could not parse expiry: {e}", "metadata": {}}

    # GCS signed URL
    exp = params.get("X-Goog-Expires", [None])[0]
    date = params.get("X-Goog-Date", [None])[0]
    if exp and date:
        try:
            created = datetime.strptime(date, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            expires_at = created.timestamp() + int(exp)
            now = datetime.now(timezone.utc).timestamp()
            still_valid = now < expires_at
            return {
                "passed": True,
                "details": f"GCS signed URL {'STILL VALID' if still_valid else 'expired'}",
                "metadata": {"still_valid": still_valid},
            }
        except Exception:
            pass

    return {"passed": True, "details": "presigned URL (expiry unknown)", "metadata": {"still_valid": None}}
