from .github_token import validate_github_token
from .aws_key import validate_aws_key
from .jwt_token import validate_jwt
from .pem_key import validate_pem
from .luhn import validate_luhn
from .supabase import validate_supabase_jwt
from .stripe import validate_stripe
from .presigned import validate_presigned_url

VALIDATORS = {
    "github_crc32": validate_github_token,
    "aws_account":  validate_aws_key,
    "jwt":          validate_jwt,
    "pem":          validate_pem,
    "luhn":         validate_luhn,
    "supabase_jwt": validate_supabase_jwt,
    "stripe":       validate_stripe,
    "presigned_url": validate_presigned_url,
}

def run_validator(name: str, value: str) -> dict:
    """
    Returns {"passed": bool, "details": str, "metadata": dict}
    """
    fn = VALIDATORS.get(name)
    if not fn:
        return {"passed": True, "details": "no validator", "metadata": {}}
    try:
        return fn(value)
    except Exception as e:
        return {"passed": False, "details": str(e), "metadata": {}}
