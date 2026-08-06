def validate_luhn(number: str) -> dict:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13:
        return {"passed": False, "details": "too short", "metadata": {}}
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    passed = (total % 10 == 0)
    return {"passed": passed, "details": "Luhn " + ("ok" if passed else "fail"), "metadata": {}}
