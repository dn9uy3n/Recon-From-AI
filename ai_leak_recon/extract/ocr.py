from __future__ import annotations


def ocr_image(image_bytes: bytes) -> str:
    """
    OCR image to extract text. Uses rapidocr-onnxruntime if available.
    Fallback: return empty string.
    """
    try:
        from rapidocr_onnxruntime import RapidOCR
        import numpy as np
        from PIL import Image
        import io
        engine = RapidOCR()
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        arr = np.array(img)
        result, _ = engine(arr)
        if not result:
            return ""
        return "\n".join(line[1] for line in result if line)
    except ImportError:
        return ""
    except Exception:
        return ""
