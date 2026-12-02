import cv2
import numpy as np


class QRImageError(ValueError):
    pass


def decode_qr_image(image_bytes: bytes) -> str | None:
    if not image_bytes:
        raise QRImageError("The uploaded image is empty.")

    image_array = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    if image is None:
        raise QRImageError("This file is not a readable image. Try a PNG or JPEG image.")

    detector = cv2.QRCodeDetector()
    content, _, _ = detector.detectAndDecode(image)
    if content.strip():
        return content.strip()

    found, decoded_contents, _, _ = detector.detectAndDecodeMulti(image)
    if found:
        for decoded_content in decoded_contents:
            if decoded_content.strip():
                return decoded_content.strip()
    return None
