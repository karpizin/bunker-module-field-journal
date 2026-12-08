"""Normalize bounded observation photos without preserving source metadata."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO

from PIL import Image, ImageOps

MAX_PHOTO_BYTES = 8 * 1024 * 1024
MAX_PHOTO_SIDE = 6_000
MAX_PHOTO_PIXELS = 16_000_000
_FORMATS = ("JPEG", "PNG")


class PhotoError(ValueError):
    """The input cannot be processed as a supported observation photo."""


@dataclass(frozen=True)
class SanitizedPhoto:
    jpeg: bytes
    width: int
    height: int


def sanitize_photo(raw: bytes) -> SanitizedPhoto:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PHOTO_BYTES:
        raise PhotoError("photo must be nonempty bytes within the size limit")
    try:
        with Image.open(BytesIO(raw), formats=_FORMATS) as image:
            if max(image.size) > MAX_PHOTO_SIDE or image.width * image.height > MAX_PHOTO_PIXELS:
                raise PhotoError("photo dimensions exceed limits")
            if getattr(image, "is_animated", False):
                raise PhotoError("animated photos are not supported")
            image.verify()
        with Image.open(BytesIO(raw), formats=_FORMATS) as image:
            with ImageOps.exif_transpose(image) as oriented:
                # A new image carries pixels only, not Pillow's source info or encoder options.
                with Image.new("RGB", oriented.size, "white") as clean:
                    if oriented.has_transparency_data:
                        with oriented.convert("RGBA") as rgba, rgba.getchannel("A") as alpha:
                            clean.paste(rgba, mask=alpha)
                    else:
                        with oriented.convert("RGB") as rgb:
                            clean.paste(rgb)
                    output = BytesIO()
                    clean.save(output, format="JPEG", quality=90)
                    result = SanitizedPhoto(output.getvalue(), clean.width, clean.height)
    except PhotoError:
        raise
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError) as exc:
        raise PhotoError("invalid or unsupported JPEG/PNG photo") from exc
    if len(result.jpeg) > MAX_PHOTO_BYTES:
        raise PhotoError("normalized photo exceeds size limit")
    return result
