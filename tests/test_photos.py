import unittest
from io import BytesIO
from unittest.mock import patch

from PIL import Image, PngImagePlugin

from fieldjournal.photos import PhotoError, sanitize_photo


def picture(mode, size, color, format, **options):
    output = BytesIO()
    with Image.new(mode, size, color) as image:
        image.save(output, format, **options)
    return output.getvalue()


class PhotoSanitizationTests(unittest.TestCase):
    def test_jpeg_orientation_applied_without_retaining_exif_gps_or_comments(self) -> None:
        exif = Image.Exif()
        exif[274] = 6
        exif[270] = "PRIVATE_DESCRIPTION"
        exif[34853] = {1: "N", 2: (1, 2, 3)}
        raw = picture(
            "RGB", (20, 10), "red", "JPEG", exif=exif,
            comment=b"PRIVATE_COMMENT", icc_profile=b"PRIVATE_PROFILE",
        )
        with Image.open(BytesIO(raw)) as original:
            self.assertIn(34853, original.getexif())
            self.assertIn("comment", original.info)
            self.assertIn("icc_profile", original.info)
        clean = sanitize_photo(raw)
        self.assertEqual((clean.width, clean.height), (10, 20))
        with Image.open(BytesIO(clean.jpeg)) as image:
            self.assertEqual((image.format, image.mode, image.size), ("JPEG", "RGB", (10, 20)))
            self.assertFalse(image.getexif())
            self.assertTrue({"exif", "comment", "icc_profile", "xmp"}.isdisjoint(image.info))
        self.assertNotIn(b"PRIVATE_", clean.jpeg)

    def test_png_text_removed_and_transparency_flattened(self) -> None:
        metadata = PngImagePlugin.PngInfo()
        metadata.add_itxt("XML:com.adobe.xmp", "PRIVATE_XMP")
        metadata.add_text("Comment", "PRIVATE_COMMENT")
        raw = picture("RGBA", (16, 8), (255, 0, 0, 0), "PNG", pnginfo=metadata)
        clean = sanitize_photo(raw)
        with Image.open(BytesIO(clean.jpeg)) as image:
            self.assertEqual(image.getpixel((5, 5)), (255, 255, 255))
            self.assertNotIn("xmp", image.info)
        self.assertNotIn(b"PRIVATE_", clean.jpeg)

    def test_rejects_animation_unsupported_format_and_invalid_data(self) -> None:
        with Image.new("RGB", (3, 3), "blue") as image, Image.new("RGB", (3, 3), "red") as second:
            animated = BytesIO()
            image.save(animated, "PNG", save_all=True, append_images=[second], duration=500)
        jpeg = picture("RGB", (10, 10), "blue", "JPEG")
        for raw in (
            picture("RGB", (3, 3), "blue", "GIF"), animated.getvalue(), jpeg[:-32], b"not a photo", b"",
        ):
            with self.subTest(size=len(raw)), self.assertRaises(PhotoError):
                sanitize_photo(raw)

    def test_rejects_byte_side_and_pixel_limit_violations(self) -> None:
        raw = picture("RGB", (20, 10), "red", "PNG")
        for name, limit in (("MAX_PHOTO_BYTES", 10), ("MAX_PHOTO_SIDE", 19), ("MAX_PHOTO_PIXELS", 199)):
            with self.subTest(limit=name), patch(f"fieldjournal.photos.{name}", limit):
                with self.assertRaises(PhotoError):
                    sanitize_photo(raw)
