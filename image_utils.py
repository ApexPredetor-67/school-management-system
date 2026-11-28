"""Image helpers that do not depend on Flask or the database (so they can be unit-tested)."""
import io


def process_avatar(raw, size=512, max_pixels=40_000_000):
    """Centre-crop an uploaded picture to a square and return `size` x `size` JPEG bytes.

    Raises ValueError with a friendly message for anything that is not a usable JPG/PNG/WEBP.
    """
    try:
        from PIL import Image, ImageOps
    except Exception:
        raise ValueError('Image processing is unavailable on this server.')
    Image.MAX_IMAGE_PIXELS = max_pixels            # refuse decompression bombs
    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception:
        raise ValueError('That file is not a valid image. Use JPG, PNG or WEBP.')
    if (img.format or '').upper() not in {'JPEG', 'MPO', 'PNG', 'WEBP'}:
        raise ValueError('Use a JPG, PNG or WEBP image.')
    img = ImageOps.exif_transpose(img)             # phone photos: respect the camera rotation
    if min(img.size) < 64:
        raise ValueError('That picture is too small. Use one that is at least 64 x 64 pixels.')
    if img.mode in ('RGBA', 'LA', 'P'):            # flatten transparency onto white
        img = img.convert('RGBA')
        bg = Image.new('RGB', img.size, (255, 255, 255))
        bg.paste(img, mask=img.split()[-1])
        img = bg
    else:
        img = img.convert('RGB')
    side = min(img.size)
    left, top = (img.width - side) // 2, (img.height - side) // 2
    img = img.crop((left, top, left + side, top + side)).resize((size, size), Image.LANCZOS)
    out = io.BytesIO()
    img.save(out, 'JPEG', quality=88, optimize=True)
    return out.getvalue()
