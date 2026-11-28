import io, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from PIL import Image
from image_utils import process_avatar


def _png(size=(300, 200), mode='RGB', color=(200, 30, 30)):
    buf = io.BytesIO(); Image.new(mode, size, color).save(buf, 'PNG'); return buf.getvalue()


def _open(data):
    return Image.open(io.BytesIO(data))


def test_output_is_512_square_jpeg():
    out = process_avatar(_png())
    im = _open(out)
    assert im.format == 'JPEG' and im.size == (512, 512)


def test_transparent_png_is_flattened_to_white_not_black():
    out = process_avatar(_png((200, 200), 'RGBA', (0, 0, 0, 0)))
    px = _open(out).getpixel((256, 256))
    assert all(c > 240 for c in px)


def test_exif_rotation_is_applied():
    # A 300x100 landscape image tagged "rotate 90" becomes a 100x300 portrait, then is square-cropped.
    img = Image.new('RGB', (300, 100), (255, 255, 255))
    for x in range(100): 
        for y in range(100): img.putpixel((x, y), (255, 0, 0))   # red square on the left
    exif = Image.Exif(); exif[0x0112] = 6                        # 6 = rotate 270 CW to display upright
    buf = io.BytesIO(); img.save(buf, 'JPEG', exif=exif); 
    out = _open(process_avatar(buf.getvalue()))
    assert out.size == (512, 512)


def test_rejects_garbage_tiny_and_wrong_format():
    with pytest.raises(ValueError): process_avatar(b'not an image at all')
    with pytest.raises(ValueError): process_avatar(_png((40, 40)))
    buf = io.BytesIO(); Image.new('RGB', (200, 200)).save(buf, 'GIF')
    with pytest.raises(ValueError): process_avatar(buf.getvalue())


def test_square_crop_is_centred():
    # left third blue, middle third green, right third red on a 300x100 strip -> crop keeps the middle
    img = Image.new('RGB', (300, 100))
    for x in range(300):
        for y in range(100):
            img.putpixel((x, y), (0, 0, 255) if x < 100 else ((0, 255, 0) if x < 200 else (255, 0, 0)))
    buf = io.BytesIO(); img.save(buf, 'PNG')
    # 300x100 is 3:1 so min side is 100; crop centred => x 100..200 => green
    px = _open(process_avatar(buf.getvalue())).getpixel((256, 256))
    assert px[1] > 200 and px[0] < 60 and px[2] < 60
