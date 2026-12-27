"""Writes a copy of the wheel whose devices each lose some memory when they are closed."""
import pathlib, sys, zipfile

wheel, out, size = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
out.mkdir(parents=True)
planted = f"\n\n_lost = []\n_close = Device.close\n\ndef _losing_close(self):\n    _lost.append(bytearray({size}))\n    _close(self)\n\nDevice.close = _losing_close\n"
with zipfile.ZipFile(wheel) as a, zipfile.ZipFile(out / wheel.name, "w", zipfile.ZIP_DEFLATED) as b:
    for item in a.infolist():
        data = a.read(item)
        if item.filename == "peripherallink/__init__.py":
            data += planted.encode()
        b.writestr(item, data)
