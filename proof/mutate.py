"""Puts one defect of 0.14.0 back into the code."""
import pathlib
import re
import sys


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for pattern, new, count in pairs:
        s, n = re.subn(pattern, new, s, flags=re.S)
        assert n == count, (path, pattern, n)
    p.write_text(s, encoding="utf-8", newline="\n")


ETH, SERIAL = "src/providers/ethernet/ethernet_provider.cpp", "src/providers/serial/serial_provider.cpp"
USB, BLUETOOTH = "src/providers/usb/usb_provider.cpp", "src/providers/bluetooth/bluetooth_provider.cpp"
for defect in sys.argv[1:]:
    if defect == "one-lock":
        for path in (ETH, SERIAL, BLUETOOTH):
            s = pathlib.Path(path).read_text(encoding="utf-8")
            edit(path, [(r"inst->io\.tx\b", "inst->io.rx", s.count("inst->io.tx"))])
        edit(USB, [(r"return \(endpoint & 0x80u\) != 0u \? in_mu : out_mu;", "return in_mu;", 1)])
    elif defect == "speed":
        edit(SERIAL, [(r"default: return std::nullopt;", "default: return B115200;", 1), (r"        case (?:2400|230400): return B\w+;\n", "", 2)])
    elif defect == "one-error":
        edit("src/core/c_api.cpp", [(r"if \(t_last_error\.context_id == id\) return t_last_error\.error;\n", "", 1)])
    elif defect == "signals":
        edit(ETH, [(r"        if \(pr < 0 && errno == EINTR\) continue; /\* a signal[^\n]*\n", "", 2)])
        edit(SERIAL, [(r"if \(ready < 0 && errno != EINTR\)", "if (ready < 0)", 1)])
    elif defect == "lost-packets":
        edit(USB, [(r"const IoWait wait\(deadline_ms == 0u \? 1000u : deadline_ms\);\n    while \(true\) \{.*?\n    \}\n", "return transfer(deadline_ms);\n", 1),
                   (r"            if \(urb_type != USBDEVFS_URB_TYPE_CONTROL && \(endpoint & 0x80u\) != 0u && urb\.actual_length > 0\) \{.*?\n            \}\n", "", 1)])
    else:
        raise SystemExit(defect)
    print(f"DEFECT_IS_BACK {defect}")
