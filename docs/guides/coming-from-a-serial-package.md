# Coming from a Package for Serial Ports

Many programs talk to their device with a Python package that opens serial ports. This page shows what changes if such a program uses the `peripherallink` package instead. The program stays as short as it was, and the same code then reaches the device over a network, USB or Bluetooth too, and is [tested without the device](../../README.md#testing-your-program-without-the-device).

The wheel and the commands that install it are in the [README](../../README.md#python-example).

## The Same Program Twice

It asks a scale for the weight. With a package for serial ports, it looks like this:

<!-- pl-not-run: stands for any package that opens serial ports, and is the code of none -->
```python
port = serial_package.Port("COM3", 9600, timeout=2)
port.write(b"W\r\n")
line = port.read_until(b"\r\n")
if not line.endswith(b"\r\n"):
    raise TimeoutError("the scale has not answered")
print(line.decode().strip())
port.close()
```

With `peripherallink`:

<!-- pl-guide:file weigh.py -->
```python
import sys

import peripherallink

# On Linux and macOS, a serial port has a name such as serial:/dev/ttyUSB0@9600,8N1,none.
address = sys.argv[1] if len(sys.argv) > 1 else "serial:COM3@9600,8N1,none"

with peripherallink.open(address) as scale:
    scale.write(b"W\r\n")
    print(scale.read_until(b"\r\n", timeout=2).decode().strip())
```

## What Is Different

- **The address says everything.** The speed, the data bits, the parity, the stop bits and the flow control (`none`, `rtscts`, `xonxoff` or `dtrdsr`) are a part of it. `tcp:192.0.2.20:9100` in its place reaches a device in the network, and nothing else in the program changes.
- **Every call has its own time**, 5 seconds if you give none, and not the port one for all calls.
- **Too late is an error.** `read`, `read_until` and `read_exactly` never return less than they promise: they raise `peripherallink.Error` with the code `TIMEOUT`. What has come by then is not lost. The next read begins with it.
- **`read` returns what is there**, as soon as there is something, and does not wait until `size` bytes have come. For that there is `read_exactly`.
- **A write returns when the system has taken all of it.** `flush` waits until it has left the computer.
- **One thread can write while another one reads.** A read that waits holds no write up.

| To do this | with `peripherallink` |
| --- | --- |
| read up to the end of a line, or any other end | `device.read_until(b"\r\n")` |
| read one line after another | `for line in device.lines():` |
| read a number of bytes | `device.read_exactly(8)` |
| read what has come | `device.read()` |
| wait until all has been sent | `device.flush()` |
| set the outputs DTR and RTS | `device.dtr = False`, `device.rts = True` |
| read the inputs CTS and DSR | `device.cts`, `device.dsr` |
| send a break | `device.send_break(0.25)` |
| change the speed of an open port | `device.set_speed(115200)` |
| list the ports | `peripherallink.discover()` |

What a device cannot do is an `Error` with the code `UNSUPPORTED`. A network device has no DTR, for example, and neither has a terminal that a program has made.

A program with `asyncio` opens a device with `async with peripherallink.open_async(address) as device:`, and then has `await device.read_until(b"\r\n")` and `async for line in device.lines():`. It needs no thread of its own.

A program that has its own thread to read can end it with a short `timeout` in a loop: `close` waits for the call that is under way.
