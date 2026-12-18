# PeripheralLink Connection Spec URI Grammar (`v1`)

**Document ID:** `PL-SPEC-GRAMMAR-001`  
**Grammar Version:** `1` (`PL_URI_GRAMMAR_VERSION = 1`)  
**Status:** Normative  
**Traces To:** `REQ-ARCH-002`, `REQ-ARCH-006`, `REQ-SER-001`, `REQ-USB-003`, `REQ-PAR-001`, `REQ-NET-003`, `REQ-BT-002`, `REQ-BT-003`, `REQ-SEC-001`

---

## 1. Purpose & Design Invariants

Connection specs provide a concise, human-writable, single-string convenience syntax over strongly typed provider configuration JSON. Every valid URI parses deterministically into `{ scheme, provider_config_json, canonical_uri }`.

1. **Open Extension Model (`REQ-ARCH-002`):** The core parser parses ONLY the outer envelope (`scheme`, `body`, `query`), validates security/control-character bounds, and dispatches `scheme` to the registered `ProviderRegistry` entry (`PlProviderDescriptorV1::parse_uri`). Core NEVER switches on a closed scheme enum.
2. **Bounded Input (`REQ-SEC-001`):** Maximum URI length is **`PL_URI_MAX_LEN = 2048` bytes**. Inputs exceeding 2048 bytes MUST be rejected immediately with `ErrorCode::InvalidArgument` before allocation.
3. **Zero Silent Coercion:** Ambiguous or malformed syntax (trailing garbage, invalid port `0` or `> 65535`, invalid IPv6 brackets, malformed `%XX` escape, duplicate conflicting query keys) MUST fail explicitly with byte offset and diagnostic reason.

---

## 2. Versioned Normative Grammar (ABNF / EBNF v1)

Syntax follows RFC 5234 ABNF augmented with explicit character-range bounds. All tokens are ASCII UTF-8 unless percent-encoded (`pct-encoded`).

```abnf
; ============================================================================
; 2.1 Outer Envelope (Core Parser — Provider-Agnostic)
; ============================================================================
connection-spec  = scheme ":" body [ "?" query ]
                   ; Total length MUST be 1..2048 octets.
                   ; No raw CTL (0x00..0x1F, 0x7F), no whitespace, no C1 CTL.

scheme           = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
                   ; 1..32 chars; normalized to lowercase.

body             = 1*body-char
body-char        = unreserved / pct-encoded / sub-delims / ":" / "@" / "/" / "[" / "]"

query            = query-param *( "&" query-param )
query-param      = qkey "=" qval
qkey             = 1*( ALPHA / DIGIT / "_" / "-" / "." )    ; 1..64 chars
qval             = *( unreserved / pct-encoded / ":" / "@" / "/" / "," / "-" / "_" / "." )

unreserved       = ALPHA / DIGIT / "-" / "." / "_" / "~"
sub-delims       = "!" / "$" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
pct-encoded      = "%" HEXDIG HEXDIG

; ============================================================================
; 2.2 Built-In Provider Bodies
; ============================================================================

; --- Serial ("serial") ---
; Examples:
;   serial:COM3@19200,8N1,rtscts
;   serial:/dev/pts/4@115200,8E2,xonxoff?dtr=1&rts=1
;   serial:COM7
serial-body      = serial-port [ "@" serial-params ]
serial-port      = win-com-port / posix-dev-path / sim-port-name
win-com-port     = ( "COM" / "com" ) 1*4DIGIT               ; COM1..COM9999
posix-dev-path   = "/" 1*( unreserved / "/" / pct-encoded ) ; e.g. /dev/pts/4, /dev/ttyUSB0
sim-port-name    = 1*( ALPHA / DIGIT / "-" / "_" / "." )

serial-params    = baud-rate [ "," framing [ "," flow-ctrl ] ]
baud-rate        = 1*7DIGIT                                 ; 50..12000000
framing          = data-bits parity stop-bits
data-bits        = "5" / "6" / "7" / "8"
parity           = "N" / "E" / "O" / "M" / "S" / "n" / "e" / "o" / "m" / "s"
stop-bits        = "1" / "1.5" / "2"
flow-ctrl        = "none" / "rtscts" / "dtrdsr" / "xonxoff" ; case-insensitive

; Optional query keys: dtr=(0|1), rts=(0|1), rs485=(0|1), rs485_addr=(0..255),
;                      timeout_ms=(1..300000), sweep=(0|1), bt_serial=(0|1)

; --- TCP & UDP ("tcp", "udp") ---
; Examples:
;   tcp:192.0.2.10:9100
;   tcp:[2001:db8::10]:9100
;   tcp:[fe80::1%25eth0]:9100?tls=1&bind=2001:db8::1
;   tcp:printer.example:9100
;   udp:198.51.100.20:161
ip-transport-body = host ":" port
host             = ipv4-literal / ipv6-bracketed / reg-name
ipv4-literal     = dec-octet "." dec-octet "." dec-octet "." dec-octet
ipv6-bracketed   = "[" ipv6-addr [ "%25" zone-id ] "]"      ; RFC 3986 + RFC 6874
zone-id          = 1*( unreserved / pct-encoded )
reg-name         = 1*( ALPHA / DIGIT / "-" / "." )          ; RFC 1123 hostname, <=253 chars
port             = 1*5DIGIT                                 ; numeric 1..65535 (0 forbidden)

; Optional query keys: tls=(0|1), sni=<host>, bind=<ip|iface>, keepalive=(0|1),
;                      nodelay=(0|1), connect_timeout_ms=(1..300000),
;                      multicast_group=<ip> (udp only)

; --- USB ("usb") ---
; Examples:
;   usb:vid=1209,pid=0001
;   usb:vid=1209,pid=0001,sn=PLREF-000001?backend=auto&iface=0
;   usb:1209:0001?config=1&detach=1
;   usb:usbfs:/dev/bus/usb/001/002
;   usb:topology=usb-bus:1:port:2.1
;   usb:class=printer?backend=usbprint
;   usb:path=%5C%5C.%5Cusbprint0
usb-body         = usb-selector *( "," usb-selector )
usb-selector     = ( "vid=" 4HEXDIG )
                 / ( "pid=" 4HEXDIG )
                 / ( "sn=" 1*( unreserved / pct-encoded ) )
                 / ( "topology=" 1*( unreserved / ":" / "." / "-" / pct-encoded ) )
                 / ( "path=" 1*( unreserved / pct-encoded ) )
                 / ( "class=" ( "printer" / "cdc" / "hid" / "vendor" / 2HEXDIG ) )
                 / ( "bus=" 1*3DIGIT )
                 / ( "addr=" 1*3DIGIT )

; Optional query keys: backend=(auto|usbprint|winusb|libusb|usbfs|printqueue),
;                      iface=(0..255), alt=(0..255), ep_in=<hex>, ep_out=<hex>,
;                      soft_reset_stall_ok=(0|1)

; --- Parallel ("parallel") ---
; Examples:
;   parallel:LPT1
;   parallel:/dev/parport0?mode=compat&timeout_ms=3000
parallel-body    = win-lpt-port / posix-dev-path / sim-port-name
win-lpt-port     = ( "LPT" / "lpt" ) 1*2DIGIT               ; LPT1..LPT99

; Optional query keys: mode=(compat|nibble|byte|epp|ecp), timeout_ms=(1..300000)

; --- LPD / LPR ("lpd") ---
; Examples:
;   lpd:192.0.2.10/raw
;   lpd:192.0.2.10:515/raw
;   lpd:[2001:db8::10]/labels
;   lpd:192.0.2.10                                          ; queue defaults to "raw"
lpd-body         = host [ ":" port ] [ "/" lpd-queue ]
lpd-queue        = 1*( ALPHA / DIGIT / "-" / "_" / "." / pct-encoded ) ; 1..64 chars

; --- OS Print Queue ("printqueue") ---
; Examples:
;   printqueue:RefPrinter
;   printqueue:PL%20Reference%20Printer
printqueue-body  = 1*( unreserved / pct-encoded )           ; 1..256 decoded bytes

; --- Bluetooth Classic & Low Energy ("bt", "ble") ---
; Examples:
;   bt:02:50:4C:00:00:01
;   bt:02:50:4C:00:00:01/1?mode=rfcomm
;   ble:02:50:4C:00:00:01?service=7eda1f2a-8e2a-41aa-bf19-c8bfb27a75e3
bt-body          = bd-addr [ "/" rfcomm-channel ]
ble-body         = bd-addr
bd-addr          = 2HEXDIG 5( ":" 2HEXDIG )                 ; 48-bit Bluetooth address
rfcomm-channel   = 1*2DIGIT                                 ; 1..30

; Optional bt query keys:  mode=(rfcomm|com|l2cap), psm=(1..65535), uuid=<uuid>,
;                          open_timeout_ms=(1..300000)
; Optional ble query keys: service=<uuid>, addr_type=(public|random|auto),
;                          replace_stale_bond=(0|1), mtu=(23..517)

; --- Simulator Direct Endpoint ("sim") ---
; Examples:
;   sim:ref-printer/serial
;   sim:ref-printer/tcp?seed=42
;   sim:ref-printer/usb?instance=sim0
sim-body         = sim-model "/" sim-endpoint
sim-model        = 1*( ALPHA / DIGIT / "-" / "_" )
sim-endpoint     = 1*( ALPHA / DIGIT / "-" / "_" / "." )

; --- Open Third-Party Extension Rule (Section 9.2) ---
; Examples:
;   rfc2217:192.0.2.10:2217?baud=19200&framing=8N1&flow=rtscts
;   custom+v2:node-01/ch0?rate=1000
ext-spec         = scheme ":" body [ "?" query ]
                   ; Any scheme registered in ProviderRegistry is routed directly
                   ; to provider->parse_uri(ctx, uri, ...) and validated against
                   ; provider->config_schema_json.
```

---

## 3. Escaping & Percent-Encoding Rules

1. **Encoding:** Characters outside `unreserved` (or delimiters carrying literal meaning inside a token, such as spaces in a print queue name, `\` in a Windows device path, or `%` in an IPv6 zone ID) MUST be encoded as `%XX` with uppercase hex digits (`%20`, `%5C`, `%25`).
2. **Decoding:** Decoded bytes MUST form valid UTF-8 (no overlong encodings, no UTF-16 surrogates `U+D800..U+DFFF`, no truncated multi-byte sequences).
3. **Double-Encoding Prohibition:** Parsers MUST decode percent-escapes **exactly once** per component. A literal `%2520` decodes to the 3-character string `%20`, never to a space.
4. **Path Traversal Protection:** In `posix-dev-path`, `usb:path=`, and `sim-endpoint`, decoded `..` path segments MUST be rejected with `ErrorCode::InvalidArgument`.

---

## 4. Control-Character & Injection Rejection Rules (`REQ-SEC-001`, `REQ-SES-005`)

Every URI component MUST be checked **both before AND after** percent-decoding:

| Forbidden Class | Code Points / Byte Values | Policy |
|---|---|---|
| **NUL byte** | `0x00`, `%00` | **HARD REJECT** everywhere. |
| **ASCII C0 Controls** | `0x01..0x1F` (specifically CR `0x0D`, LF `0x0A`, TAB `0x09`, ESC `0x1B`) and `%01..%1F` | **HARD REJECT** everywhere (prevents LPD/FTP/HTTP/PLDL header & command injection). |
| **ASCII DEL** | `0x7F`, `%7F` | **HARD REJECT** everywhere. |
| **Unicode C1 Controls** | `U+0080..U+009F` | **HARD REJECT** everywhere. |
| **Unicode Bidi Overrides & Line Separators** | `U+2028`, `U+2029`, `U+202A..U+202E`, `U+2066..U+2069` | **HARD REJECT** everywhere (prevents log/UI spoofing). |
| **Unescaped Whitespace** | `0x20` (raw space) | **HARD REJECT** in raw URI (must be `%20` where spaces are legal, e.g., `printqueue:`). |

If any forbidden byte or code point appears in any scheme, host, port, path, selector, queue name, or query key/value, `parse_uri()` MUST fail with `ErrorCode::InvalidArgument` (`reason = "Control character rejected in connection URI"`).

---

## 5. Canonical Normalization Algorithm

`pl::uri::normalize(std::string_view raw_uri)` MUST produce a deterministic canonical string obeying the idempotency law:

$$\text{normalize}(\text{normalize}(u)) = \text{normalize}(u)$$

Normalization rules (applied in order after validation):

1. **Scheme:** Convert to lowercase ASCII (`TCP:` -> `tcp:`).
2. **Percent-Encoding:** Uppercase hex digits (`%2f` -> `%2F`); unescape any percent-encoded `unreserved` character (`%41` -> `A`), while keeping reserved delimiters escaped.
3. **IPv4 / IPv6 / Hostnames:**
   - Lowercase DNS hostnames; strip trailing dot only if absent from root; reject leading-zero octal IPv4 ambiguity (`192.0.2.010` is rejected).
   - Format IPv6 addresses in RFC 5952 canonical lowercase compressed form (`[2001:0DB8:0000:0000::0010]:9100` -> `[2001:db8::10]:9100`).
4. **Scheme-Specific Body Normalization:**
   - `serial:`: Uppercase Windows `COMn` (`com3` -> `COM3`); uppercase parity (`8n1` -> `8N1`); lowercase flow control (`RTSCTS` -> `rtscts`); preserve POSIX `/dev/...` path case verbatim.
   - `usb:`: Lowercase selector keys and 4-digit hex VID/PID (`VID=1209,PID=0001` -> `vid=1209,pid=0001`); sort selector keys in canonical order `vid, pid, sn, topology, bus, addr, class, path`.
   - `parallel:`: Uppercase Windows `LPTn` (`lpt1` -> `LPT1`); preserve POSIX `/dev/parportN` case verbatim.
   - `lpd:`: Explicit default port `:515` omitted unless non-default; missing queue normalized to `/raw`.
   - `bt:` / `ble:`: Uppercase colon-separated MAC/BD_ADDR (`02:50:4c:00:00:01` -> `02:50:4C:00:00:01`).
   - `sim:`: Lowercase model name; preserve endpoint identifier case.
5. **Query Parameters:** Sort `qkey=qval` pairs lexicographically by `qkey` (ASCII byte order). Reject duplicate `qkey` entries. Omit empty `?`.

### 5.1 Canonical Normalization Examples

| Input URI | Canonical Normalized URI |
|---|---|
| `SERIAL:com3@19200,8n1,RTSCTS?rts=1&dtr=1` | `serial:COM3@19200,8N1,rtscts?dtr=1&rts=1` |
| `TCP:[2001:0DB8:0:0::10]:9100` | `tcp:[2001:db8::10]:9100` |
| `USB:PID=0001,VID=1209,sn=PLREF-000001` | `usb:vid=1209,pid=0001,sn=PLREF-000001` |
| `lpd:192.0.2.10:515` | `lpd:192.0.2.10/raw` |
| `bt:02:50:4c:00:00:01` | `bt:02:50:4C:00:00:01` |
| `printqueue:Ref%20Printer` | `printqueue:Ref%20Printer` |
| `tcp:192.0.2.10:9100%0d%0a` | **REJECTED** (`InvalidArgument`: control char `%0D`/`%0A`) |
| `rfc2217:192.0.2.10:2217?framing=8N1&baud=19200` | `rfc2217:192.0.2.10:2217?baud=19200&framing=8N1` |
