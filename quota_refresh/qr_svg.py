"""Pure-Python ISO/IEC 18004 QR Code (Byte mode, ECC Level M) to inline SVG / data URI.

Zero third-party dependencies. Compatible with strict `img-src data:` CSP without modifying
`DEFAULT_CSP` or loading external assets.
"""
import base64
import re


# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D), generator alpha = 2.
def _build_gf_tables():
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        log[val] = i
        val <<= 1
        if val & 0x100:
            val ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return tuple(exp), tuple(log)


_GF_EXP, _GF_LOG = _build_gf_tables()

# ISO/IEC 18004 Table E.1 alignment pattern center coordinates for Versions 1..15.
_ALIGNMENT_CENTERS = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
    15: (6, 26, 48, 70),
}

# ISO/IEC 18004 Table 9 for ECC Level M (ec_indicator = 0b00):
# version -> (ec_codewords_per_block, ((num_blocks, data_codewords_per_block), ...))
_ECC_M_BLOCKS = {
    1: (10, ((1, 16),)),
    2: (16, ((1, 28),)),
    3: (26, ((1, 44),)),
    4: (18, ((2, 32),)),
    5: (24, ((2, 43),)),
    6: (16, ((4, 27),)),
    7: (18, ((4, 31),)),
    8: (22, ((2, 38), (2, 39))),
    9: (22, ((3, 36), (2, 37))),
    10: (26, ((4, 43), (1, 44))),
    11: (30, ((1, 50), (4, 51))),
    12: (22, ((6, 36), (2, 37))),
    13: (22, ((8, 37), (1, 38))),
    14: (24, ((4, 40), (5, 41))),
    15: (24, ((5, 41), (5, 42))),
}

_FORMAT_EC_BITS_M = 0b00
_FORMAT_POLY = 0x537
_FORMAT_MASK = 0x5412
_VERSION_POLY = 0x1F25

_MASK_FNS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: ((r * c) % 2) + ((r * c) % 3) == 0,
    lambda r, c: (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
    lambda r, c: (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
)


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree):
    poly = [1]
    for i in range(degree):
        factor = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for idx, coeff in enumerate(poly):
            nxt[idx] ^= coeff
            nxt[idx + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def _rs_remainder(data, ec_len):
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for i in range(ec_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _data_capacity_bytes(version):
    _ec_len, groups = _ECC_M_BLOCKS[version]
    total_cw = sum(count * data_cw for count, data_cw in groups)
    count_bits = 8 if version <= 9 else 16
    # 4-bit Byte mode indicator + count_bits character count header.
    return (total_cw * 8 - 4 - count_bits) // 8


def _select_version(byte_len):
    for version in range(1, 16):
        if byte_len <= _data_capacity_bytes(version):
            return version
    raise ValueError(f"QR payload too long ({byte_len} bytes; maximum supported is {_data_capacity_bytes(15)} bytes)")


def _encode_data_codewords(payload_bytes, version):
    _ec_len, groups = _ECC_M_BLOCKS[version]
    total_data_cw = sum(count * data_cw for count, data_cw in groups)
    total_bits = total_data_cw * 8
    count_bits = 8 if version <= 9 else 16

    bits = []

    def append_bits(value, length):
        for shift in range(length - 1, -1, -1):
            bits.append((value >> shift) & 1)

    append_bits(0b0100, 4)  # Byte mode indicator
    append_bits(len(payload_bytes), count_bits)
    for b in payload_bytes:
        append_bits(b, 8)

    # Terminator (up to 4 zero bits) and pad to byte boundary.
    term = min(4, total_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8:
        bits.append(0)

    codewords = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        codewords.append(val)

    pad_cycle = (0xEC, 0x11)
    idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_cycle[idx & 1])
        idx += 1
    return codewords


def _interleave_blocks(data_codewords, version):
    ec_len, groups = _ECC_M_BLOCKS[version]
    data_blocks = []
    ec_blocks = []
    pos = 0
    for count, data_cw in groups:
        for _ in range(count):
            blk = data_codewords[pos:pos + data_cw]
            pos += data_cw
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_len))

    max_data = max(len(b) for b in data_blocks)
    out = []
    for i in range(max_data):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            out.append(blk[i])
    return out


def _format_bits(mask_id):
    data = (_FORMAT_EC_BITS_M << 3) | (mask_id & 0x07)
    rem = data << 10
    for bit in range(14, 9, -1):
        if rem & (1 << bit):
            rem ^= _FORMAT_POLY << (bit - 10)
    return ((data << 10) | rem) ^ _FORMAT_MASK


def _version_bits(version):
    rem = version << 12
    for bit in range(17, 11, -1):
        if rem & (1 << bit):
            rem ^= _VERSION_POLY << (bit - 12)
    return (version << 12) | rem


def _make_function_matrix(version):
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_fn(r, c, dark):
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = bool(dark)
            is_func[r][c] = True

    # 3 Finder patterns + 1-module white separators.
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_core = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_fn(r, c, in_outer and (on_border or in_core))

    # Timing patterns (row 6 and col 6).
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        set_fn(6, i, dark)
        set_fn(i, 6, dark)

    # Alignment patterns (5x5) for Version >= 2.
    centers = _ALIGNMENT_CENTERS[version]
    for cr in centers:
        for cc in centers:
            # Skip overlap with the three finder patterns.
            if (cr <= 8 and cc <= 8) or (cr <= 8 and cc >= size - 9) or (cr >= size - 9 and cc <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_fn(cr + dr, cc + dc, dark)

    # Reserve format information strips around finders.
    for i in range(9):
        if i != 6:
            set_fn(8, i, False)
            set_fn(i, 8, False)
    for i in range(8):
        set_fn(8, size - 1 - i, False)
    for i in range(7):
        set_fn(size - 1 - i, 8, False)

    # Mandatory dark module at (row = 4 * version + 9, col = 8).
    set_fn(4 * version + 9, 8, True)

    # Reserve and write version information blocks for Version >= 7.
    if version >= 7:
        vbits = _version_bits(version)
        for bit_idx in range(18):
            dark = bool((vbits >> bit_idx) & 1)
            r = bit_idx // 3
            c = size - 11 + (bit_idx % 3)
            set_fn(r, c, dark)
            set_fn(c, r, dark)

    return modules, is_func


def _place_codewords(modules, is_func, codewords):
    size = len(modules)
    bit_stream = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append((cw >> shift) & 1)

    bit_idx = 0
    total_bits = len(bit_stream)
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    modules[r][c] = bool(bit_stream[bit_idx]) if bit_idx < total_bits else False
                    bit_idx += 1
        col -= 2
        upward = not upward


def _write_format_bits(modules, mask_id):
    size = len(modules)
    bits = _format_bits(mask_id)
    # Bit 14 is MSB, Bit 0 is LSB.
    # Copy 1 around top-left finder:
    # row 8: cols 0,1,2,3,4,5,7,8 hold bits 14..7; col 8 rows 7,5,4,3,2,1,0 hold bits 6..0.
    coords_a = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    for idx, (r, c) in enumerate(coords_a):
        modules[r][c] = bool((bits >> (14 - idx)) & 1)

    # Copy 2 along bottom-left (col 8, rows size-1..size-7 hold bits 14..8)
    # and top-right (row 8, cols size-8..size-1 hold bits 7..0).
    for i in range(7):
        modules[size - 1 - i][8] = bool((bits >> (14 - i)) & 1)
    for i in range(8):
        modules[8][size - 8 + i] = bool((bits >> (7 - i)) & 1)


def _apply_mask(base_modules, is_func, mask_id):
    size = len(base_modules)
    fn = _MASK_FNS[mask_id]
    grid = [row[:] for row in base_modules]
    for r in range(size):
        row = grid[r]
        func_row = is_func[r]
        for c in range(size):
            if not func_row[c] and fn(r, c):
                row[c] = not row[c]
    _write_format_bits(grid, mask_id)
    return grid


def _penalty_score(grid):
    size = len(grid)
    score = 0

    # Rule 1: 5+ consecutive same-colored modules in rows and columns.
    for r in range(size):
        row = grid[r]
        run_color = row[0]
        run_len = 1
        for c in range(1, size):
            if row[c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_color = row[c]
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    for c in range(size):
        run_color = grid[0][c]
        run_len = 1
        for r in range(1, size):
            if grid[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_color = grid[r][c]
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    # Rule 2: 2x2 blocks of the same color.
    for r in range(size - 1):
        row0 = grid[r]
        row1 = grid[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if v == row0[c + 1] == row1[c] == row1[c + 1]:
                score += 3

    # Rule 3: Finder-like 1:1:3:1:1 patterns preceded or followed by 4 white modules.
    pat_a = (True, False, True, True, True, False, True, False, False, False, False)
    pat_b = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(size):
        row = grid[r]
        for c in range(size - 10):
            seg = tuple(row[c:c + 11])
            if seg == pat_a or seg == pat_b:
                score += 40
    for c in range(size):
        col_vals = [grid[r][c] for r in range(size)]
        for r in range(size - 10):
            seg = tuple(col_vals[r:r + 11])
            if seg == pat_a or seg == pat_b:
                score += 40

    # Rule 4: Dark/light balance deviation from 50%.
    dark = sum(1 for row in grid for cell in row if cell)
    total = size * size
    deviation = abs(dark * 20 - total * 10) // total
    score += deviation * 10
    return score


def encode_qr(data):
    """Encode UTF-8 text or bytes into `(version, mask_id, matrix)` using ECC Level M."""
    if isinstance(data, str):
        payload = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        payload = bytes(data)
    else:
        raise TypeError("QR payload must be str or bytes")
    if not payload:
        raise ValueError("QR payload must not be empty")

    version = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, version)
    full_cw = _interleave_blocks(data_cw, version)
    base_modules, is_func = _make_function_matrix(version)
    _place_codewords(base_modules, is_func, full_cw)

    best_mask = 0
    best_grid = None
    best_score = None
    for mask_id in range(8):
        cand = _apply_mask(base_modules, is_func, mask_id)
        sc = _penalty_score(cand)
        if best_score is None or sc < best_score:
            best_score = sc
            best_mask = mask_id
            best_grid = cand
    return version, best_mask, best_grid


_HEX_COLOR_RE = re.compile(r"\A#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\Z", re.ASCII)


def _validate_hex_color(value, name):
    if not isinstance(value, str) or not _HEX_COLOR_RE.fullmatch(value):
        raise ValueError(
            f"Invalid SVG color for {name!r}: expected CSS hex color (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA)"
        )
    return value


def qr_svg(data, *, quiet_zone=4, dark="#000000", light="#ffffff"):
    """Render a standards-compliant QR Code as compact standalone SVG XML."""
    dark_hex = _validate_hex_color(dark, "dark")
    light_hex = _validate_hex_color(light, "light")
    border = max(4, int(quiet_zone))
    _ver, _mask, grid = encode_qr(data)
    size = len(grid)
    dim = size + 2 * border
    parts = []
    for r, row in enumerate(grid):
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                run = c - start
                parts.append(f"M{start + border},{r + border}h{run}v1h-{run}z")
            else:
                c += 1
    path_d = "".join(parts)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'<rect width="{dim}" height="{dim}" fill="{light_hex}"/>'
        f'<path d="{path_d}" fill="{dark_hex}"/>'
        "</svg>"
    )


def qr_svg_data_uri(data, *, quiet_zone=4, dark="#000000", light="#ffffff"):
    """Return a `data:image/svg+xml;base64,...` URI safe under `img-src data:` CSP."""
    svg = qr_svg(data, quiet_zone=quiet_zone, dark=dark, light=light)
    encoded = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"
