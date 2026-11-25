"""Minimal QR Code encoder (byte mode) for sharing a profile URL.

Standard library only. Supports versions 1-10 and the four error-correction
levels, which is far more capacity than a ``http://<lan-ip>:<port>/…`` URL
needs. The output is a plain matrix of ``True`` (dark) / ``False`` (light)
modules; :func:`render_ansi` draws it in a terminal with a real quiet zone so a
phone camera can scan it off the screen.

This exists instead of an optional ``qrencode`` dependency so ``vpngate share``
works on a stock install, including Windows.
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

__all__ = ["QrError", "encode", "render_ansi", "render_svg"]


class QrError(ValueError):
    """Raised when the payload does not fit the supported versions."""


#: Error-correction level -> the two-bit value used in the format field.
_ECL_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}

#: version -> level -> (EC codewords per block, ((block count, data codewords), ...))
#:
#: The second tuple is one entry per block group; versions with a single group
#: have one entry. These are the ISO/IEC 18004 Table 9 values for versions
#: 1-10, which is the range a URL ever needs.
_BLOCKS: Dict[int, Dict[str, Tuple[int, Tuple[Tuple[int, int], ...]]]] = {
    1: {
        "L": (7, ((1, 19),)),
        "M": (10, ((1, 16),)),
        "Q": (13, ((1, 13),)),
        "H": (17, ((1, 9),)),
    },
    2: {
        "L": (10, ((1, 34),)),
        "M": (16, ((1, 28),)),
        "Q": (22, ((1, 22),)),
        "H": (28, ((1, 16),)),
    },
    3: {
        "L": (15, ((1, 55),)),
        "M": (26, ((1, 44),)),
        "Q": (18, ((2, 17),)),
        "H": (22, ((2, 13),)),
    },
    4: {
        "L": (20, ((1, 80),)),
        "M": (18, ((2, 32),)),
        "Q": (26, ((2, 24),)),
        "H": (16, ((4, 9),)),
    },
    5: {
        "L": (26, ((1, 108),)),
        "M": (24, ((2, 43),)),
        "Q": (18, ((2, 15), (2, 16))),
        "H": (22, ((2, 11), (2, 12))),
    },
    6: {
        "L": (18, ((2, 68),)),
        "M": (16, ((4, 27),)),
        "Q": (24, ((4, 19),)),
        "H": (28, ((4, 15),)),
    },
    7: {
        "L": (20, ((2, 78),)),
        "M": (18, ((4, 31),)),
        "Q": (18, ((2, 14), (4, 15))),
        "H": (26, ((4, 13), (1, 14))),
    },
    8: {
        "L": (24, ((2, 97),)),
        "M": (22, ((2, 38), (2, 39))),
        "Q": (22, ((4, 18), (2, 19))),
        "H": (26, ((4, 14), (2, 15))),
    },
    9: {
        "L": (30, ((2, 116),)),
        "M": (22, ((3, 36), (2, 37))),
        "Q": (20, ((4, 16), (4, 17))),
        "H": (24, ((4, 12), (4, 13))),
    },
    10: {
        "L": (18, ((2, 68), (2, 69))),
        "M": (26, ((4, 43), (1, 44))),
        "Q": (24, ((6, 19), (2, 20))),
        "H": (28, ((6, 15), (2, 16))),
    },
}

#: Alignment-pattern centre coordinates for versions 1-10.
_ALIGNMENT = {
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
}

#: Remainder bits appended after the interleaved codewords.
_REMAINDER = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}


# ---------------------------------------------------------------------------
# GF(256) arithmetic and Reed-Solomon
# ---------------------------------------------------------------------------


def _gf_tables() -> Tuple[List[int], List[int]]:
    exp = [0] * 512
    log = [0] * 256
    value = 1
    for index in range(255):
        exp[index] = value
        log[value] = index
        value <<= 1
        if value & 0x100:
            value ^= 0x11D
    for index in range(255, 512):
        exp[index] = exp[index - 255]
    return exp, log


_EXP, _LOG = _gf_tables()


def _mul(left: int, right: int) -> int:
    if left == 0 or right == 0:
        return 0
    return _EXP[_LOG[left] + _LOG[right]]


def _generator(degree: int) -> List[int]:
    poly = [1]
    for index in range(degree):
        factor = _EXP[index]
        extended = [0] * (len(poly) + 1)
        for position, coefficient in enumerate(poly):
            extended[position] ^= coefficient
            extended[position + 1] ^= _mul(coefficient, factor)
        poly = extended
    return poly


def _rs_remainder(data: Sequence[int], degree: int) -> List[int]:
    generator = _generator(degree)
    message = list(data) + [0] * degree
    for index in range(len(data)):
        coefficient = message[index]
        if coefficient:
            for offset in range(1, len(generator)):
                message[index + offset] ^= _mul(generator[offset], coefficient)
    return message[-degree:]


# ---------------------------------------------------------------------------
# payload -> codewords
# ---------------------------------------------------------------------------


def _data_codewords(version: int, level: str) -> int:
    return sum(count * length for count, length in _BLOCKS[version][level][1])


def _count_bits(version: int) -> int:
    return 8 if version < 10 else 16


def _capacity(version: int, level: str) -> int:
    available = _data_codewords(version, level) * 8 - 4 - _count_bits(version)
    return available // 8


def _pick_version(length: int, level: str) -> int:
    for version in range(1, 11):
        if length <= _capacity(version, level):
            return version
    raise QrError(
        f"{length} bytes does not fit a version-10 QR code at level {level}"
    )


def _data_bits(payload: bytes, version: int, level: str) -> List[int]:
    bits: List[int] = [0, 1, 0, 0]  # byte mode
    count = len(payload)
    width = _count_bits(version)
    bits.extend((count >> shift) & 1 for shift in range(width - 1, -1, -1))
    for byte in payload:
        bits.extend((byte >> shift) & 1 for shift in range(7, -1, -1))

    capacity = _data_codewords(version, level) * 8
    bits.extend([0] * min(4, capacity - len(bits)))
    while len(bits) % 8:
        bits.append(0)

    codewords = [
        int("".join(str(bit) for bit in bits[start : start + 8]), 2)
        for start in range(0, len(bits), 8)
    ]
    pads = (0xEC, 0x11)
    index = 0
    while len(codewords) < _data_codewords(version, level):
        codewords.append(pads[index % 2])
        index += 1
    return codewords


def _interleave(codewords: Sequence[int], version: int, level: str) -> List[int]:
    ec_per_block, groups = _BLOCKS[version][level]
    blocks: List[List[int]] = []
    offset = 0
    for count, length in groups:
        for _ in range(count):
            blocks.append(list(codewords[offset : offset + length]))
            offset += length

    ec_blocks = [_rs_remainder(block, ec_per_block) for block in blocks]
    result: List[int] = []
    longest = max(len(block) for block in blocks)
    for index in range(longest):
        for block in blocks:
            if index < len(block):
                result.append(block[index])
    for index in range(ec_per_block):
        for block in ec_blocks:
            result.append(block[index])
    return result


# ---------------------------------------------------------------------------
# matrix construction
# ---------------------------------------------------------------------------


def _format_bits(level: str, mask: int) -> int:
    data = (_ECL_BITS[level] << 3) | mask
    remainder = data
    for _ in range(10):
        remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
    return ((data << 10) | remainder) ^ 0x5412


def _version_bits(version: int) -> int:
    remainder = version
    for _ in range(12):
        remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
    return (version << 12) | remainder


class _Canvas:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = 17 + 4 * version
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.reserved = [[False] * self.size for _ in range(self.size)]

    def set(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self.reserved[y][x] = True

    def draw_function_patterns(self) -> None:
        size = self.size
        for centre_x, centre_y in ((3, 3), (size - 4, 3), (3, size - 4)):
            for delta_y in range(-4, 5):
                for delta_x in range(-4, 5):
                    x = centre_x + delta_x
                    y = centre_y + delta_y
                    if 0 <= x < size and 0 <= y < size:
                        distance = max(abs(delta_x), abs(delta_y))
                        self.set(x, y, distance not in (2, 4))

        for index in range(8, size - 8):
            self.set(6, index, index % 2 == 0)
            self.set(index, 6, index % 2 == 0)

        centres = _ALIGNMENT[self.version]
        for centre_y in centres:
            for centre_x in centres:
                if (centre_x, centre_y) in (
                    (6, 6),
                    (6, size - 7),
                    (size - 7, 6),
                ):
                    continue
                for delta_y in range(-2, 3):
                    for delta_x in range(-2, 3):
                        distance = max(abs(delta_x), abs(delta_y))
                        self.set(centre_x + delta_x, centre_y + delta_y, distance != 1)

        self.set(8, size - 8, True)  # the always-dark module

        # The format bits are written last, but their cells must not receive
        # data codewords, so reserve both copies (and the dark module) here.
        for index in range(9):
            if index == 6:  # timing-pattern cells, not format cells
                continue
            self.set(8, index, False)
            self.set(index, 8, False)
        for index in range(8):
            self.set(8, size - 1 - index, False)
            self.set(size - 1 - index, 8, False)
        self.set(8, size - 8, True)

        bits = _version_bits(self.version) if self.version >= 7 else None
        if bits is not None:
            for index in range(18):
                dark = (bits >> index) & 1 == 1
                a = size - 11 + index % 3
                b = index // 3
                self.set(a, b, dark)
                self.set(b, a, dark)

    def draw_codewords(self, bits: Sequence[int]) -> None:
        size = self.size
        index = 0
        for right in range(size - 1, 0, -2):
            if right <= 6:
                right -= 1
            upward = (right & 2) == 0
            for vertical in range(size):
                for offset in range(2):
                    x = right - offset
                    # Column 6 carries the vertical timing pattern, so the
                    # pair that would straddle it skips left of it and flips
                    # direction.
                    direction_up = upward ^ (x < 6)
                    y = size - 1 - vertical if direction_up else vertical
                    if not self.reserved[y][x] and index < len(bits):
                        self.modules[y][x] = bits[index] == 1
                        index += 1

    def apply_mask(self, mask: int) -> None:
        for y in range(self.size):
            for x in range(self.size):
                if not self.reserved[y][x] and _mask_applies(mask, x, y):
                    self.modules[y][x] = not self.modules[y][x]

    def draw_format(self, level: str, mask: int) -> None:
        bits = _format_bits(level, mask)
        size = self.size

        def bit(index: int) -> bool:
            return (bits >> index) & 1 == 1

        for index in range(6):
            self.set(8, index, bit(index))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for index in range(9, 15):
            self.set(14 - index, 8, bit(index))

        for index in range(8):
            self.set(size - 1 - index, 8, bit(index))
        for index in range(8, 15):
            self.set(8, size - 15 + index, bit(index))
        self.set(8, size - 8, True)


def _mask_applies(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _penalty(modules: List[List[bool]]) -> int:
    size = len(modules)
    score = 0

    for line in modules:
        run = 1
        for index in range(1, size):
            if line[index] == line[index - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + run - 5
                run = 1
        if run >= 5:
            score += 3 + run - 5

    for column in range(size):
        run = 1
        for row in range(1, size):
            if modules[row][column] == modules[row - 1][column]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + run - 5
                run = 1
        if run >= 5:
            score += 3 + run - 5

    for y in range(size - 1):
        for x in range(size - 1):
            colour = modules[y][x]
            if (
                modules[y][x + 1] == colour
                and modules[y + 1][x] == colour
                and modules[y + 1][x + 1] == colour
            ):
                score += 3

    def run_score(line: Sequence[bool]) -> int:
        total = 0
        for start in range(size - 10):
            window = line[start : start + 11]
            if not window[0] and not window[4]:
                continue
            if (
                window[0]
                and not window[1]
                and window[2]
                and window[3]
                and window[4]
                and not window[5]
                and window[6]
                and not window[7]
                and not window[8]
                and not window[9]
                and not window[10]
            ):
                total += 40
            if (
                not window[0]
                and not window[1]
                and not window[2]
                and not window[3]
                and window[4]
                and not window[5]
                and window[6]
                and window[7]
                and window[8]
                and not window[9]
                and window[10]
            ):
                total += 40
        return total

    for line in modules:
        score += run_score(line)
    for column in range(size):
        score += run_score([modules[row][column] for row in range(size)])

    dark = sum(1 for line in modules for cell in line if cell)
    total = size * size
    deviation = abs(dark * 100 // total - 50)
    score += (deviation // 5) * 10
    return score


def encode(text: str, level: str = "M") -> List[List[bool]]:
    """Return the QR matrix for ``text`` (no quiet zone)."""
    if level not in _ECL_BITS:
        raise QrError(f"Unknown error-correction level: {level!r}")
    payload = text.encode("utf-8")
    if not payload:
        raise QrError("Refusing to encode an empty string")
    version = _pick_version(len(payload), level)
    codewords = _interleave(
        _data_bits(payload, version, level), version, level
    )

    bits: List[int] = []
    for codeword in codewords:
        bits.extend((codeword >> shift) & 1 for shift in range(7, -1, -1))
    bits.extend([0] * _REMAINDER[version])

    best: List[List[bool]] | None = None
    best_score: int | None = None
    for mask in range(8):
        canvas = _Canvas(version)
        canvas.draw_function_patterns()
        canvas.draw_codewords(bits)
        canvas.apply_mask(mask)
        canvas.draw_format(level, mask)
        score = _penalty(canvas.modules)
        if best_score is None or score < best_score:
            best = canvas.modules
            best_score = score
    assert best is not None
    return best


def render_ansi(matrix: Sequence[Sequence[bool]], quiet: int = 4) -> str:
    """Render ``matrix`` as black-on-white ANSI blocks with a quiet zone."""
    size = len(matrix)
    if size == 0 or any(len(row) != size for row in matrix):
        raise QrError("Matrix must be square and non-empty")
    width = size + quiet * 2
    blank = [False] * width
    rows = [blank for _ in range(quiet)]
    for line in matrix:
        rows.append([False] * quiet + list(line) + [False] * quiet)
    rows.extend(blank for _ in range(quiet))

    output = []
    for row in rows:
        parts: List[str] = []
        current: bool | None = None
        for cell in row:
            if cell != current:
                parts.append("\033[40m" if cell else "\033[47m")
                current = cell
            parts.append("  ")
        parts.append("\033[0m")
        output.append("".join(parts))
    return "\n".join(output)


def render_svg(matrix: Sequence[Sequence[bool]], quiet: int = 4) -> str:
    """Render ``matrix`` as a self-contained crisp black-on-white SVG."""
    size = len(matrix)
    if size == 0 or any(len(row) != size for row in matrix):
        raise QrError("Matrix must be square and non-empty")
    dim = size + quiet * 2
    path_parts: List[str] = []
    for y, row in enumerate(matrix):
        run_start: int | None = None
        for x, cell in enumerate(row):
            if cell and run_start is None:
                run_start = x
            elif not cell and run_start is not None:
                run_len = x - run_start
                path_parts.append(f"M{run_start + quiet} {y + quiet}h{run_len}v1h-{run_len}z")
                run_start = None
        if run_start is not None:
            run_len = size - run_start
            path_parts.append(f"M{run_start + quiet} {y + quiet}h{run_len}v1h-{run_len}z")
    d_attr = "".join(path_parts)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
        f'<path d="{d_attr}" fill="#000000"/>'
        f"</svg>"
    )
