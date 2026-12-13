"""
Terminal presentation for the AetherNode client: the intro banner played by
`register` and `chat`, and the header pinned above a chat whose bitcoin coin
keeps spinning. Presentation only: nothing here touches keys, messages or
the network.

Order on screen: "coded by BARACK OS" in green first, then the bitcoin coin
on its own, then the AETHERNODE title, then an honest "coming soon" line
(the client cannot send bitcoin yet). Animated only on a real terminal, and
never with NO_COLOR (https://no-color.org) or AETHER_NO_ANIMATION; anything
else gets one static copy, without color when the output is not a terminal.
Big letters use block characters when the output can encode them and the
terminal is wide enough, plain ASCII otherwise.
"""

import math
import os
import random
import shutil
import textwrap
import threading
import time

GREEN = "\x1b[1;38;5;46m"
GREEN_DIM = "\x1b[38;5;28m"
GREEN_SOFT = "\x1b[38;5;34m"
ORANGE = "\x1b[38;5;208m"
GOLD = "\x1b[38;5;214m"
BRIGHT = "\x1b[1;38;5;226m"
DIM_GOLD = "\x1b[38;5;136m"
GLINT = "\x1b[1;38;5;231m"
CYAN = "\x1b[1;38;5;51m"
GREY = "\x1b[38;5;244m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"

CREDIT_TOP = "coded by"
CREDIT = "coded by BARACK OS"
BITCOIN_LINE = "Coming soon: send bitcoin peer to peer from AetherNode"

# Generated once with figlet (fonts "ANSI Shadow" and "standard").
_BARACK_SHADOW = (
    '██████╗  █████╗ ██████╗  █████╗  ██████╗██╗  ██╗     ██████╗ ███████╗',
    '██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔════╝██║ ██╔╝    ██╔═══██╗██╔════╝',
    '██████╔╝███████║██████╔╝███████║██║     █████╔╝     ██║   ██║███████╗',
    '██╔══██╗██╔══██║██╔══██╗██╔══██║██║     ██╔═██╗     ██║   ██║╚════██║',
    '██████╔╝██║  ██║██║  ██║██║  ██║╚██████╗██║  ██╗    ╚██████╔╝███████║',
    '╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝     ╚═════╝ ╚══════╝',
)
_BARACK_ASCII = (
    ' ____    _    ____      _    ____ _  __   ___  ____  ',
    '| __ )  / \\  |  _ \\    / \\  / ___| |/ /  / _ \\/ ___| ',
    "|  _ \\ / _ \\ | |_) |  / _ \\| |   | ' /  | | | \\___ \\ ",
    '| |_) / ___ \\|  _ <  / ___ \\ |___| . \\  | |_| |___) |',
    '|____/_/   \\_\\_| \\_\\/_/   \\_\\____|_|\\_\\  \\___/|____/ ',
)
_TITLE_SHADOW = (
    ' █████╗ ███████╗████████╗██╗  ██╗███████╗██████╗ ███╗   ██╗ ██████╗ ██████╗ ███████╗',
    '██╔══██╗██╔════╝╚══██╔══╝██║  ██║██╔════╝██╔══██╗████╗  ██║██╔═══██╗██╔══██╗██╔════╝',
    '███████║█████╗     ██║   ███████║█████╗  ██████╔╝██╔██╗ ██║██║   ██║██║  ██║█████╗  ',
    '██╔══██║██╔══╝     ██║   ██╔══██║██╔══╝  ██╔══██╗██║╚██╗██║██║   ██║██║  ██║██╔══╝  ',
    '██║  ██║███████╗   ██║   ██║  ██║███████╗██║  ██║██║ ╚████║╚██████╔╝██████╔╝███████╗',
    '╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═════╝ ╚══════╝',
)
_TITLE_ASCII = (
    '    _    _____ _____ _   _ _____ ____  _   _  ___  ____  _____ ',
    '   / \\  | ____|_   _| | | | ____|  _ \\| \\ | |/ _ \\|  _ \\| ____|',
    '  / _ \\ |  _|   | | | |_| |  _| | |_) |  \\| | | | | | | |  _|  ',
    ' / ___ \\| |___  | | |  _  | |___|  _ <| |\\  | |_| | |_| | |___ ',
    '/_/   \\_\\_____| |_| |_| |_|_____|_| \\_\\_| \\_|\\___/|____/|_____|',
)


def barack_art(unicode_ok: bool) -> list:
    return list(_BARACK_SHADOW if unicode_ok else _BARACK_ASCII)


def title_art(unicode_ok: bool) -> list:
    return list(_TITLE_SHADOW if unicode_ok else _TITLE_ASCII)


def terminal_size():
    return shutil.get_terminal_size((80, 24))


# ─── The coin ─────────────────────────────────────────────────────────────────
# Rendered per frame: a disc whose width follows |cos(angle)|, so it flattens
# to an ellipse, then to its edge, and back. The bitcoin B is sampled from a
# small bitmap onto the face, and a glint slides across it with sin(angle).

_B_GLYPH = (
    "...#..#....",
    ".#######...",
    "..##....##.",
    "..##....##.",
    "..#######..",
    "..##.....##",
    "..##.....##",
    ".########..",
    "...#..#....",
)
COIN_ROWS, COIN_COLS = 11, 27
_RY, _RX = 5.6, 13.2


def coin_frame(angle: float) -> list:
    """Plain rows of the coin at `angle` (radians): '@' rim, ':'/'.' face,
    '#' the B, '+' the glint, '|' the edge seen side-on."""
    s = abs(math.cos(angle))
    # The glint only shows while the coin turns, so the B reads cleanly at rest.
    glint = -math.sin(angle) * 0.55 if abs(math.sin(angle)) > 0.2 else None
    ex = max(s * _RX, 0.9)
    cy, cx = (COIN_ROWS - 1) / 2, (COIN_COLS - 1) / 2
    gh, gw = len(_B_GLYPH), len(_B_GLYPH[0])
    rows = []
    for r in range(COIN_ROWS):
        v = (r - cy) / _RY
        out = []
        for c in range(COIN_COLS):
            u = (c - cx) / ex
            d = u * u + v * v
            if d > 1.0:
                out.append(" ")
            elif ex < 1.6:
                out.append("|")
            elif d > 0.70:
                out.append("@")
            else:
                gi = round((v / 0.74 + 1) / 2 * (gh - 1))
                gj = round((u / 0.62 + 1) / 2 * (gw - 1))
                if 0 <= gi < gh and 0 <= gj < gw and _B_GLYPH[gi][gj] == "#":
                    out.append("#")
                elif glint is not None and abs(u - glint) < 0.14:
                    out.append("+")
                else:
                    out.append(":" if s > 0.6 else ".")
        rows.append("".join(out))
    return rows


_SPARKS = ((0, 2), (1, 24), (2, 0), (5, 26), (8, 25), (9, 1), (10, 22), (0, 21), (10, 5), (5, 0))
_SPARK_CYCLE = " .+*+. "
_COIN_COLORS = {"@": ORANGE, ":": GOLD, ".": GOLD, "#": BRIGHT, "+": GLINT, "|": ORANGE}


def _paint_coin(rows: list, tick, color: bool) -> list:
    """Coin rows with sparks around it: tick None no sparks, -1 still sparks,
    otherwise sparks twinkling with tick."""
    sparks = {}
    if tick is not None:
        for i, (r, c) in enumerate(_SPARKS):
            if rows[r][c] == " ":
                ch = "*" if tick < 0 else _SPARK_CYCLE[(tick + i * 3) % len(_SPARK_CYCLE)]
                if ch != " ":
                    sparks[(r, c)] = ch
    painted = []
    for r, row in enumerate(rows):
        out, current = [], ""
        for c, ch in enumerate(row):
            spark = sparks.get((r, c))
            if spark:
                ch = spark
            want = (BRIGHT if spark else _COIN_COLORS.get(ch, "")) if color else ""
            if want != current:
                out.append(want or RESET)
                current = want
            out.append(ch)
        if current:
            out.append(RESET)
        painted.append("".join(out))
    return painted


# ─── Lines ────────────────────────────────────────────────────────────────────

def _bitcoin_cells(width: int, tick: int, color: bool) -> list:
    """The bitcoin line(s); small (B) signs and stars twinkle with tick."""
    decorated = f"* (B) +  {BITCOIN_LINE}  + (B) *"
    if len(decorated) <= width:
        text_lines = [decorated]
    elif len(f"(B) {BITCOIN_LINE}") <= width:
        text_lines = [f"(B) {BITCOIN_LINE}"]
    else:
        text_lines = textwrap.wrap(f"(B) {BITCOIN_LINE}", max(width, 20))
    if not color:
        return text_lines
    painted = []
    for line in text_lines:
        out, i, idx = [], 0, 0
        while i < len(line):
            if line.startswith("(B)", i):
                out.append((BRIGHT if (tick + idx) % 2 == 0 else DIM_GOLD) + "(B)" + RESET)
                idx += 1
                i += 3
            elif line[i] in "*+" and (i < 9 or i >= len(line) - 9):
                star = _SPARK_CYCLE[(tick + i) % len(_SPARK_CYCLE)].replace(" ", ".")
                out.append(BRIGHT + star + RESET)
                i += 1
            else:
                j = i
                while j < len(line) and not line.startswith("(B)", j) and not (
                        line[j] in "*+" and (j < 9 or j >= len(line) - 9)):
                    j += 1
                out.append(GOLD + line[i:j] + RESET)
                i = j
        painted.append("".join(out))
    return painted


def _decode(plain: str, thresholds: list, progress: float, rng, color: bool, bright: str, dim: str) -> str:
    """Matrix-style decode: cells whose threshold <= progress show their real
    character, others show noise; spaces stay spaces."""
    out, current = [], ""
    for ch, thr in zip(plain, thresholds):
        if ch == " ":
            shown, want = " ", current
        elif thr <= progress:
            shown, want = ch, bright
        else:
            shown, want = rng.choice("01<>/\\|=+*$%&"), dim
        if color and want != current:
            out.append(want)
            current = want
        out.append(shown)
    if color and current:
        out.append(RESET)
    return "".join(out)


def _thresholds(rows: list, seed: int) -> list:
    rng = random.Random(seed)
    width = max((len(r) for r in rows), default=1) or 1
    return [[0.75 * c / width + 0.25 * rng.random() for c in range(len(r))] for r in rows]


class _Layout:
    def __init__(self, stream, size):
        self.cols, self.rows = size
        self.width = max(self.cols - 1, 20)
        enc = getattr(stream, "encoding", None) or "utf-8"
        try:
            "█╗═╚─".encode(enc)
            unicode_ok = True
        except (UnicodeEncodeError, LookupError):
            unicode_ok = False
        self.unicode_ok = unicode_ok
        if unicode_ok and self.width >= len(_TITLE_SHADOW[0]):
            self.barack, self.title = barack_art(True), title_art(True)
        elif self.width >= len(_TITLE_ASCII[0]):
            self.barack, self.title = barack_art(False), title_art(False)
        else:
            self.barack, self.title = ["BARACK OS"], ["AETHERNODE"]
        self.block = min(self.width, max(len(self.title[0]), len(self.barack[0]), COIN_COLS,
                                         len(f"* (B) +  {BITCOIN_LINE}  + (B) *")))

    def pad(self, plain_len: int) -> str:
        return " " * max(0, (self.block - plain_len) // 2)


def _allowed(stream) -> tuple:
    """(color, animate) for this stream and environment."""
    try:
        tty = bool(stream.isatty())
    except (AttributeError, ValueError):
        tty = False
    color = tty and "NO_COLOR" not in os.environ
    animate = color and "AETHER_NO_ANIMATION" not in os.environ and enable_ansi(stream)
    return color, animate


def enable_ansi(stream) -> bool:
    """Turn on ANSI processing for a Windows console; True if usable."""
    try:
        fileno = stream.fileno()
    except (OSError, ValueError, AttributeError):
        return True  # not a real file (e.g. a test double): nothing to enable
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(fileno)
        mode = ctypes.c_uint32()
        kernel32 = ctypes.windll.kernel32
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        return False


# ─── Intro ────────────────────────────────────────────────────────────────────

_SPLASH_FRAMES = 16
_SHOW_FRAMES = 44
_FRAME_SECONDS = 0.05
_HOLD_SECONDS = 0.35


def _splash_lines(lay: _Layout, k, color: bool, rng, thresholds) -> list:
    """'coded by' and BARACK OS; k None means fully decoded."""
    typed = CREDIT_TOP if k is None else CREDIT_TOP[:int(len(CREDIT_TOP) * min(1.0, (k + 1) / 6))]
    lines = [lay.pad(len(CREDIT_TOP)) + (GREEN_SOFT + typed + RESET if color and typed else typed)]
    progress = 2.0 if k is None else (k + 1) / _SPLASH_FRAMES * 1.15
    for row, thr in zip(lay.barack, thresholds):
        lines.append(lay.pad(len(row)) + _decode(row.rstrip(), thr, progress, rng, color, GREEN, GREEN_DIM))
    return lines


def _show_lines(lay: _Layout, k, color: bool, rng, thresholds) -> list:
    """Coin, title and bitcoin line; k None means the final, still state."""
    angle = 0.0 if k is None else k * math.pi / 8
    coin = _paint_coin(coin_frame(angle), -1 if k is None else k, color)
    lines = [lay.pad(COIN_COLS) + row for row in coin]
    lines.append("")
    progress = 2.0 if k is None else (k - 12) / 16 * 1.15
    for row, thr in zip(lay.title, thresholds):
        lines.append(lay.pad(len(row)) + (_decode(row.rstrip(), thr, progress, rng, color, CYAN, GREY)
                                          if progress > 0 else ""))
    lines.append("")
    btc = _bitcoin_cells(lay.width, 0 if k is None else k, color)
    plain_len = len(_bitcoin_cells(lay.width, 0, False)[0])
    show = k is None or k >= 28
    lines.extend((lay.pad(plain_len) + b) if show else "" for b in btc)
    return lines


def _draw_block(stream, lines: list, first: bool) -> None:
    if not first:
        stream.write(f"\x1b[{len(lines)}F")
    stream.write("".join(f"\x1b[2K{ln}\n" for ln in lines))
    stream.flush()


def play_intro(stream, sleep=time.sleep, size=None) -> None:
    lay = _Layout(stream, size or terminal_size())
    color, animate = _allowed(stream)
    rng = random.Random(1)
    t_barack = _thresholds(lay.barack, 2)
    t_title = _thresholds(lay.title, 3)
    if animate and lay.rows < 24:
        animate = False
    stream.write("\n")
    if not animate:
        lines = _splash_lines(lay, None, color, rng, t_barack) + [""] + \
            _show_lines(lay, None, color, rng, t_title) + [""]
        stream.write("\n".join(ln.rstrip() if not color else ln for ln in lines) + "\n")
        stream.flush()
        return
    stream.write("\x1b[?25l")
    try:
        for k in range(_SPLASH_FRAMES):
            _draw_block(stream, _splash_lines(lay, k, color, rng, t_barack), k == 0)
            sleep(_FRAME_SECONDS)
        _draw_block(stream, _splash_lines(lay, None, color, rng, t_barack), False)
        sleep(_HOLD_SECONDS)
        stream.write("\n")
        for k in range(_SHOW_FRAMES):
            _draw_block(stream, _show_lines(lay, k, color, rng, t_title), k == 0)
            sleep(_FRAME_SECONDS)
        _draw_block(stream, _show_lines(lay, None, color, rng, t_title), False)
    finally:
        stream.write("\x1b[?25h\n")
        stream.flush()


# ─── Chat header: the coin keeps spinning above the messages ─────────────────

class StickyHeader:
    """Pins the spinning coin, the green credit and the bitcoin line at the
    top of the terminal, with the chat scrolling in a region below. Every
    write holds `lock`, the same lock the chat prints under, and saves and
    restores the cursor so typing is not disturbed."""

    HEIGHT = COIN_ROWS + 1

    def __init__(self, stream, lock, title: str, tick: float = 0.12):
        self.stream, self.lock, self.title, self.tick = stream, lock, title, tick
        self._stop = threading.Event()
        self._thread = None
        self._region_set = False
        self._frame = 0

    def _panel_width(self, cols: int):
        for text in (f"* (B) +  {BITCOIN_LINE}  + (B) *", f"(B) {BITCOIN_LINE}"):
            if COIN_COLS + 3 + len(text) <= cols - 1:
                return len(text)
        return None

    def start(self) -> bool:
        color, animate = _allowed(self.stream)
        if not animate:
            return False
        cols, rows = terminal_size()
        width = self._panel_width(cols)
        if width is None or rows < self.HEIGHT + 10:
            return False
        self.size, self.width = (cols, rows), width
        self.rule = ("─" if _Layout(self.stream, (cols, rows)).unicode_ok else "-") * (cols - 1)
        with self.lock:
            self.stream.write("\x1b[2J\x1b[H")
            self.stream.write(f"\x1b[{self.HEIGHT + 1};{rows}r")
            self._region_set = True
            self._draw()
            self.stream.write(f"\x1b[{self.HEIGHT + 1};1H")
            self.stream.flush()
        self._thread = threading.Thread(target=self._run, name="aether-banner", daemon=True)
        self._thread.start()
        return True

    def _lines(self) -> list:
        k = self._frame
        coin = _paint_coin(coin_frame(k * math.pi / 8), k, True)
        panel = [""] * COIN_ROWS
        panel[2] = f"{BOLD}{self.title}{RESET}"
        panel[3] = f"{GREEN}{CREDIT}{RESET}"
        btc = _bitcoin_cells(self.width, k, True)
        panel[5] = btc[0]
        panel[7] = f"{GREY}Type a message and press Enter.  Empty line: refresh.  /q: quit.{RESET}"
        lines = [f"{c}   {p}" for c, p in zip(coin, panel)]
        lines.append(f"{GREY}{self.rule}{RESET}")
        return lines

    def _draw(self) -> None:
        body = "".join(f"\x1b[{i + 1};1H\x1b[2K{ln}" for i, ln in enumerate(self._lines()))
        self.stream.write(f"\x1b7{body}\x1b8")
        self.stream.flush()

    def _run(self) -> None:
        while not self._stop.wait(self.tick):
            if tuple(terminal_size()) != tuple(self.size):
                with self.lock:  # resized: give the whole screen back to the chat
                    self.stream.write("\x1b7\x1b[r\x1b8")
                    self.stream.flush()
                    self._region_set = False
                return
            self._frame += 1
            try:
                with self.lock:
                    self._draw()
            except (OSError, ValueError):
                return

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self._region_set:
            with self.lock:
                self.stream.write(f"\x1b[r\x1b[{self.size[1]};1H\n")
                self.stream.flush()
            self._region_set = False
