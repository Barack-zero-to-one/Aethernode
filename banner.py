"""
Terminal presentation for the AetherNode client: the intro played by
`register` and `chat`, and the header pinned above a chat whose bitcoin coin
keeps spinning. Presentation only: nothing here touches keys, messages or
the network.

Order on screen: why AetherNode exists (an eye that watches, then closes),
the framed green "coded by BARACK OS", the bitcoin coin on its own, the
AETHERNODE title, an honest "coming soon" bitcoin line (the client cannot
send bitcoin yet), then a welcome by name. Animated only on a real
terminal, never with NO_COLOR (https://no-color.org) or AETHER_NO_ANIMATION;
anything else gets one static copy, without color when the output is not a
terminal. Box-drawing letters and the ₿ sign are used when the output can
encode them, plain ASCII otherwise.
"""

import math
import os
import random
import shutil
import textwrap
import threading
import time

GREENS = ("\x1b[38;5;22m", "\x1b[38;5;28m", "\x1b[38;5;34m", "\x1b[38;5;40m", "\x1b[1;38;5;46m")
GREEN = GREENS[-1]
ORANGE = "\x1b[38;5;208m"
GOLD = "\x1b[38;5;214m"
BRIGHT = "\x1b[1;38;5;226m"
DIM_GOLD = "\x1b[38;5;136m"
GLINT = "\x1b[1;38;5;231m"
CYAN = "\x1b[1;38;5;51m"
GREY = "\x1b[38;5;244m"
LID = "\x1b[38;5;250m"
RED = "\x1b[1;38;5;196m"
WHITE = "\x1b[1;38;5;255m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"

MANIFESTO = (
    "Big Tech reads your messages and sells what it learns about you.",
    "Your words, your contacts and your money live on their servers.",
    "In an extreme situation, a blackout, a ban, a frozen account,",
    "you find out you no longer own anything.",
)
MANIFESTO_CLOSING = "I built AetherNode so that you do."
CHAT_LINE = "No Big Tech in between. Your words and your keys stay yours."
CREDIT_TOP = "coded by"
CREDIT = "coded by BARACK OS"
BITCOIN_LINE = "Coming soon: send bitcoin peer to peer from AetherNode"

# Generated once with figlet: "future" (thin), "small", "ANSI Shadow", "standard".
_SIGN_THIN = (
    '┏┓ ┏━┓┏━┓┏━┓┏━╸╻┏    ┏━┓┏━┓',
    '┣┻┓┣━┫┣┳┛┣━┫┃  ┣┻┓   ┃ ┃┗━┓',
    '┗━┛╹ ╹╹┗╸╹ ╹┗━╸╹ ╹   ┗━┛┗━┛',
)
_SIGN_ASCII = (
    ' ___   _   ___    _   ___ _  __   ___  ___ ',
    '| _ ) /_\\ | _ \\  /_\\ / __| |/ /  / _ \\/ __|',
    "| _ \\/ _ \\|   / / _ \\ (__| ' <  | (_) \\__ \\",
    '|___/_/ \\_\\_|_\\/_/ \\_\\___|_|\\_\\  \\___/|___/',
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
_HEAD_THIN = (
    '┏━┓┏━╸╺┳╸╻ ╻┏━╸┏━┓┏┓╻┏━┓╺┳┓┏━╸',
    '┣━┫┣╸  ┃ ┣━┫┣╸ ┣┳┛┃┗┫┃ ┃ ┃┃┣╸ ',
    '╹ ╹┗━╸ ╹ ╹ ╹┗━╸╹┗╸╹ ╹┗━┛╺┻┛┗━╸',
)
_HEAD_ASCII = (
    '   _   ___ _____ _  _ ___ ___ _  _  ___  ___  ___ ',
    '  /_\\ | __|_   _| || | __| _ \\ \\| |/ _ \\|   \\| __|',
    ' / _ \\| _|  | | | __ | _||   / .` | (_) | |) | _| ',
    '/_/ \\_\\___| |_| |_||_|___|_|_\\_|\\_|\\___/|___/|___|',
)


def signature_art(unicode_ok: bool) -> list:
    return list(_SIGN_THIN if unicode_ok else _SIGN_ASCII)


def title_art(unicode_ok: bool) -> list:
    return list(_TITLE_SHADOW if unicode_ok else _TITLE_ASCII)


def header_title_art(unicode_ok: bool) -> list:
    return list(_HEAD_THIN if unicode_ok else _HEAD_ASCII)


def terminal_size():
    return shutil.get_terminal_size((80, 24))


def _unicode_ok(stream) -> bool:
    enc = getattr(stream, "encoding", None) or "utf-8"
    try:
        "█╗═╚─╭┏┓┣┻┗━₿".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


# ─── The eye: Big Tech watching, then shut out ────────────────────────────────

_LIDS = (
    "              _.--~~~~~~~~~~~--._              ",
    "         _.-~`                   `~-._         ",
    "      .-~`                           `~-.      ",
    "    <                                     >    ",
    "      `~-.                           .-~`      ",
    "         `~-._                   _.-~`         ",
    "              `~--...........--~`              ",
)
_IRIS = (" .---. ", "/ ___ \\", "|( @ )|", "\\ --- /", " '---' ")
_EYE_W = len(_LIDS[0])


def eye_frame(state: str, dx: int = 0) -> list:
    """Plain rows of the eye: 'open' (pupil shifted by dx), 'half' or 'closed'."""
    grid = [list(r) for r in _LIDS]
    x0 = _EYE_W // 2 - 3 + dx
    if state == "open":
        iris, top = _IRIS, 1
    elif state == "half":
        grid[0], grid[1] = [" "] * _EYE_W, [" "] * _EYE_W
        grid[2] = list("      .-~`~~~~~~~~~~~~~~~~~~~~~~~~~~~`~-.      ")
        iris, top = _IRIS[2:4], 3
    else:
        grid = [[" "] * _EYE_W for _ in _LIDS]
        grid[3] = list("    <=====================================>    ")
        grid[4] = list("        '   '   '   '   '   '   '   '   '      ")
        iris, top = (), 0
    for i, row in enumerate(iris):
        for j, ch in enumerate(row):
            if ch != " ":
                grid[top + i][x0 + j] = ch
    return ["".join(r) for r in grid]


def _paint_eye(rows: list, color: bool) -> list:
    if not color:
        return rows
    return [LID + row.replace("@", RED + "@" + LID) + RESET for row in rows]


# ─── The coin ─────────────────────────────────────────────────────────────────
# A disc whose width follows |cos(angle)|, down to its edge and back. The ₿
# is placed at its real size on the face (compressed only while turning),
# and a glint slides across while it turns.

BTC_GLYPH = (
    "    ##  ##    ",
    " ###########  ",
    "   ###    ### ",
    "   ###    ### ",
    "   ########## ",
    "   ###     ###",
    "   ###     ###",
    " ############ ",
    "    ##  ##    ",
)
COIN_ROWS, COIN_COLS = 13, 31
_RY, _RX = 6.6, 15.4


def coin_frame(angle: float) -> list:
    """Plain rows of the coin at `angle` (radians): '@' rim, ':'/'.' face,
    '#' the ₿, '+' the glint, '|' the edge seen side-on."""
    s = abs(math.cos(angle))
    glint = -math.sin(angle) * 0.6 if abs(math.sin(angle)) > 0.2 else None
    ex = max(s * _RX, 0.9)
    cy, cx = (COIN_ROWS - 1) / 2, (COIN_COLS - 1) / 2
    gh, gw = len(BTC_GLYPH), len(BTC_GLYPH[0])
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
            elif d > 0.74:
                out.append("@")
            else:
                gi = r - (COIN_ROWS - gh) // 2
                gj = math.floor((c - cx) / max(s, 0.05) + gw / 2)  # exact columns when facing
                if 0 <= gi < gh and 0 <= gj < gw and BTC_GLYPH[gi][gj] == "#":
                    out.append("#")
                elif glint is not None and abs(u - glint) < 0.13:
                    out.append("+")
                else:
                    out.append(":" if s > 0.6 else ".")
        rows.append("".join(out))
    return rows


_SPARKS = ((0, 3), (0, 27), (1, 1), (2, 29), (6, 0), (6, 30), (10, 1), (11, 28), (12, 4), (12, 26))
_SPARK_CYCLE = " .+*+. "
_COIN_COLORS = {"@": ORANGE, ":": GOLD, ".": GOLD, "#": BRIGHT, "+": GLINT, "|": ORANGE}


def _paint_coin(rows: list, tick, color: bool) -> list:
    """Coin rows with sparks: tick None no sparks, -1 still sparks,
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


# ─── Text lines ───────────────────────────────────────────────────────────────

def _bitcoin_lines(width: int, tick: int, color: bool, unicode_ok: bool) -> list:
    """The bitcoin line(s); the small ₿ signs and stars twinkle with tick."""
    sign = "₿" if unicode_ok else "B"
    star = lambda i: _SPARK_CYCLE[(tick + i) % len(_SPARK_CYCLE)].replace(" ", ".")  # noqa: E731
    decorated = [("star", "*"), ("text", " "), ("sign", sign), ("text", " "), ("star", "+"),
                 ("text", f"  {BITCOIN_LINE}  "), ("star", "+"), ("text", " "), ("sign", sign),
                 ("text", " "), ("star", "*")]
    plain_len = sum(len(t) for _, t in decorated)
    if plain_len <= width:
        segment_lines = [decorated]
    else:
        wrapped = textwrap.wrap(f"{sign} {BITCOIN_LINE}", max(width, 20))
        segment_lines = [[("sign", sign), ("text", wrapped[0][len(sign):])]] + [[("text", w)] for w in wrapped[1:]]
    out_lines = []
    for segments in segment_lines:
        parts, n_sign, n_star = [], 0, 0
        for kind, text in segments:
            if kind == "sign":
                shown = text
                col = BRIGHT if (tick + n_sign) % 2 == 0 else DIM_GOLD
                n_sign += 1
            elif kind == "star":
                shown = star(n_star * 2) if color else text
                col = BRIGHT
                n_star += 1
            else:
                shown, col = text, GOLD
            parts.append(f"{col}{shown}{RESET}" if color else shown)
        out_lines.append("".join(parts))
    return out_lines


def _plain_len(painted: str) -> int:
    out, i = 0, 0
    while i < len(painted):
        if painted[i] == "\x1b":
            j = painted.find("m", i)
            i = j + 1 if j >= 0 else len(painted)
        else:
            out += 1
            i += 1
    return out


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
        self.unicode_ok = _unicode_ok(stream)
        if self.unicode_ok and self.width >= len(_TITLE_SHADOW[0]):
            self.title = title_art(True)
        elif self.width >= len(_TITLE_ASCII[0]):
            self.title = title_art(False)
        else:
            self.title = ["AETHERNODE"]
        self.sign = signature_art(self.unicode_ok)
        if len(self.sign[0]) + 4 > self.width:
            self.sign = ["BARACK OS"]
        self.block = min(self.width, max(len(self.title[0]), 72))
        self.text_width = min(self.width - 2, 72)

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


# ─── Blocks of the intro (k None: final, still state) ────────────────────────

_EYE_SWEEP = (-6, -4, -2, 0, 2, 4, 6, 4, 2, 0, -2, -4)
_TYPE_FRAMES = 12
_MANIFESTO_FRAMES = 82


def _manifesto_lines(lay: _Layout, k, color: bool, closed_at_end: bool = False) -> list:
    text = []
    for line in MANIFESTO:
        text.extend(textwrap.wrap(line, lay.text_width))
    closing = textwrap.wrap(MANIFESTO_CLOSING, lay.text_width)
    typing_end = 4 + _TYPE_FRAMES * len(text)
    if k is None:
        eye = eye_frame("closed" if closed_at_end else "open", 0)
        typed, closed_typed = [len(t) for t in text], len(MANIFESTO_CLOSING)
    else:
        if k < 2:
            eye = eye_frame("closed")
        elif k < 4:
            eye = eye_frame("half", 0)
        elif k < typing_end + 6:
            eye = eye_frame("open", _EYE_SWEEP[(k - 4) // 2 % len(_EYE_SWEEP)])
        elif k < typing_end + 8:
            eye = eye_frame("half", 0)
        else:
            eye = eye_frame("closed")
        typed = []
        for i, t in enumerate(text):
            start = 4 + _TYPE_FRAMES * i
            typed.append(max(0, min(len(t), int(len(t) * (k - start + 1) / _TYPE_FRAMES))))
        start = typing_end + 9
        closed_typed = max(0, min(len(MANIFESTO_CLOSING), int(len(MANIFESTO_CLOSING) * (k - start + 1) / 10)))
    eye_w = len(eye[0])
    lines = [lay.pad(eye_w) + row for row in _paint_eye(eye, color)]
    lines.append("")
    for t, n in zip(text, typed):
        shown = t[:n]
        cursor = "_" if k is not None and 0 < n < len(t) else ""
        body = (WHITE + shown + RESET + (GREEN + cursor + RESET if cursor else "")) if color else shown + cursor
        lines.append(lay.pad(len(t)) + body if shown else "")
    lines.append("")
    shown_closing = MANIFESTO_CLOSING[:closed_typed]
    for i, c in enumerate(closing):
        part = shown_closing[sum(len(x) + 1 for x in closing[:i]):][:len(c)]
        lines.append(lay.pad(len(c)) + (GREEN + part + RESET if color and part else part))
    return lines


def _signature_lines(lay: _Layout, k, color: bool) -> list:
    letters = lay.sign
    inner = max(len(letters[0]), len(CREDIT_TOP)) + 2
    tl, tr, bl, br, h, v = ("╭", "╮", "╰", "╯", "─", "│") if lay.unicode_ok else ("+", "+", "+", "+", "-", "|")
    if k is None:
        border, top_typed, cols = 1.0, len(CREDIT_TOP), len(letters[0])
    else:
        border = min(1.0, (k + 1) / 6)
        top_typed = max(0, min(len(CREDIT_TOP), int(len(CREDIT_TOP) * (k - 3) / 4)))
        cols = max(0, min(len(letters[0]), int(len(letters[0]) * (k - 5) / 11)))
    full = inner + 2
    drawn = int(full * border)
    sides = border >= 1.0
    shades = GREENS[-len(letters):] if len(letters) <= len(GREENS) else [GREEN] * len(letters)

    def paint(text, col):
        return (col + text + RESET) if color and text.strip() else text

    lines = [lay.pad(full) + paint((tl + h * (full - 2) + tr)[:drawn].ljust(full), GREENS[1])]
    side = v if sides else " "
    lines.append(lay.pad(full) + paint(side, GREENS[1]) + " " + paint(CREDIT_TOP[:top_typed].ljust(inner - 1), GREENS[2])
                 + paint(side, GREENS[1]))
    for row, shade in zip(letters, shades):
        shown = row[:cols]
        glow = shown[-1:] if k is not None and 0 < cols < len(row) else ""
        body = paint(shown[:-1] if glow else shown, shade) + (paint(glow, WHITE) if glow else "")
        lines.append(lay.pad(full) + paint(side, GREENS[1]) + " " + body + " " * (inner - 1 - len(shown))
                     + paint(side, GREENS[1]))
    lines.append(lay.pad(full) + paint((bl + h * (full - 2) + br)[:drawn].ljust(full), GREENS[1]))
    return lines


def _show_lines(lay: _Layout, k, color: bool, rng, thresholds, name) -> list:
    angle = 0.0 if k is None else k * math.pi / 8
    lines = [lay.pad(COIN_COLS) + row for row in _paint_coin(coin_frame(angle), -1 if k is None else k, color)]
    lines.append("")
    progress = 2.0 if k is None else (k - 12) / 16 * 1.15
    for row, thr in zip(lay.title, thresholds):
        lines.append(lay.pad(len(row)) + (_decode(row.rstrip(), thr, progress, rng, color, CYAN, GREY)
                                          if progress > 0 else ""))
    lines.append("")
    btc = _bitcoin_lines(lay.width, 0 if k is None else k, color, lay.unicode_ok)
    show_btc = k is None or k >= 28
    lines.extend((lay.pad(_plain_len(b)) + b) if show_btc else "" for b in btc)
    if name:
        welcome = f"Welcome, {name}."
        show = k is None or k >= 36
        lines.append("")
        lines.append(lay.pad(len(welcome)) + ((BOLD + welcome + RESET) if color else welcome) if show else "")
    return lines


def _draw_block(stream, lines: list, first: bool) -> None:
    if not first:
        stream.write(f"\x1b[{len(lines)}F")
    stream.write("".join(f"\x1b[2K{ln}\n" for ln in lines))
    stream.flush()


def _play(stream, frames: int, make, sleep, seconds: float, animate: bool, rows: int) -> None:
    final = make(None)
    if not animate or len(final) >= rows:
        stream.write("".join(f"{ln.rstrip()}\n" for ln in final))
        stream.flush()
        return
    for k in range(frames):
        _draw_block(stream, make(k), k == 0)
        sleep(seconds)
    _draw_block(stream, final, False)


def play_intro(stream, sleep=time.sleep, size=None, manifesto: bool = False, name=None,
               short_line: bool = False) -> None:
    lay = _Layout(stream, size or terminal_size())
    color, animate = _allowed(stream)
    rng = random.Random(1)
    t_title = _thresholds(lay.title, 3)
    stream.write("\n")
    if animate:
        stream.write("\x1b[?25l")
    try:
        if manifesto:
            _play(stream, _MANIFESTO_FRAMES, lambda k: _manifesto_lines(lay, k, color, animate), sleep, 0.06, animate, lay.rows)
            if animate:
                sleep(0.8)
            stream.write("\n")
        _play(stream, 18, lambda k: _signature_lines(lay, k, color), sleep, 0.05, animate, lay.rows)
        if animate:
            sleep(0.3)
        stream.write("\n")
        _play(stream, 44, lambda k: _show_lines(lay, k, color, rng, t_title, name), sleep, 0.05, animate, lay.rows)
        if animate:  # let it sink in, then give the app a clean screen
            sleep(1.2)
            stream.write("\x1b[2J\x1b[H")
        if short_line:
            stream.write("\n" + lay.pad(len(CHAT_LINE)) + ((GREY + CHAT_LINE + RESET) if color else CHAT_LINE) + "\n")
    finally:
        if animate:
            stream.write("\x1b[?25h")
        stream.write("\n")
        stream.flush()


# ─── Chat header: the coin keeps spinning above the messages ─────────────────

class StickyHeader:
    """Pins the AETHERNODE title, the spinning coin, the green credit and the
    bitcoin line at the top of the terminal, with the chat scrolling in a
    region below. Every write holds `lock`, the same lock the chat prints
    under, and saves and restores the cursor so typing is not disturbed. On
    a resize the header re-pins itself at the new size and keeps spinning."""

    def __init__(self, stream, lock, title: str, tick: float = 0.12):
        self.stream, self.lock, self.title, self.tick = stream, lock, title, tick
        self._stop = threading.Event()
        self._thread = None
        self._region_set = False
        self._frame = 0
        self.unicode_ok = _unicode_ok(stream)
        self.head = header_title_art(self.unicode_ok)
        self.height = len(self.head) + 1 + COIN_ROWS + 1

    def _fits(self, size):
        cols, rows = size
        for btc_len in (68, 56):
            if COIN_COLS + 3 + btc_len <= cols - 1 and rows >= self.height + 8:
                return btc_len
        return None

    def _pin(self, size) -> None:
        cols, rows = size
        self.size, self.width = (cols, rows), self._fits(size)
        self.rule = ("─" if self.unicode_ok else "-") * (cols - 1)
        self.stream.write(f"\x1b7\x1b[{self.height + 1};{rows}r\x1b8")
        self._region_set = True

    def start(self) -> bool:
        color, animate = _allowed(self.stream)
        size = tuple(terminal_size())
        if not animate or self._fits(size) is None:
            return False
        with self.lock:
            self.stream.write("\x1b[2J\x1b[H")
            self._pin(size)
            self._draw()
            self.stream.write(f"\x1b[{self.height + 1};1H")
            self.stream.flush()
        self._thread = threading.Thread(target=self._run, name="aether-banner", daemon=True)
        self._thread.start()
        return True

    def _lines(self) -> list:
        k = self._frame
        lines = [f"  {CYAN}{row}{RESET}" for row in self.head]
        lines.append("")
        coin = _paint_coin(coin_frame(k * math.pi / 8), k, True)
        panel = [""] * COIN_ROWS
        panel[3] = f"{BOLD}{self.title}{RESET}"
        panel[4] = f"{GREENS[2]}{CREDIT_TOP} {GREEN}BARACK OS{RESET}"
        panel[6] = _bitcoin_lines(self.width, k, True, self.unicode_ok)[0]
        panel[8] = f"{GREY}Enter: send.  Empty: refresh.  /history.  /file <path>.  /q: quit.{RESET}"
        panel[9] = f"{GREY}{CHAT_LINE}{RESET}"
        lines.extend(f"{c}   {p}" for c, p in zip(coin, panel))
        lines.append(f"{GREY}{self.rule}{RESET}")
        return lines

    def _draw(self) -> None:
        body = "".join(f"\x1b[{i + 1};1H\x1b[2K{ln}" for i, ln in enumerate(self._lines()))
        self.stream.write(f"\x1b7{body}\x1b8")
        self.stream.flush()

    def _run(self) -> None:
        while not self._stop.wait(self.tick):
            try:
                size = tuple(terminal_size())
                with self.lock:
                    if size != self.size:
                        if self._fits(size) is None:  # too small now: give the screen back, wait
                            if self._region_set:
                                self.stream.write("\x1b7\x1b[r\x1b8")
                                self.stream.flush()
                                self._region_set = False
                            self.size = size
                            continue
                        self._pin(size)
                    elif not self._region_set:
                        continue
                    self._frame += 1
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


# ─── Motion for the other commands ────────────────────────────────────────────
# Small pieces the client uses on a real terminal only (see animated()):
# a spinner for slow steps, a celebrated result line, a decoded reveal for
# the address, typed text and a table drawn row by row. Callers keep their
# plain output for anything that is not a terminal.

SPIN_UNICODE = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
SPIN_ASCII = "|/-\\"


def animated(stream) -> bool:
    """True on a real terminal with color and animation allowed."""
    return _allowed(stream)[1]


class Spinner:
    """One line that spins while a step runs, then turns into a tick (or a
    cross). Shown at least `min_seconds` so even a fast step is seen; draws
    under `lock` when the line is shared with other printers (the chat)."""

    def __init__(self, stream, label: str, lock=None, tick: float = 0.08, min_seconds: float = 0.25):
        self.stream, self.label, self.tick, self.min_seconds = stream, label, tick, min_seconds
        self.lock = lock or threading.Lock()
        self.unicode_ok = _unicode_ok(stream)
        self.frames = SPIN_UNICODE if self.unicode_ok else SPIN_ASCII
        self._stop = threading.Event()
        self._thread = None
        self._i = 0
        self._t0 = 0.0

    def draw(self) -> None:
        """Redraw the spinner on the current line (callers hold the lock)."""
        frame = self.frames[self._i % len(self.frames)]
        self.stream.write(f"\r\x1b[2K  {GREEN}{frame}{RESET} {GREY}{self.label}{RESET}")
        self.stream.flush()

    def start(self) -> "Spinner":
        self._t0 = time.monotonic()
        with self.lock:
            self.draw()
        self._thread = threading.Thread(target=self._run, name="aether-spinner", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.tick):
            with self.lock:
                self._i += 1
                try:
                    self.draw()
                except (OSError, ValueError):
                    return

    def finish(self, ok: bool = True, note: str = "", clear: bool = False) -> None:
        left = self.min_seconds - (time.monotonic() - self._t0)
        if ok and left > 0:
            time.sleep(left)
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        tick = "✓" if self.unicode_ok else "+"
        cross = "✗" if self.unicode_ok else "x"
        with self.lock:
            if clear:
                self.stream.write("\r\x1b[2K")
            else:
                mark = f"{GREEN}{tick}{RESET}" if ok else f"{RED}{cross}{RESET}"
                self.stream.write(f"\r\x1b[2K  {mark} {self.label}{(' ' + note) if note else ''}\n")
            self.stream.flush()


def celebrate(stream, text: str, sleep=time.sleep, frames: int = 8) -> None:
    """A result line with sparks twinkling around it, ending with a ₿."""
    uni = _unicode_ok(stream)
    sign = "₿" if uni else "B"
    sparks = ("✦", "✧", "·", "✧") if uni else ("*", "+", ".", "+")
    for k in range(frames):
        a, b = sparks[k % len(sparks)], sparks[(k + 2) % len(sparks)]
        stream.write(f"\r\x1b[2K  {BRIGHT}{a}{RESET} {GREEN}{BOLD}{text}{RESET} {BRIGHT}{b}{RESET}")
        stream.flush()
        sleep(0.05)
    stream.write(f"\r\x1b[2K  {GREEN}{BOLD}{text}{RESET}  {GOLD}{sign}{RESET}\n")
    stream.flush()


def reveal(stream, text: str, color: str = None, sleep=time.sleep, frames: int = 14) -> None:
    """Decode `text` in place (noise settling into the real characters), on
    one physical line however the terminal wraps it, so it copies whole."""
    color = color or GREEN
    cols = max(terminal_size().columns, 20)
    rows = -(-(len(text) + 2) // cols)
    stream.write("\n" * rows + f"\x1b[{rows}F\x1b7")
    rng = random.Random(7)
    thresholds = _thresholds([text], 11)[0]
    for k in range(frames):
        progress = (k + 1) / frames * 1.15
        stream.write("\x1b8  " + _decode(text, thresholds, progress, rng, True, color, GREY))
        stream.flush()
        sleep(0.04)
    stream.write(f"\x1b8  {color}{text}{RESET}\n")
    stream.flush()


def typewrite(stream, prefix: str, text: str, suffix: str = "", sleep=time.sleep, seconds: float = 0.3) -> None:
    """Write prefix, then `text` in a few quick bursts, then suffix and a
    newline. `text` must already be safe to display."""
    stream.write(prefix)
    steps = max(1, min(len(text), 12))
    size = -(-len(text) // steps) if text else 0
    for i in range(0, len(text), size or 1):
        stream.write(text[i:i + size])
        stream.flush()
        sleep(seconds / steps)
    stream.write(suffix + "\n")
    stream.flush()


def table(stream, rows: list, sleep=time.sleep) -> None:
    """A rounded two-column table drawn row by row. Cells must already be
    safe to display."""
    uni = _unicode_ok(stream)
    h, v = ("─", "│") if uni else ("-", "|")
    tl, tm, tr, bl, bm, br = ("╭", "┬", "╮", "╰", "┴", "╯") if uni else ("+",) * 6
    w0 = max(len(a) for a, _ in rows) + 2
    w1 = max(len(b) for _, b in rows) + 2
    stream.write(f"  {GREY}{tl}{h * w0}{tm}{h * w1}{tr}{RESET}\n")
    for a, b in rows:
        stream.write(f"  {GREY}{v}{RESET} {BOLD}{a.ljust(w0 - 1)}{RESET}{GREY}{v}{RESET} "
                     f"{GREY}{b.ljust(w1 - 1)}{RESET}{GREY}{v}{RESET}\n")
        stream.flush()
        sleep(0.05)
    stream.write(f"  {GREY}{bl}{h * w0}{bm}{h * w1}{br}{RESET}\n")
    stream.flush()


def card_top(stream, title: str, width: int = 50) -> str:
    h, tl = ("─", "╭") if _unicode_ok(stream) else ("-", "+")
    return f"  {BOLD}{CYAN}{tl}{h} {title} {h * max(2, width - len(title) - 3)}{RESET}"


def card_side(stream) -> str:
    return f"{CYAN}{'│' if _unicode_ok(stream) else '|'}{RESET} "


def card_bottom(stream, width: int = 50) -> str:
    h, bl = ("─", "╰") if _unicode_ok(stream) else ("-", "+")
    return f"  {CYAN}{bl}{h * width}{RESET}"
