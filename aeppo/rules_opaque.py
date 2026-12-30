"""Content a reviewer cannot read: committed executables (BIN001), fonts and images that are text
(BIN002), encoded blobs (OBF001), minified or packed source (OBF002), code pushed out of view by
whitespace (OBF003), markers of known malware campaigns (MAL002) and lookalike letters in
identifiers (SRC002).

Binaries are recognized by their header bytes only; nothing is loaded or run.
"""
import re
import struct


BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".node", ".bin", ".elf"}
HEADER_BYTES = 4096

_MACHO_MAGICS = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}


def might_be_binary(path):
    """Return True when ``path`` is worth reading a header from (no suffix, a binary suffix, or ``.so.1``)."""
    suffix = path.suffix.lower()
    return not suffix or suffix in BINARY_SUFFIXES or ".so." in path.name or suffix[1:].isdigit()


def executable_format(header):
    """Return "ELF", "Mach-O" or "PE" when ``header`` starts an executable or shared library, else None."""
    if header.startswith(b"\x7fELF"):
        return "ELF"
    if header[:4] in _MACHO_MAGICS:
        return "Mach-O"
    if header.startswith(b"\xca\xfe\xba\xbe") and len(header) >= 8:
        # Universal Mach-O binaries and Java class files share this magic; a universal binary
        # counts its architectures (a handful), a class file stores its version (45 or more).
        return "Mach-O" if struct.unpack(">I", header[4:8])[0] < 20 else None
    if header.startswith(b"MZ") and len(header) >= 64:
        offset = struct.unpack("<I", header[60:64])[0]
        if offset + 4 <= len(header) and header[offset:offset + 4] == b"PE\0\0":
            return "PE"
    return None


# Fonts and images are binary formats: every real one has NUL bytes in its first few kilobytes.
# A file with one of these names that reads as text is something else under a harmless name; the
# PolinRider campaign ships its loader as public/fonts/fa-solid-400.woff2.
DISGUISE_SUFFIXES = {".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico"}
_LFS_POINTER = b"version https://git-lfs.github.com/spec/"
_CODE_WORDS = re.compile(r"\b(?:function|require|import|eval|return|var|const|let|module\.exports|global)\b|=>")


def disguised_text(header):
    """Return True when ``header`` (the first bytes of a font or image file) is text, not the format."""
    header = header.lstrip(b"\xef\xbb\xbf")
    if not header.strip() or b"\0" in header or header.startswith(_LFS_POINTER):
        return False
    printable = sum(1 for byte in header if byte in (9, 10, 13) or 32 <= byte < 127 or byte >= 128)
    return printable >= len(header) * 0.95


def disguise_findings(name, text):
    """Return [(line, rule_id, severity, message)]: one BIN002 for a font or image that is text."""
    kind = "font" if name.lower().endswith((".woff", ".woff2", ".ttf", ".otf", ".eot")) else "image"
    if _CODE_WORDS.search(text):
        return [(1, "BIN002", "high", "This {} file is JavaScript or other code, not a {}; malware hides loaders under asset names.".format(kind, kind))]
    return [(1, "BIN002", None, "This {} file is plain text, not a {}.".format(kind, kind))]


# Code placed after a long run of spaces or tabs sits far off screen in editors and diffs: the
# PolinRider campaign appends its loader to next.config.js, postcss.config.js and similar files
# after about 280 spaces. Alignment padding in tables and comments stays well below this.
_PADDED_CODE = re.compile(r"\S([ \t]{150,})(\S.*)$")
_PADDED_PUNCTUATION = re.compile(r"[;(){}=]")


def hidden_code_findings(lines):
    """Return [(line, rule_id, severity, message)]: one OBF003 per file, at the first padded line."""
    for line_number, line in enumerate(lines, start=1):
        match = _PADDED_CODE.search(line)
        if match and _PADDED_PUNCTUATION.search(match.group(2)):
            message = "Code starts after {} blank characters on this line, out of view in editors and diffs.".format(len(match.group(1)))
            return [(line_number, "OBF003", None, message)]
    return []


# Strings the PolinRider / "Contagious Interview" loaders write into infected JavaScript
# (github.com/orgs/community/discussions/188732). Each is specific enough not to appear in
# ordinary code: global['!'] holds the campaign tag, the second pattern names its string table.
_CAMPAIGN_MARKERS = (
    ("PolinRider", re.compile(r"""global\s*\[\s*['"](?:!|_V)['"]\s*\]\s*=\s*['"][A-Z]?\d+-\d+""")),
    ("PolinRider", re.compile(r"""\b_\$_1e42\b""")),
    ("PolinRider", re.compile(r"""global\s*\[\s*['"]r['"]\s*\]\s*=\s*require\b.{0,40}\bglobal\.m\s*=\s*module\b""")),
)


def campaign_findings(lines):
    """Return [(line, rule_id, severity, message)]: one MAL002 per file, at the first marker."""
    for line_number, line in enumerate(lines, start=1):
        for campaign, pattern in _CAMPAIGN_MARKERS:
            if pattern.search(line):
                message = "Contains a marker of the {} malware campaign; this file was likely infected.".format(campaign)
                return [(line_number, "MAL002", None, message)]
    return []


# Base64 runs of 400+ characters mixing cases and digits, or hex runs of 400+ digits. Images and
# fonts in data: URIs and inline source maps are ordinary and skipped.
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_HEX_RUN = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{400,}")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){150,}")
_BENIGN_PREFIX = re.compile(r"(?:data:(?:image|font|audio|video)/[\w.+-]+|data:application/(?:font|x-font)[\w.+-]*|sourceMappingURL=data:[\w/+.-]+)(?:;[\w=-]+)*;base64,$")
_DECODE = re.compile(r"\b(?:b64decode|b32decode|a85decode|unhexlify|fromhex|decodebytes|atob|zlib\.decompress|marshal\.loads)\b|Buffer\.from\([^)]*['\"](?:base64|hex)['\"]|base64\s+(?:-d|--decode)|\bxxd\s+-r|String\.fromCharCode")
_EXECUTE = re.compile(r"\b(?:exec|eval|compile|Function|execSync|spawn|system|popen)\s*\(|\|\s*(?:ba|z)?sh\b|\bsh\s+-c\b")


def _is_base64_blob(text):
    return any(char.isupper() for char in text) and any(char.islower() for char in text) and any(char.isdigit() for char in text)


def _blob_lines(lines):
    found = []
    for line_number, line in enumerate(lines, start=1):
        if len(line) < 300:
            continue
        for match in _BASE64_RUN.finditer(line):
            if _is_base64_blob(match.group(0)) and not _BENIGN_PREFIX.search(line[max(0, match.start() - 80):match.start()]):
                found.append(line_number)
                break
        else:
            if _HEX_RUN.search(line) or _HEX_ESCAPES.search(line):
                found.append(line_number)
    return found


def blob_findings(lines):
    """Return [(line, rule_id, severity, message)]: one OBF001 per file, at the first blob."""
    blobs = _blob_lines(lines)
    if not blobs:
        return []
    text = "\n".join(lines)
    count = "" if len(blobs) == 1 else " ({} lines with blobs)".format(len(blobs))
    if _DECODE.search(text) and _EXECUTE.search(text):
        return [(blobs[0], "OBF001", "high", "Large encoded blob in a file that decodes data and runs code; it may be a hidden payload{}.".format(count))]
    return [(blobs[0], "OBF001", None, "Large encoded blob (base64 or hex) in source code{}; decode it to see what it contains.".format(count))]


_PACKED_LENGTH = {"js": 5000, "other": 2000}
# Minified code is dense with statement punctuation; a long line that is one string or a data
# table (Unicode ranges, word lists) is not.
_CODE_PUNCTUATION = re.compile(r"[;(){}]")
_MIN_PUNCTUATION_RATIO = 1 / 50


def packed_findings(lines, language, skip_lines=()):
    """Return [(line, rule_id, severity, message)]: one OBF002 at the first very long line."""
    limit = _PACKED_LENGTH["js" if language == "js" else "other"]
    for line_number, line in enumerate(lines, start=1):
        if len(line) >= limit and line_number not in skip_lines and len(_CODE_PUNCTUATION.findall(line)) >= len(line) * _MIN_PUNCTUATION_RATIO:
            severity = "low" if language == "js" else None
            message = "Source line is {} characters long; minified or packed code hides what it does.".format(len(line))
            return [(line_number, "OBF002", severity, message)]
    return []


# Cyrillic and Greek letters drawn like Latin ones. A word that mixes them with ASCII letters
# (``p\u0430ypal`` written with a Cyrillic ``\u0430``) looks like one name and is another.
_CONFUSABLES = set("аеорсухіјѕԁһӏԛԝАВЕЅІЈКМНОРСТХУԌονΑΒΕΖΗΙΚΜΝΟΡΤΥΧϲϳ")
_WORD = re.compile(r"[^\W\d_](?:\w)*")
_LATIN = re.compile(r"[A-Za-z]")
# A whole-line comment cannot change what code does: security docs and tests write lookalikes
# there on purpose (`\u0430pple.com` to explain IDN homographs). Identifiers and strings stay checked.
_COMMENT_LINE = re.compile(r"^\s*(?://|#(?!include\b|define\b|if)|/\*|\*|--\s|<!--)")


def homoglyph_findings(lines):
    """Return [(line, rule_id, severity, message)] for words mixing ASCII letters with lookalikes."""
    found = []
    for line_number, line in enumerate(lines, start=1):
        if line.isascii() or _COMMENT_LINE.match(line):
            continue
        # "\nОставьте" in a string is an escape and a Cyrillic word, not one mixed word.
        line = re.sub(r"\\(?:[nrtvfab0]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})", " ", line)
        for match in _WORD.finditer(line):
            word = match.group(0)
            lookalikes = [char for char in word if char in _CONFUSABLES]
            # A deceptive name reads as Latin: every non-ASCII letter in it is a lookalike. A real
            # Cyrillic or Greek word has letters that look like nothing in Latin (в, ж, я, λ).
            genuine = any(not char.isascii() and char.isalpha() and char not in _CONFUSABLES for char in word)
            if lookalikes and _LATIN.search(word) and not genuine:
                message = "'{}' mixes Latin letters with lookalike {} (U+{:04X}); it is a different name from the one it appears to be.".format(
                    word.encode("ascii", "replace").decode("ascii"), "Cyrillic" if "Ѐ" <= lookalikes[0] <= "ԯ" else "Greek", ord(lookalikes[0]))
                found.append((line_number, "SRC002", None, message))
                break
    return found
