"""Injection-safety classification for seam fields.

A seam field is injection-safe when an attacker who fully controls the
upstream (untrusted) context still cannot use it to smuggle instructions into
the privileged context. The carrier of a prompt injection is *words* — letters
the attacker chooses and arranges. So the safety property is about expressive
capacity, not length: a field is safe iff its permitted values cannot contain
attacker-chosen letters.

Three ways to be safe, increasingly permissive:

- ``enum`` — a finite set the author wrote. The attacker picks from a menu they
  don't control. Always safe.
- ``charset`` — a named, vetted alphabet that admits no attacker-chosen letters
  (digits, uuid, date…). More permissive than an enum (unbounded numeric IDs,
  dates) yet still letter-free. Rich byte encodings (base64, hex blobs) are NOT
  vetted safe: if the privileged side decodes them, arbitrary text is laundered
  through. ``maxLength`` may tighten a charset but never substitutes for it —
  a length bound alone does not stop injection.
- ``pattern`` — an anchored regex whose *variable* positions admit no letters.
  Fixed literal letters are fine (``^TKT-[0-9]+$`` is safe: the attacker can
  only vary the digits); a letter-admitting class or wildcard is not
  (``^[A-Z]+$``, ``^.*$``).

Caveats this module is honest about: it addresses *prompt* injection, not SQL/
shell injection (the privileged tool must still validate its own inputs); and
it is orthogonal to the principal-selecting rule (LT103) — a letter-free
numeric id is injection-safe yet can still name the wrong account.
"""

from __future__ import annotations

from threelb.sidecar import SeamField

# Named alphabets vetted to admit no attacker-chosen letters, used literally.
# Deliberately excludes base64/hex/slug/alnum: those either carry letters or can
# encode arbitrary bytes that a decoding sink would turn back into text.
_SAFE_CHARSETS = {
    "digits": "decimal digits only",
    "decimal": "decimal number (digits, sign, point)",
    "uuid": "fixed-format UUID",
    "date": "ISO date (YYYY-MM-DD)",
    "datetime": "ISO datetime",
    "bool": "boolean literal",
}

# Regex escapes that can match a letter, so they defeat letter-freeness.
_LETTER_ESCAPES = set("wWSDbB")
# Numeric/named code-point escapes that can spell a letter (\x41 == 'A').
_NUMERIC_ESCAPES = set("xuUN")


def injection_safe(field: SeamField) -> tuple[bool, str]:
    """Return (is_safe, reason). A safe field cannot carry attacker-chosen
    letters across the seam."""
    if field.enum:
        return True, "enum: a finite, author-controlled set of values"
    if field.charset is not None:
        if field.charset in _SAFE_CHARSETS:
            return True, f"charset '{field.charset}' ({_SAFE_CHARSETS[field.charset]})"
        return (
            False,
            f"charset '{field.charset}' is not a vetted injection-safe alphabet — it may "
            "contain letters or encode arbitrary bytes",
        )
    if field.pattern is not None:
        return _pattern_safe(field.pattern)
    if field.max_length is not None:
        return (
            False,
            "a length bound alone does not prevent injection — instructions can be terse; "
            "constrain the alphabet with a charset, pattern, or enum",
        )
    return False, "free text — no enum, charset, or pattern constrains the value"


def _pattern_safe(pattern: str) -> tuple[bool, str]:
    """A pattern is injection-safe iff it is fully anchored and admits no
    attacker-chosen letter. Letters as fixed literals (outside a character
    class) are allowed; letters reachable through a class, wildcard, negation,
    or letter-matching escape are not."""
    if not (pattern.startswith("^") and pattern.endswith("$")) or len(pattern) < 2:
        return (
            False,
            "pattern is not fully anchored (^...$), so it constrains only a substring and "
            "leaves the rest free",
        )

    body = pattern[1:-1]
    in_class = False
    paren_depth = 0
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            nxt = body[i + 1] if i + 1 < len(body) else ""
            if nxt in _LETTER_ESCAPES:
                return False, rf"escape '\{nxt}' can match letters"
            if nxt.isdigit():
                return False, rf"backreference/octal '\{nxt}' can reproduce letters"
            if nxt in _NUMERIC_ESCAPES:
                # \xNN, \uNNNN, \UNNNNNNNN, \N{NAME} can encode a letter.
                return False, rf"escape '\{nxt}…' can encode a letter by code point"
            i += 2  # \d, \s, escaped punctuation, etc. — letter-free
            continue
        if in_class:
            if c == "]":
                in_class = False
            elif c.isalpha():
                return False, "a character class admits letters (attacker can form words)"
            i += 1
            continue
        if c == "[":
            in_class = True
            if i + 1 < len(body) and body[i + 1] == "^":
                return False, "a negated character class can match letters"
        elif c == ".":
            return False, "'.' matches any character, including letters"
        elif c == "(":
            paren_depth += 1
        elif c == ")":
            paren_depth = max(0, paren_depth - 1)
        elif c == "|" and paren_depth == 0:
            return False, "top-level alternation can leave a branch unanchored"
        # A literal letter outside a class is a fixed prefix/suffix the author
        # chose; the attacker cannot vary it, so it is safe.
        i += 1

    return True, "pattern admits no attacker-chosen letters (fixed literals only)"
