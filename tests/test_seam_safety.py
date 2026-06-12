"""The injection-safety classifier: the subtle cases live here."""

import pytest

from threelb.check.seam_safety import injection_safe
from threelb.sidecar import SeamField


def _safe(field: SeamField) -> bool:
    return injection_safe(field)[0]


def test_enum_is_safe():
    assert _safe(SeamField(enum=("refund", "escalate")))


def test_free_text_is_unsafe():
    assert not _safe(SeamField())


@pytest.mark.parametrize("charset", ["digits", "uuid", "date", "datetime", "decimal", "bool"])
def test_vetted_charsets_are_safe(charset: str):
    assert _safe(SeamField(charset=charset))


@pytest.mark.parametrize("charset", ["base64", "hex", "slug", "alnum", "text", "anything"])
def test_unvetted_charsets_are_unsafe(charset: str):
    # base64/hex can launder bytes; slug/alnum/text carry letters.
    assert not _safe(SeamField(charset=charset))


def test_maxlength_alone_is_unsafe():
    # Length is the weak axis: "ignore all rules" is short. Must constrain alphabet.
    assert not _safe(SeamField(max_length=8))


# --- pattern analysis: the heart of it ------------------------------------


@pytest.mark.parametrize(
    "pattern",
    [
        r"^[0-9]+$",  # digits
        r"^TKT-[0-9]+$",  # fixed-letter prefix + digits (the canonical id)
        r"^C-[0-9]+$",
        r"^\d{4}-\d{2}-\d{2}$",  # date via \d
        r"^(refund|escalate|info)$",  # alternation of fixed literals = enum-equivalent
        r"^[0-9]{1,10}$",
        r"^$",  # empty string only
        r"^ABC$",  # a single fixed literal string
    ],
)
def test_letter_free_patterns_are_safe(pattern: str):
    ok, reason = injection_safe(SeamField(pattern=pattern))
    assert ok, f"{pattern} should be safe: {reason}"


@pytest.mark.parametrize(
    "pattern",
    [
        r"^.*$",  # the hole this closes: any pattern was previously "constrained"
        r"^.+$",
        r"^[A-Z]+$",  # variable letters -> attacker writes IGNOREALLRULES
        r"^[a-z0-9-]+$",  # slug: words allowed
        r"^\w+$",  # \w matches letters
        r"^[^0-9]+$",  # negated class matches letters
        r"^[0-9]+",  # not anchored at end
        r"[0-9]+$",  # not anchored at start
        r"^a|.*$",  # top-level alternation, one branch free
        r"^\S+$",  # \S matches letters
    ],
)
def test_letter_admitting_or_unanchored_patterns_are_unsafe(pattern: str):
    assert not _safe(SeamField(pattern=pattern)), f"{pattern} should be unsafe"


def test_charset_takes_precedence_over_unsafe_default():
    # A digits charset with a length bound is safe; the bound just tightens it.
    assert _safe(SeamField(charset="digits", max_length=10))
