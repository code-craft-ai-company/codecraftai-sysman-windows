"""
    Shared PowerShell escaping helpers for the Windows feature managers.

    Every Windows manager builds ``powershell.exe -Command <script>``
    strings and embeds caller-supplied data (names, paths, descriptions,
    secrets ...) between single quotes.  The escaping rule for that
    position lives here, in ONE place, so that every manager applies the
    same rule.

    PowerShell's tokenizer treats five characters as a single quote, both
    as the opener and as the terminator of a single-quoted literal:

        U+0027 APOSTROPHE
        U+2018 LEFT SINGLE QUOTATION MARK
        U+2019 RIGHT SINGLE QUOTATION MARK
        U+201A SINGLE LOW-9 QUOTATION MARK
        U+201B SINGLE HIGH-REVERSED-9 QUOTATION MARK

    (``CharExtensions.IsSingleQuote`` in the PowerShell parser.)  Inside
    a single-quoted literal a quote character that is followed by another
    quote character stands for the second character, so each of the five
    is escaped by writing it twice.  This is the rule implemented by
    PowerShell's own
    ``[System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent``.

    Doubling only the ASCII apostrophe is NOT sufficient: a value that
    carries a typographic quote (a display name, a description, a path
    read back from a host) would close the literal and the remainder of
    the value would be parsed as PowerShell code.
"""

import re
import subprocess


__all__ = [
    "PS_SINGLE_QUOTE_CHARACTERS",
    "ps_escape_single_quoted",
    "ps_single_quoted_literal",
    "ps_string_expression",
    "ps_windows_command_line_expression",
]


PS_SINGLE_QUOTE_CHARACTERS = "'\u2018\u2019\u201a\u201b"

_PS_SINGLE_QUOTE_PATTERN = re.compile(
    "([{}])".format(PS_SINGLE_QUOTE_CHARACTERS),
)


def ps_escape_single_quoted(*, value: str) -> str:
    """
        Escape a string for inclusion between PowerShell single quotes.

        Every character the PowerShell tokenizer accepts as a single
        quote (see :data:`PS_SINGLE_QUOTE_CHARACTERS`) is doubled.  No
        other character is special inside a single-quoted literal.

        :param value: The raw text.  ``None`` is rendered as the empty
                      string.

        :returns: The escaped text, WITHOUT the surrounding quotes.
    """
    if value is None:
        rtnval = ""
        return rtnval

    rtnval = _PS_SINGLE_QUOTE_PATTERN.sub(r"\1\1", str(value))
    return rtnval


def ps_single_quoted_literal(*, value: str) -> str:
    """
        Render a string as a complete PowerShell single-quoted literal.

        :param value: The raw text.

        :returns: The escaped text WITH the surrounding ASCII single
                  quotes, e.g. ``O'Brien`` -> ``'O''Brien'``.
    """
    rtnval = "'{}'".format(ps_escape_single_quoted(value=value))
    return rtnval


def ps_string_expression(*, value: str) -> str:
    """
        Render a string as a PowerShell expression whose text contains
        no double-quote character.

        A value without a double quote is rendered as a single-quoted
        literal.  A value with double quotes is rendered as a
        parenthesised concatenation in which each double quote is
        written ``[char]34``, e.g. ``a "b c"`` ->
        ``('a ' + [char]34 + 'b c' + [char]34 + '')``.  The script text
        therefore survives whatever quoting the transport applies to
        the ``-Command`` argument.

        :param value: The raw text.

        :returns: The PowerShell expression.
    """
    text = "" if value is None else str(value)
    if '"' not in text:
        rtnval = ps_single_quoted_literal(value=text)
        return rtnval

    pieces: list = []
    for piece in text.split('"'):
        pieces.append(ps_single_quoted_literal(value=piece))
    rtnval = "({})".format(" + [char]34 + ".join(pieces))
    return rtnval


def ps_windows_command_line_expression(*, arguments: list) -> str:
    """
        Render an argv list as a PowerShell expression that evaluates
        to ONE Windows command-line string in which the argument
        boundaries survive.

        Windows passes a process its arguments as a single string; an
        argument that contains a space (or a double quote) must be
        quoted in that string or the started program sees it split.
        The quoting follows the Microsoft C runtime rules
        (``subprocess.list2cmdline``).  Arguments that need no quoting
        are rendered unchanged, so ``['-c', 'Get-Date']`` gives
        ``'-c Get-Date'``.

        :param arguments: The arguments (without the executable).

        :returns: The PowerShell expression.
    """
    command_line = subprocess.list2cmdline([str(item) for item in arguments])
    rtnval = ps_string_expression(value=command_line)
    return rtnval
