"""
    Unit tests for :mod:`ccai.sysman.windows.powershellescaping`.

    The helpers are pure string functions, so the tests need no
    command runner.  Typographic quote characters are written with
    ``chr()`` so that this file stays plain ASCII.
"""

from ccai import testbase

from ccai.sysman.windows.powershellescaping import (
    PS_SINGLE_QUOTE_CHARACTERS,
    ps_escape_single_quoted,
    ps_single_quoted_literal,
    ps_string_expression,
    ps_windows_command_line_expression,
)


_QUOTE_CODE_POINTS = (0x27, 0x2018, 0x2019, 0x201A, 0x201B)


def test_ps_escape_single_quoted_doubles_every_quote_character():
    """
        Each of the five characters PowerShell accepts as a single
        quote is doubled (MYT-025): U+0027 and the typographic quotes
        U+2018, U+2019, U+201A and U+201B.
    """
    testbase.assert_equal(len(PS_SINGLE_QUOTE_CHARACTERS), 5)
    for code_point in _QUOTE_CODE_POINTS:
        quote = chr(code_point)
        testbase.assert_true(quote in PS_SINGLE_QUOTE_CHARACTERS)
        escaped = ps_escape_single_quoted(value="a" + quote + "b")
        testbase.assert_equal(escaped, "a" + quote + quote + "b")
    return


def test_ps_escape_single_quoted_closing_quote_cannot_end_the_literal():
    """
        A value that tries to close the literal with a typographic
        quote and append a command keeps every quote doubled, so no
        quote character in the result stands alone.
    """
    payload = "x" + chr(0x2019) + "; Remove-Item C:\\ -Recurse; " + chr(0x2018)
    escaped = ps_escape_single_quoted(value=payload)
    testbase.assert_equal(escaped.count(chr(0x2019)), 2)
    testbase.assert_equal(escaped.count(chr(0x2018)), 2)
    testbase.assert_true(chr(0x2019) + chr(0x2019) in escaped)
    testbase.assert_true(chr(0x2018) + chr(0x2018) in escaped)
    return


def test_ps_escape_single_quoted_leaves_plain_text_unchanged():
    """
        Nothing but the quote characters is special inside a
        single-quoted literal; ``None`` renders as the empty string.
    """
    plain = "C:\\Program Files\\x $env:TEMP `n \"q\" ;|&"
    testbase.assert_equal(ps_escape_single_quoted(value=plain), plain)
    testbase.assert_equal(ps_escape_single_quoted(value=None), "")
    return


def test_ps_single_quoted_literal_wraps_value():
    """
        The literal form adds the surrounding ASCII quotes.
    """
    testbase.assert_equal(
        ps_single_quoted_literal(value="O'Brien"), "'O''Brien'",
    )
    return


def test_ps_string_expression_has_no_double_quote():
    """
        A value with double quotes is rendered as a concatenation that
        spells each one ``[char]34`` (MYT-494); a value without is a
        plain single-quoted literal.
    """
    testbase.assert_equal(ps_string_expression(value="plain"), "'plain'")
    expression = ps_string_expression(value='a "b c"')
    testbase.assert_true('"' not in expression)
    testbase.assert_equal(
        expression, "('a ' + [char]34 + 'b c' + [char]34 + '')",
    )
    return


def test_ps_windows_command_line_expression_keeps_plain_arguments():
    """
        Arguments that need no quoting are joined with a space, as
        before.
    """
    expression = ps_windows_command_line_expression(
        arguments=["-c", "Get-Date"],
    )
    testbase.assert_equal(expression, "'-c Get-Date'")
    return


def test_ps_windows_command_line_expression_quotes_argument_with_space():
    """
        An argument with a space is enclosed in double quotes in the
        command line (MYT-494), written ``[char]34`` in the script.
    """
    expression = ps_windows_command_line_expression(
        arguments=["--target", "D:\\My Backups"],
    )
    testbase.assert_equal(
        expression,
        "('--target ' + [char]34 + 'D:\\My Backups' + [char]34 + '')",
    )
    return
