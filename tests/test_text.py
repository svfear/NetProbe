import pytest

from scanner.utils.text import clean_remote_text, csv_cell, html_escape, strip_control_chars


def test_control_characters_are_removed():
    assert strip_control_chars('a\x1b]0;title\x07b') == 'a]0;titleb'


def test_newlines_and_tabs_collapse_to_spaces():
    assert clean_remote_text('SSH-2.0-x\r\nsecond\tline') == 'SSH-2.0-x second line'


def test_none_stays_none():
    assert clean_remote_text(None) is None


def test_empty_stays_empty():
    assert clean_remote_text('   ') == ''


def test_long_text_is_truncated():
    cleaned = clean_remote_text('x' * 5000)
    assert len(cleaned) <= 200
    assert cleaned.endswith('...')


def test_html_escape_quotes_attributes():
    assert html_escape('<b>"x"</b>') == '&lt;b&gt;&quot;x&quot;&lt;/b&gt;'


@pytest.mark.parametrize('value', ['=1+1', '+1', '-1', '@SUM(A1)', '=cmd|\' /C calc\'!A0'])
def test_csv_formula_prefixes_are_neutralised(value):
    assert csv_cell(value) == "'" + value


def test_csv_plain_text_is_untouched():
    assert csv_cell('OpenSSH 9.6') == 'OpenSSH 9.6'
    assert csv_cell(None) == ''
    assert csv_cell(22) == '22'
