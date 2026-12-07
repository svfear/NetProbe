import pytest

from scanner.utils.ports import parse_ports, get_top_ports, TOP_100_PORTS, TOP_20_PORTS


def test_single_port():
    assert parse_ports("80") == [80]


def test_list_is_sorted_and_deduplicated():
    assert parse_ports("443,80,80,22") == [22, 80, 443]


def test_range():
    assert parse_ports("20-24") == [20, 21, 22, 23, 24]


def test_mixed_list_and_range():
    assert parse_ports("22,80-82,443") == [22, 80, 81, 82, 443]


def test_whitespace_is_tolerated():
    assert parse_ports(" 22 , 80 ") == [22, 80]


@pytest.mark.parametrize("spec", ["0", "65536", "1-70000", "80-70", "abc", "1-", "-5", "22,,x"])
def test_invalid_specs_raise(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_top_ports_uses_the_short_list_at_20_or_below():
    assert get_top_ports(10) == TOP_20_PORTS[:10]
    assert get_top_ports(20) == TOP_20_PORTS


def test_top_ports_uses_the_long_list_above_20():
    assert get_top_ports(50) == TOP_100_PORTS[:50]
    assert len(get_top_ports(100)) == 100
