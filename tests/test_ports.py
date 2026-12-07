import pytest

from scanner.utils.ports import parse_ports, get_top_ports, TOP_PORTS, TOP_20_PORTS, MAX_TOP_PORTS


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


@pytest.mark.parametrize("spec", ["0", "65536", "1-70000", "80-70", "abc", "1-", "-5", "22,,x", ""])
def test_invalid_specs_raise(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_there_is_one_ordered_list():
    """The short list is the head of the long list, not a second opinion."""
    assert TOP_20_PORTS == TOP_PORTS[:20]
    assert len(TOP_PORTS) == MAX_TOP_PORTS == 100


def test_top_ports_returns_exactly_what_was_asked_for():
    for count in (1, 5, 20, 21, 50, 99, 100):
        assert get_top_ports(count) == TOP_PORTS[:count]
        assert len(get_top_ports(count)) == count


def test_asking_for_more_ports_never_drops_one():
    """Regression: --top-ports 21 used to scan a different set from 20, and
    lost 443, 445, 3306, 3389 and 8080 on the way."""
    for count in range(1, MAX_TOP_PORTS):
        smaller = set(get_top_ports(count))
        larger = set(get_top_ports(count + 1))
        assert smaller <= larger, f"top {count} is not contained in top {count + 1}: {sorted(smaller - larger)}"


@pytest.mark.parametrize("count", [0, -5, 101, 200, 100000])
def test_top_ports_out_of_range_raises(count):
    with pytest.raises(ValueError):
        get_top_ports(count)


@pytest.mark.parametrize("count", [1.5, "50", None])
def test_top_ports_needs_a_whole_number(count):
    with pytest.raises(ValueError):
        get_top_ports(count)
