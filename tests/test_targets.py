import pytest

from scanner.utils.targets import MAX_CIDR_HOSTS, parse_targets, is_valid_target_spec


def test_single_ip():
    assert parse_targets(["192.168.1.10"]) == ["192.168.1.10"]


def test_cidr_expands():
    assert parse_targets(["10.0.0.0/30"]) == ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_hostname_is_kept_as_written():
    assert parse_targets(["scanme.nmap.org"]) == ["scanme.nmap.org"]


def test_duplicates_collapse():
    assert parse_targets(["10.0.0.1", "10.0.0.1"]) == ["10.0.0.1"]


def test_target_file(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("# comment\n10.0.0.1\n\n10.0.0.2\n")
    assert parse_targets([str(f)]) == ["10.0.0.1", "10.0.0.2"]


def test_target_file_reports_the_bad_line_instead_of_skipping_it(tmp_path):
    """Regression: an unusable line used to vanish, so the report showed
    nothing for a host the user believed was scanned."""
    f = tmp_path / "targets.txt"
    f.write_text("# comment\n10.0.0.1\n\n10.0.0.256\n")
    with pytest.raises(ValueError) as excinfo:
        parse_targets([str(f)])
    message = str(excinfo.value)
    assert "line 4" in message
    assert "10.0.0.256" in message


def test_target_file_lists_every_bad_line(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("10.0.0.1\nbad one!!\n10.0.0.256\n")
    with pytest.raises(ValueError) as excinfo:
        parse_targets([str(f)])
    assert "2 unusable line(s)" in str(excinfo.value)


def test_invalid_cidr_raises():
    with pytest.raises(ValueError):
        parse_targets(["10.0.0.0/99"])


def test_oversized_cidr_is_refused_before_it_allocates():
    """Regression: 10.0.0.0/8 used to expand to 16.7M hosts and take the
    machine down with it."""
    with pytest.raises(ValueError) as excinfo:
        parse_targets(["10.0.0.0/8"])
    assert str(MAX_CIDR_HOSTS) in str(excinfo.value)


def test_the_largest_allowed_cidr_still_works():
    assert len(parse_targets(["10.0.0.0/16"])) == MAX_CIDR_HOSTS


def test_ipv6_is_refused_with_a_clear_message():
    with pytest.raises(ValueError):
        parse_targets(["2001:db8::/126"])


def test_invalid_target_raises():
    with pytest.raises(ValueError):
        parse_targets(["not a target!!"])


@pytest.mark.parametrize("spec", ["10.0.0.1", "example.com", "a-b.example.co.uk", "localhost"])
def test_valid_specs(spec):
    assert is_valid_target_spec(spec)


@pytest.mark.parametrize("spec", ["", "exa mple.com", "10.0.0.256", "-bad.example"])
def test_invalid_specs(spec):
    assert not is_valid_target_spec(spec)
