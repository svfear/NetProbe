import pytest

from scanner.utils.targets import parse_targets, is_valid_target_spec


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
    f.write_text("# comment\n10.0.0.1\n\n10.0.0.2\nnot a target!!\n")
    assert parse_targets([str(f)]) == ["10.0.0.1", "10.0.0.2"]


def test_invalid_cidr_raises():
    with pytest.raises(ValueError):
        parse_targets(["10.0.0.0/99"])


def test_invalid_target_raises():
    with pytest.raises(ValueError):
        parse_targets(["not a target!!"])


@pytest.mark.parametrize("spec", ["10.0.0.1", "example.com", "a-b.example.co.uk", "localhost"])
def test_valid_specs(spec):
    assert is_valid_target_spec(spec)


@pytest.mark.parametrize("spec", ["", "exa mple.com", "10.0.0.256", "-bad.example"])
def test_invalid_specs(spec):
    assert not is_valid_target_spec(spec)
