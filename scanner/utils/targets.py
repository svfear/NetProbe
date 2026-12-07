import ipaddress
import os
import re
from typing import List, Set

# One /16. Above this the expansion is a typo or a job for a scanner that
# streams targets instead of materialising them.
MAX_CIDR_HOSTS = 65536
MAX_REPORTED_PROBLEMS = 5


def parse_targets(target_specs: List[str]) -> List[str]:
    targets: Set[str] = set()
    for spec in target_specs:
        spec = spec.strip()
        if not spec:
            continue
        if os.path.isfile(spec):
            targets.update(parse_target_file(spec))
            continue
        if '/' in spec:
            try:
                network = ipaddress.ip_network(spec, strict=False)
            except ValueError as e:
                raise ValueError(f'Invalid CIDR specification: {spec}. Details: {e}')
            if network.version != 4:
                raise ValueError(f'IPv6 is not supported: {spec}')
            if network.num_addresses > MAX_CIDR_HOSTS:
                raise ValueError(f'{spec} expands to {network.num_addresses} addresses, above the {MAX_CIDR_HOSTS} limit; split it into smaller ranges')
            for ip in network:
                targets.add(str(ip))
        else:
            if not is_valid_target_spec(spec):
                raise ValueError(f'Invalid target format: {spec}')
            targets.add(spec)
    return sorted(list(targets))


def parse_target_file(filepath: str) -> List[str]:
    """Read one target per line. A bad line is an error, never a silent skip.

    Silently dropping a line means the report shows nothing for a host the
    user believes was scanned, which is the one failure a security tool must
    not have.
    """
    targets: Set[str] = set()
    problems: List[str] = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    targets.update(parse_targets([line]))
                except ValueError as e:
                    problems.append(f'line {lineno}: {line!r} ({e})')
    except OSError as e:
        raise OSError(f'Failed to read target file {filepath}: {e}')
    if problems:
        shown = problems[:MAX_REPORTED_PROBLEMS]
        extra = len(problems) - len(shown)
        if extra > 0:
            shown.append(f'and {extra} more')
        raise ValueError(f'{filepath} has {len(problems)} unusable line(s): ' + '; '.join(shown))
    return list(targets)


def is_valid_target_spec(spec: str) -> bool:
    try:
        ipaddress.ip_address(spec)
        return True
    except ValueError:
        pass
    # A dotted quad of digits that is not a valid address must not slip through
    # as a "hostname" and fail later at resolve time.
    if re.fullmatch(r'[0-9.]+', spec):
        return False
    hostname_regex = '^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?\\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?$'
    if re.match(hostname_regex, spec):
        return True
    return False
