from dataclasses import dataclass
from fnmatch import fnmatchcase

LEVELS = ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'OFF')


@dataclass(frozen=True)
class Policy:
    fail_on: str = 'INFO'
    disabled: tuple = ()
    exclude: tuple = ()

    def includes(self, path):
        return not any(fnmatchcase(path, pattern) for pattern in self.exclude)


def load_policy(path):
    if path is None:
        return Policy()
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    from .engine import REGISTRY
    with open(path, 'rb') as stream:
        document = tomllib.load(stream)
    if set(document) != {'agentguard'}:
        raise ValueError('expected agentguard table')
    data = document['agentguard']
    if not isinstance(data, dict) or set(data) - {'fail_on', 'disabled', 'exclude'}:
        raise ValueError('unknown policy setting')
    for key in ('disabled', 'exclude'):
        values = data.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError('expected list of strings')
    policy = Policy(**data)
    if policy.fail_on not in LEVELS or set(policy.disabled) - REGISTRY.keys():
        raise ValueError('unknown threshold or rule')
    return policy
