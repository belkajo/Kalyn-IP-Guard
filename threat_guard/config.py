"""Read the small set of settings needed by the collector and MySQL client."""

import os
from pathlib import Path


class ConfigurationError(Exception):
    """A required setting is missing or invalid."""


def settings(env_file=Path('.env')):
    values = {}
    if env_file.exists():
        for line in env_file.read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('export '):
                line = line[7:].lstrip()
            key, separator, value = line.partition('=')
            if not separator:
                raise ConfigurationError('Invalid .env line')
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[key.strip()] = value
    values.update(os.environ)
    return values


def required(values, key):
    value = values.get(key)
    if not value:
        raise ConfigurationError(f'Missing setting: {key}')
    return value


def mysql_options(values):
    try:
        port = int(required(values, 'DB_PORT'))
    except ValueError:
        raise ConfigurationError('Invalid DB_PORT') from None
    if not 1 <= port <= 65535:
        raise ConfigurationError('Invalid DB_PORT')
    ca = Path(required(values, 'DB_SSL_CA')).expanduser()
    if not ca.is_file():
        raise ConfigurationError('DB_SSL_CA must point to a readable CA file')
    return dict(host=required(values, 'DB_HOST'), port=port,
                username=required(values, 'DB_USER'), password=required(values, 'DE_PASS'),
                database=required(values, 'DB_NAME'), ssl_ca=str(ca),
                ssl_verify_cert=True, ssl_verify_identity=True)
