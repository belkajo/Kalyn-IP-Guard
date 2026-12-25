"""Run migrations using the same TLS configuration as the collector."""

from alembic import context

from threat_guard.config import settings
from threat_guard.database import create_database_engine
from threat_guard.models import Base


def run_migrations(connection):
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    context.configure(dialect_name='mysql', target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    connection = context.config.attributes.get('connection')
    if connection is not None:
        run_migrations(connection)
    else:
        engine = create_database_engine(settings())
        try:
            with engine.connect() as connection:
                run_migrations(connection)
        finally:
            engine.dispose()
