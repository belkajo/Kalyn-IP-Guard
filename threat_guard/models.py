"""SQLAlchemy models for the initial threat lists."""

from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, Index
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class BlockedIp(Base):
    __tablename__ = 'blocked_ips'
    __table_args__ = (
        CheckConstraint('OCTET_LENGTH(ip) IN (4, 16)', name='ck_blocked_ip_length'),
        Index('idx_blocked_last_seen', 'last_seen_at'),
    )

    id: Mapped[int] = mapped_column(mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    ip: Mapped[bytes] = mapped_column(mysql.VARBINARY(16), nullable=False, unique=True)
    first_seen_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
    public_blacklist_listed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    public_blacklist_checked_at: Mapped[datetime | None] = mapped_column(mysql.DATETIME(fsp=6), nullable=True)


class DangerousIp(Base):
    __tablename__ = 'dangerous_ips'
    __table_args__ = (
        CheckConstraint('OCTET_LENGTH(ip) IN (4, 16)', name='ck_dangerous_ip_length'),
    )

    id: Mapped[int] = mapped_column(mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    ip: Mapped[bytes] = mapped_column(mysql.VARBINARY(16), nullable=False, unique=True)
    added_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
