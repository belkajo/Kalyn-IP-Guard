"""SQLAlchemy models for the initial threat lists."""

from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class BlockedIp(Base):
    __tablename__ = 'blocked_ips'
    __table_args__ = (
        CheckConstraint('OCTET_LENGTH(ip) IN (4, 16)', name='ck_blocked_ip_length'),
        CheckConstraint('abuseipdb_score BETWEEN 0 AND 100', name='ck_blocked_abuseipdb_score'),
        Index('idx_blocked_last_seen', 'last_seen_at'),
    )

    id: Mapped[int] = mapped_column(mysql.BIGINT(unsigned=True), primary_key=True, autoincrement=True)
    ip: Mapped[bytes] = mapped_column(mysql.VARBINARY(16), nullable=False, unique=True)
    first_seen_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
    abuseipdb_score: Mapped[int | None] = mapped_column(mysql.TINYINT(unsigned=True), nullable=True)
    abuseipdb_checked_at: Mapped[datetime | None] = mapped_column(mysql.DATETIME(fsp=6), nullable=True)
    cloudflare_item_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DangerousIp(Base):
    __tablename__ = 'dangerous_ips'

    id: Mapped[int] = mapped_column(mysql.BIGINT(unsigned=True).with_variant(Integer, 'sqlite'), primary_key=True, autoincrement=True)
    blocked_ip_id: Mapped[int] = mapped_column(
        mysql.BIGINT(unsigned=True).with_variant(Integer, 'sqlite'),
        ForeignKey('blocked_ips.id', name='fk_dangerous_blocked_ip'), nullable=False, unique=True)
    added_at: Mapped[datetime] = mapped_column(mysql.DATETIME(fsp=6), nullable=False)
