"""SQLite models and small session-scoped repository methods."""
from datetime import datetime, timezone, timedelta
import secrets
import json
from pathlib import Path
from contextlib import contextmanager
from argon2 import PasswordHasher
from sqlalchemy import (create_engine, event, String, Integer, Boolean, Float, DateTime,
                        ForeignKey, BigInteger, select, func, Index)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


class Base(DeclarativeBase):
    pass


def utcnow():
    return datetime.now(timezone.utc)


class Admin(Base):
    __tablename__ = 'admin_users'
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))


class Client(Base):
    __tablename__ = 'socks_clients'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    username: Mapped[str] = mapped_column(String(120), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    max_connections: Mapped[int] = mapped_column(Integer, default=100)
    pinned_server_id: Mapped[int | None] = mapped_column(ForeignKey('ssh_servers.id'), nullable=True)
    allow_fallback: Mapped[bool] = mapped_column(Boolean, default=False)
    total_connections: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_uploaded: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_downloaded: Mapped[int] = mapped_column(BigInteger, default=0)
    last_active: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SSHServer(Base):
    __tablename__ = 'ssh_servers'
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(120))
    key_file: Mapped[str] = mapped_column(String(255))
    known_hosts_file: Mapped[str] = mapped_column(String(255))
    priority: Mapped[int] = mapped_column(Integer, default=100)
    weight: Mapped[int] = mapped_column(Integer, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class SSHKeyEnrollment(Base):
    __tablename__ = 'ssh_key_enrollments'
    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    port: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(120), primary_key=True)
    key_file: Mapped[str] = mapped_column(String(255), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    known_hosts_file: Mapped[str] = mapped_column(String(255))


class Routing(Base):
    __tablename__ = 'routing_settings'
    id: Mapped[int] = mapped_column(primary_key=True)
    mode: Mapped[str] = mapped_column(String(40), default='failover')
    manual_server_id: Mapped[int | None] = mapped_column(Integer)
    auto_failback: Mapped[bool] = mapped_column(Boolean, default=True)


class ApplicationSetting(Base):
    __tablename__ = 'application_settings'
    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    value: Mapped[str] = mapped_column(String(500))


class TrafficSample(Base):
    __tablename__ = 'traffic_samples'
    id: Mapped[int] = mapped_column(primary_key=True)
    when: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    bytes_uploaded: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_downloaded: Mapped[int] = mapped_column(BigInteger, default=0)
    active_connections: Mapped[int] = mapped_column(Integer, default=0)


class SSHLatencySample(Base):
    __tablename__ = 'ssh_latency_samples'
    __table_args__ = (Index('ix_ssh_latency_samples_when', 'when'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(Integer, nullable=False)
    when: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)


class RouteEvent(Base):
    __tablename__ = 'route_events'
    __table_args__ = (Index('ix_route_events_when', 'when'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    when: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    from_server_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    to_server_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    from_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    to_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reason: Mapped[str] = mapped_column(String(40))
    mode: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(120), default='system')
    details: Mapped[str] = mapped_column(String(1000), default='{}')


class Event(Base):
    __tablename__ = 'events'
    id: Mapped[int] = mapped_column(primary_key=True)
    when: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    category: Mapped[str] = mapped_column(String(30))
    message: Mapped[str] = mapped_column(String(500))


class Audit(Base):
    __tablename__ = 'audit_logs'
    id: Mapped[int] = mapped_column(primary_key=True)
    when: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(String(300))


class Database:
    def __init__(self, url: str):
        if not url.startswith('sqlite:///'):
            raise ValueError('Unsupported database')
        path = url.removeprefix('sqlite:///')
        if path != ':memory:':
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(url, connect_args={'check_same_thread': False, 'timeout': 15})
        @event.listens_for(self.engine, 'connect')
        def configure_sqlite(dbapi_connection, _):
            cursor = dbapi_connection.cursor()
            cursor.execute('PRAGMA foreign_keys=ON')
            cursor.execute('PRAGMA busy_timeout=15000')
            cursor.execute('PRAGMA journal_mode=WAL')
            cursor.close()
        self.Session = sessionmaker(self.engine, expire_on_commit=False)

    def initialize(self):
        from alembic import command
        from alembic.config import Config
        config = Config()
        config.set_main_option('script_location', str(Path(__file__).parent / 'migrations'))
        config.set_main_option('sqlalchemy.url', self.engine.url.render_as_string(hide_password=False))
        command.upgrade(config, 'head')
        with self.session() as db:
            if db.get(Routing, 1) is None:
                db.add(Routing(id=1))

    @contextmanager
    def session(self):
        with self.Session.begin() as session:
            yield session

    def verify_admin(self, username: str, password: str) -> bool:
        from argon2.exceptions import VerifyMismatchError, VerificationError
        with self.session() as s:
            a = s.scalar(select(Admin).where(Admin.username == username))
            if not a:
                return False
            try:
                return hasher.verify(a.password_hash, password)
            except (VerifyMismatchError, VerificationError):
                return False

    def authenticate(self, username: str, password: str):
        from argon2.exceptions import VerifyMismatchError, VerificationError
        with self.session() as s:
            user = s.scalar(select(Client).where(Client.username == username, Client.enabled.is_(True)))
            if not user:
                return None
            try:
                if not hasher.verify(user.password_hash, password):
                    return None
            except (VerifyMismatchError, VerificationError):
                return None
            return {'id': user.id, 'name': user.name, 'username': user.username,
                    'max_connections': user.max_connections,
                    'pinned_server_id': user.pinned_server_id,
                    'allow_fallback': user.allow_fallback}

    def servers(self):
        with self.session() as db:
            return [dict(id=x.id, name=x.name, host=x.host, port=x.port,
                         username=x.username, key_file=x.key_file,
                         known_hosts_file=x.known_hosts_file, priority=x.priority,
                         weight=x.weight, enabled=x.enabled)
                    for x in db.scalars(select(SSHServer).order_by(SSHServer.priority, SSHServer.id))]

    def ssh_key_enrollments(self):
        with self.session() as session:
            return [
                {field: getattr(item, field) for field in (
                    'host', 'port', 'username', 'key_file', 'name', 'known_hosts_file')}
                for item in session.scalars(
                    select(SSHKeyEnrollment).order_by(SSHKeyEnrollment.name))
            ]

    def routing(self):
        with self.session() as s:
            x = s.get(Routing, 1)
            delay = s.get(ApplicationSetting, 'failback_delay')
            return dict(mode=x.mode, manual_server_id=x.manual_server_id,
                        auto_failback=x.auto_failback,
                        failback_delay=float(delay.value) if delay else 60.0)

    def record_traffic(self, client_id: int, upload: int, download: int):
        with self.session() as s:
            user = s.get(Client, client_id)
            if user:
                user.total_connections += 1
                user.bytes_uploaded += upload
                user.bytes_downloaded += download
                user.last_active = utcnow()

    def audit(self, actor: str, action: str, detail: str = ''):
        with self.session() as s:
            s.add(Audit(actor=actor, action=action, detail=detail[:300]))

    def get_setting(self, key: str, default: str = '') -> str:
        with self.session() as session:
            obj = session.get(ApplicationSetting, key)
            return obj.value if obj else default

    def set_setting(self, key: str, value: str):
        if len(key) > 120 or len(value) > 500:
            raise ValueError('Setting too long')
        with self.session() as session:
            obj = session.get(ApplicationSetting, key)
            if obj is None:
                session.add(ApplicationSetting(key=key, value=value))
            else:
                obj.value = value

    def set_settings(self, values: dict[str, str]):
        # Store related Telegram configuration fields atomically.
        if not values or len(values) > 20:
            raise ValueError('Invalid settings')
        with self.session() as session:
            for key, value in values.items():
                if len(key) > 120 or len(value) > 500:
                    raise ValueError('Setting too long')
                setting = session.get(ApplicationSetting, key)
                if setting is None:
                    session.add(ApplicationSetting(key=key, value=value))
                else:
                    setting.value = value

    def auth_generation(self):
        return self.get_setting('admin_auth_generation', '0')

    def revoke_admin_sessions(self):
        self.set_setting('admin_auth_generation', secrets.token_urlsafe(32))

    def traffic_totals(self):
        with self.session() as session:
            up, down = session.execute(select(
                func.coalesce(func.sum(Client.bytes_uploaded), 0),
                func.coalesce(func.sum(Client.bytes_downloaded), 0))).one()
            return int(up), int(down)

    def sample_traffic(self, active_count: int, retention_days: int = 7):
        up, down = self.traffic_totals()
        with self.session() as session:
            session.add(TrafficSample(bytes_uploaded=up, bytes_downloaded=down,
                                      active_connections=active_count))
            threshold = utcnow() - timedelta(days=retention_days)
            session.query(TrafficSample).filter(TrafficSample.when < threshold).delete()

    def recent_samples(self, limit=120):
        with self.session() as session:
            rows = list(session.scalars(select(TrafficSample).order_by(
                TrafficSample.id.desc()).limit(limit)))
        return [{'time': (x.when if x.when.tzinfo else
                          x.when.replace(tzinfo=timezone.utc)).isoformat(),
                 'uploaded': x.bytes_uploaded,
                 'downloaded': x.bytes_downloaded, 'active': x.active_connections}
                for x in reversed(rows)]

    def record_ssh_latency(self, server_id: int, latency_ms: float | None,
                           *, when: datetime | None = None):
        """Store a real forwarded-TCP measurement or NULL on failed probe.

        Keep only 10 minutes; prune on every insertion without accumulating
        historical data when the browser is closed.
        """
        import math
        if latency_ms is not None and (not math.isfinite(latency_ms) or latency_ms < 0):
            latency_ms = None
        now = when or utcnow()
        if now.tzinfo is None:
            raise ValueError('Timestamp must be timezone-aware')
        cutoff = now - timedelta(minutes=10)
        with self.session() as session:
            session.add(SSHLatencySample(
                server_id=server_id, when=now, latency_ms=latency_ms))
            session.query(SSHLatencySample).filter(
                SSHLatencySample.when < cutoff).delete(synchronize_session=False)

    def purge_ssh_latency(self):
        # Purge even when servers are offline and not writing samples.
        with self.session() as session:
            session.query(SSHLatencySample).filter(
                SSHLatencySample.when < utcnow() - timedelta(minutes=10)
            ).delete(synchronize_session=False)

    def recent_ssh_latency(self, *, now: datetime | None = None):
        """Return bounded chronological sample stream for the last 10 minutes."""
        current = now or utcnow()
        if current.tzinfo is None:
            raise ValueError('Timestamp must be timezone-aware')
        cutoff = current - timedelta(minutes=10)
        with self.session() as session:
            rows = list(session.scalars(
                select(SSHLatencySample)
                .where(SSHLatencySample.when >= cutoff,
                       SSHLatencySample.when <= current)
                .order_by(SSHLatencySample.when, SSHLatencySample.id)
                .limit(5000)))
        return [{'server_id': row.server_id,
                 'time': (row.when if row.when.tzinfo else
                          row.when.replace(tzinfo=timezone.utc)).isoformat(),
                 'latency_ms': row.latency_ms} for row in rows]

    def ssh_latency_stats(self, *, now: datetime | None = None):
        """Aggregate real TCP health probes in the last 10 minutes per SSH server."""
        current = now or utcnow()
        cutoff = current - timedelta(minutes=10)
        with self.session() as session:
            records = session.scalars(select(SSHLatencySample).where(
                SSHLatencySample.when >= cutoff,
                SSHLatencySample.when <= current
            ).order_by(SSHLatencySample.when)).all()
        data = {}
        for item in records:
            row = data.setdefault(item.server_id, {
                'checks': 0, 'success': 0, 'failures': 0,
                'min_rtt_ms': None, 'avg_rtt_ms': None, 'max_rtt_ms': None,
                'last_success': None, '_sum': 0.0})
            row['checks'] += 1
            if item.latency_ms is None:
                row['failures'] += 1
                continue
            rtt = item.latency_ms
            row['success'] += 1
            row['_sum'] += rtt
            row['min_rtt_ms'] = min(row['min_rtt_ms'], rtt) if row['min_rtt_ms'] is not None else rtt
            row['max_rtt_ms'] = max(row['max_rtt_ms'], rtt) if row['max_rtt_ms'] is not None else rtt
            row['last_success'] = (item.when if item.when.tzinfo else
                                   item.when.replace(tzinfo=timezone.utc)).isoformat()
        for row in data.values():
            row['avg_rtt_ms'] = round(row.pop('_sum') / row['success'], 1) if row['success'] else None
            row['success_rate_percent'] = round(100 * row['success'] / row['checks'], 1)
        return data

    def record_route_event(self, *, from_server_id: int | None,
                           to_server_id: int | None, reason: str,
                           mode: str, actor: str = 'system',
                           details: dict | None = None,
                           when: datetime | None = None):
        """Store one meaningful global route event with historical name snapshots."""
        if reason not in ('offline', 'forwarding_failed', 'lower_rtt',
                          'recovered', 'manual', 'mode_changed', 'route_changed'):
            raise ValueError('Unknown route event reason')
        if mode not in ('failover', 'min_rtt', 'manual', 'round_robin',
                        'weighted_round_robin', 'sticky'):
            raise ValueError('Unknown routing mode')
        stamp = when or utcnow()
        if stamp.tzinfo is None:
            raise ValueError('Timezone-aware datetime required')
        details_json = json.dumps(details or {}, ensure_ascii=False, allow_nan=False)
        if len(details_json) > 950:
            raise ValueError('Route event details too long')
        with self.session() as session:
            servers = {x.id: x.name for x in session.scalars(
                select(SSHServer).where(SSHServer.id.in_(
                    [sid for sid in (from_server_id, to_server_id)
                     if sid is not None])))}
            session.add(RouteEvent(
                when=stamp, from_server_id=from_server_id,
                to_server_id=to_server_id,
                from_name=servers.get(from_server_id),
                to_name=servers.get(to_server_id),
                reason=reason, mode=mode, actor=actor[:120],
                details=details_json))
            session.query(RouteEvent).filter(
                RouteEvent.when < stamp - timedelta(days=7)
            ).delete(synchronize_session=False)

    def purge_route_events(self):
        with self.session() as session:
            session.query(RouteEvent).filter(
                RouteEvent.when < utcnow() - timedelta(days=7)
            ).delete(synchronize_session=False)

    def recent_route_events(self, *, hours: int = 24,
                            server_id: int | None = None,
                            reason: str | None = None,
                            offset: int = 0, limit: int = 50,
                            now: datetime | None = None):
        if hours not in (1, 24, 168) or offset < 0 or not 1 <= limit <= 10000:
            raise ValueError('Invalid route history range')
        if offset > 1000000:
            raise ValueError('Invalid offset')
        cutoff = (now or utcnow()) - timedelta(hours=hours)
        conditions = [RouteEvent.when >= cutoff]
        if server_id is not None:
            conditions.append((RouteEvent.from_server_id == server_id) |
                              (RouteEvent.to_server_id == server_id))
        if reason:
            conditions.append(RouteEvent.reason == reason)
        with self.session() as session:
            count = session.scalar(select(func.count(RouteEvent.id)).where(*conditions))
            records = session.scalars(select(RouteEvent).where(*conditions)
                .order_by(RouteEvent.when.desc(), RouteEvent.id.desc())
                .offset(offset).limit(limit)).all()
        rows = [
            {'id': item.id,
             'time': (item.when if item.when.tzinfo else item.when.replace(
                 tzinfo=timezone.utc)).isoformat(),
             'from_server_id': item.from_server_id,
             'to_server_id': item.to_server_id,
             'from_name': item.from_name, 'to_name': item.to_name,
             'reason': item.reason, 'mode': item.mode, 'actor': item.actor,
             'details': json.loads(item.details or '{}')}
            for item in records]
        return {'total': int(count or 0), 'events': rows}

    def route_event_stats(self, *, now: datetime | None = None):
        cutoff = (now or utcnow()) - timedelta(hours=24)
        with self.session() as session:
            rows = list(session.scalars(
                select(RouteEvent).where(RouteEvent.when >= cutoff)))
        return {
            'total': len(rows),
            'emergency': sum(row.reason in ('offline', 'forwarding_failed') for row in rows),
            'recovery': sum(row.reason == 'recovered' for row in rows),
            'last': max((row.when for row in rows), default=None),
        }

    def event(self, category: str, message: str):
        with self.session() as s:
            s.add(Event(category=category, message=message[:500]))
