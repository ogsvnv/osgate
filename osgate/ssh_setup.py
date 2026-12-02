"""Diagnostic stages for administrative SSH operations."""
import asyncio
import ipaddress
import logging
import socket
from contextlib import asynccontextmanager
from time import monotonic
from uuid import uuid4

import asyncssh

from .hostkey_trust import HostKeyError, host_identity
from .ssh_onboarding import EnrollmentError

log = logging.getLogger(__name__)


def failure_message(stage, exc):
    if isinstance(exc, (EnrollmentError, HostKeyError)) and exc.__cause__ is None:
        return str(exc)
    if isinstance(exc, HostKeyError) and exc.__cause__:
        exc = exc.__cause__
    if isinstance(exc, TimeoutError):
        return f'{stage}: время ожидания истекло.'
    if isinstance(exc, socket.gaierror):
        return 'DNS: проверьте имя SSH-сервера.'
    if isinstance(exc, ConnectionRefusedError):
        return 'TCP: сервер отклонил соединение. Проверьте SSH-порт.'
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        return 'Проверьте SHA256-отпечаток: ключ хоста неизвестен или изменился.'
    if isinstance(exc, asyncssh.PermissionDenied):
        return 'SSH-сервер отклонил аутентификацию. Проверьте пользователя и его ключ.'
    if isinstance(exc, EnrollmentError):
        return str(exc)
    if stage == 'Туннель':
        return 'Не удалось открыть туннель. Проверьте AllowTcpForwarding и адрес проверки.'
    if isinstance(exc, (FileNotFoundError, ValueError, asyncssh.KeyImportError)):
        return 'Проверьте настройки сервера и файлы SSH в разрешённых каталогах.'
    return f'{stage}: проверка не пройдена. Подробности в журнале.'


class SetupAttempt:
    def __init__(self, db, operation, record):
        self.db = db
        self.id = uuid4().hex
        self.started = monotonic()
        self.operation = operation
        self.server = ' '.join(str(record.get('name') or record.get('host') or '—').split())[:120]
        self.error = ''

    @asynccontextmanager
    async def stage(self, stage):
        start = monotonic()
        try:
            yield
        except Exception as exc:
            self.error = failure_message(stage, exc)
            await self.write(stage, start, 'ERROR', self.error)
            raise
        else:
            await self.write(stage, start, 'INFO', 'OK')

    async def write(self, stage, start, level, result):
        message = (f'[{self.id}] {self.operation} · {stage} · '
                   f'{round((monotonic() - start) * 1000)} мс · {result} · Сервер: {self.server}')
        try:
            await asyncio.to_thread(self.db.event, f'ssh_setup_{level.lower()}', message)
        except Exception:
            log.warning('Could not write SSH setup event %s', self.id)

    async def check_network(self, record, settings):
        host, port = record['host'], record['port']
        async with self.stage('DNS'):
            host_identity(host, port)
            try:
                ipaddress.ip_address(host)
            except ValueError:
                await asyncio.wait_for(
                    asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM),
                    timeout=settings.ssh_connect_timeout,
                )
        async with self.stage('TCP'):
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=settings.ssh_connect_timeout)
            writer.close()
            await writer.wait_closed()
