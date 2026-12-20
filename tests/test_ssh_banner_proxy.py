"""Tests for the banner-aware stdio bridge and SSH fallback selection."""
import asyncio
import os
import sys

import asyncssh
import pytest

from osgate.ssh import SSHConnection, connect_ssh, ssh_connection_timeout


@pytest.mark.asyncio
async def test_banner_proxy_waits_for_banner_and_relays_both_directions():
    banner = b"SSH-2.0-test-server\r\n"
    payload = b"client-data"
    response = b"server-data"
    received = asyncio.get_running_loop().create_future()

    async def handle(reader, writer):
        writer.write(banner)
        await writer.drain()
        data = await reader.readexactly(len(payload))
        received.set_result(data)
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "osgate.ssh_banner_proxy", "127.0.0.1", str(port),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "SWEB_TIMEOUT": "3"},
    )
    try:
        assert await asyncio.wait_for(process.stdout.readexactly(len(banner)), 3) == banner
        process.stdin.write(payload)
        await process.stdin.drain()
        assert await asyncio.wait_for(received, 3) == payload
        assert await asyncio.wait_for(process.stdout.readexactly(len(response)), 3) == response
    finally:
        if process.stdin and not process.stdin.is_closing():
            process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), 3)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_connect_ssh_retries_with_proxy_command_after_direct_transport_error(
        setup, monkeypatch):
    cfg, _ = setup
    key = cfg.ssh_directory / "id_ed25519"
    known_hosts = cfg.ssh_directory / "known_hosts"
    key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    known_hosts.write_text("test.example ssh-ed25519 AAAA\n")
    record = {
        "name": "test-server",
        "host": "test.example",
        "port": 2222,
        "username": "tester",
        "key_file": str(key),
        "known_hosts_file": str(known_hosts),
    }
    calls = []

    class FakeTransport:
        pass

    async def fake_connect(host, **kwargs):
        calls.append((host, kwargs))
        if len(calls) == 1:
            raise OSError("direct connect failed")
        return FakeTransport()

    monkeypatch.setenv("SWEB_TIMEOUT", "90")
    monkeypatch.setattr(asyncssh, "connect", fake_connect)
    result = await connect_ssh(record, cfg)

    assert isinstance(result, SSHConnection)
    assert result.used_banner_proxy is True
    assert len(calls) == 2
    assert "proxy_command" not in calls[0][1]
    assert calls[1][1]["proxy_command"] == [
        sys.executable, "-m", "osgate.ssh_banner_proxy", "test.example", "2222"
    ]
    assert calls[0][1]["known_hosts"] == calls[1][1]["known_hosts"]
    assert calls[0][1]["connect_timeout"] == cfg.ssh_connect_timeout
    assert calls[1][1]["connect_timeout"] == 190
    assert ssh_connection_timeout(cfg) == 190


@pytest.mark.asyncio
async def test_connect_ssh_does_not_retry_authentication_or_hostkey_errors(
        setup, monkeypatch):
    cfg, _ = setup
    key = cfg.ssh_directory / "id_ed25519"
    known_hosts = cfg.ssh_directory / "known_hosts"
    key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    known_hosts.write_text("test.example ssh-ed25519 AAAA\n")
    record = {
        "name": "test-server",
        "host": "test.example",
        "port": 22,
        "username": "tester",
        "key_file": str(key),
        "known_hosts_file": str(known_hosts),
    }
    calls = 0

    async def denied(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise asyncssh.PermissionDenied("denied")

    monkeypatch.setattr(asyncssh, "connect", denied)
    with pytest.raises(asyncssh.PermissionDenied):
        await connect_ssh(record, cfg)
    assert calls == 1


@pytest.mark.asyncio
async def test_connect_ssh_respects_disabled_banner_proxy(setup, monkeypatch):
    cfg, _ = setup
    cfg.ssh_banner_proxy_enabled = False
    key = cfg.ssh_directory / "id_ed25519"
    known_hosts = cfg.ssh_directory / "known_hosts"
    key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    known_hosts.write_text("test.example ssh-ed25519 AAAA\n")
    record = {
        "name": "test-server",
        "host": "test.example",
        "port": 22,
        "username": "tester",
        "key_file": str(key),
        "known_hosts_file": str(known_hosts),
    }
    calls = 0

    async def unavailable(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise OSError("unavailable")

    monkeypatch.setattr(asyncssh, "connect", unavailable)
    with pytest.raises(OSError):
        await connect_ssh(record, cfg)
    assert calls == 1


@pytest.mark.asyncio
async def test_connect_ssh_banner_proxy_with_real_asyncssh_server(setup, monkeypatch):
    cfg, _ = setup
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    server_key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = cfg.ssh_directory / "client_key"
    known_hosts = cfg.ssh_directory / "known_hosts"
    key_path.write_bytes(client_key.export_private_key())

    class OpenSSHServer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    server = await asyncssh.create_server(
        OpenSSHServer, "127.0.0.1", 0, server_host_keys=[server_key]
    )
    port = server.get_port()
    known_hosts.write_text(
        f"[127.0.0.1]:{port} {server_key.export_public_key().decode().strip()}" + chr(10)
    )
    record = {
        "name": "local-integration",
        "host": "127.0.0.1",
        "port": port,
        "username": "tester",
        "key_file": str(key_path),
        "known_hosts_file": str(known_hosts),
    }

    original_connect = asyncssh.connect
    calls = 0

    async def fail_direct_once(host, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("simulate direct connection failure")
        return await original_connect(host, *args, **kwargs)

    monkeypatch.setenv("SWEB_TIMEOUT", "3")
    monkeypatch.setattr(asyncssh, "connect", fail_direct_once)
    connection = None
    try:
        connection = await connect_ssh(record, cfg)
        assert connection.used_banner_proxy is True
        assert not connection.is_closed()
        assert calls == 2
    finally:
        if connection is not None:
            connection.close()
            await connection.wait_closed()
        server.close()
        await server.wait_closed()
