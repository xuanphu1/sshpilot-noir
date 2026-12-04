"""Tests for per-hop ProxyJump password prompt resolution in InteractionBroker."""

from __future__ import annotations

import threading
import types

import pytest

from sshpilot.api.models import (
    ClientId,
    ConnectionId,
    InteractionDecisionRequest,
    InteractionType,
    PasswordPrompt,
    RememberPolicy,
    SecretDecision,
    SessionId,
)
from sshpilot.api.transport.secret_frames import SecretFrame, SecretFrameKind
from sshpilot.core.connection_application_service import ConnectionApplicationService
from sshpilot.core.connections.models import ConnectionRecord
from sshpilot.daemon.interaction_broker import (
    InteractionBroker,
    parse_password_prompt_target,
)
from sshpilot.daemon.session_runtime import SessionLaunchSpec


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("root@86.145.1.28's password: ", ("root", "86.145.1.28")),
        ("vq2@hl.t57.c4i.vn's password:", ("vq2", "hl.t57.c4i.vn")),
        ("ssr@192.168.100.68\u2019s password: ", ("ssr", "192.168.100.68")),
        ("alice@[2001:db8::1]'s password: ", ("alice", "2001:db8::1")),
        ("alice@[2001:db8::1]:2222's password: ", ("alice", "2001:db8::1")),
        ("(root@86.145.1.28) Password: ", ("root", "86.145.1.28")),
        ("Password for root@86.145.1.28:", ("root", "86.145.1.28")),
        ("Password for 'alice@jump.example.test:2222':", ("alice", "jump.example.test")),
        ("alice@corp.example@jump.internal's password: ", ("alice@corp.example", "jump.internal")),
        ("Password: ", ("", "")),
        ("", ("", "")),
    ],
)
def test_parse_password_prompt_target(prompt: str, expected: tuple[str, str]) -> None:
    assert parse_password_prompt_target(prompt) == expected


def _prepare_context(
    broker: InteractionBroker,
    *,
    session_id: str = "session-jump-1",
    connection_id: str = "hl-t57-TD",
    hostname: str = "hl.t57.c4i.vn",
    username: str = "vq2",
    port: int = 22,
) -> str:
    broker._effective_ssh_config = lambda _argv, _environment=None: {}
    spec = SessionLaunchSpec(
        session_id=SessionId(session_id),
        connection_id=ConnectionId(connection_id),
        protocol="ssh",
        hostname=hostname,
        username=username,
        port=port,
    )
    _argv, env = broker.prepare_launch(
        spec,
        lambda _cid, **_kwargs: (
            ("/usr/bin/ssh", connection_id),
            {"SSHPILOT_DAEMON_ASKPASS_ACTIVE": "1"},
        ),
    )
    return env["SSHPILOT_DAEMON_ASKPASS_TOKEN"]


def test_proxyjump_autofills_each_hop_with_its_own_stored_password() -> None:
    passwords = {
        ConnectionId("MayTrungGianTramDao"): "jump-stored-pass",
        ConnectionId("hl-t57-TD"): "target-stored-pass",
    }
    lookups: list[ConnectionId] = []

    def _lookup(cid: ConnectionId) -> str | None:
        lookups.append(cid)
        return passwords.get(cid)

    def _resolve(origin: ConnectionId, user: str, host: str) -> ConnectionId | None:
        assert origin == ConnectionId("hl-t57-TD")
        if (user, host) == ("root", "86.145.1.28"):
            return ConnectionId("MayTrungGianTramDao")
        return None

    broker = InteractionBroker(
        secret_timeout=2,
        host_key_timeout=2,
        password_lookup=_lookup,
        connection_target_resolver=_resolve,
    )
    try:
        token = _prepare_context(broker)

        # Hop 1: jump host asks for password -> must return jump host's password.
        hop1 = broker._resolve_askpass_secret(token, "root@86.145.1.28's password: ")
        assert hop1 is not None
        assert bytes(hop1) == b"jump-stored-pass"

        # Hop 2: final target asks for password -> must get attempt=1 and its own password.
        hop2 = broker._resolve_askpass_secret(token, "vq2@hl.t57.c4i.vn's password: ")
        assert hop2 is not None
        assert bytes(hop2) == b"target-stored-pass"

        assert lookups == [
            ConnectionId("MayTrungGianTramDao"),
            ConnectionId("hl-t57-TD"),
        ]
    finally:
        broker.close()


def test_proxyjump_interactive_prompts_show_exact_hop_and_store_separately() -> None:
    stored: list[tuple[ConnectionId, str]] = []
    seen_prompts: list[PasswordPrompt] = []

    def _resolve(_origin: ConnectionId, user: str, host: str) -> ConnectionId | None:
        if (user, host) == ("root", "86.145.1.28"):
            return ConnectionId("MayTrungGianTramDao")
        return None

    broker = InteractionBroker(
        secret_timeout=2,
        host_key_timeout=2,
        password_lookup=lambda _cid: None,
        password_store=lambda cid, val: stored.append((cid, val)) or True,
        connection_target_resolver=_resolve,
    )
    client = ClientId("client-ui")

    def _answer_next(secret_bytes: bytes) -> threading.Thread:
        def _worker() -> None:
            for _ in range(200):
                items = [
                    item
                    for item in broker.list(client)
                    if item.type is InteractionType.PASSWORD
                    and item.state.value == "pending"
                ]
                if items:
                    summary = items[-1]
                    assert isinstance(summary.prompt, PasswordPrompt)
                    seen_prompts.append(summary.prompt)
                    claim = broker.claim(summary.id, client)
                    broker.respond(
                        InteractionDecisionRequest(
                            interaction_id=summary.id,
                            secret_decision=SecretDecision.SUBMIT,
                            remember_policy=RememberPolicy.STORE_AFTER_SUCCESS,
                        ),
                        client,
                    )
                    broker.submit_secret(
                        SecretFrame(
                            interaction_id=summary.id,
                            nonce=bytes.fromhex(claim.nonce),
                            kind=SecretFrameKind.RESPONSE,
                            secret=bytearray(secret_bytes),
                        ),
                        client,
                    )
                    return
                threading.Event().wait(0.01)
            raise AssertionError("No pending password interaction appeared")

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return t

    try:
        token = _prepare_context(broker)

        t1 = _answer_next(b"jump-typed-secret")
        hop1 = broker._resolve_askpass_secret(token, "root@86.145.1.28's password: ")
        t1.join(timeout=2)
        assert hop1 is not None and bytes(hop1) == b"jump-typed-secret"

        t2 = _answer_next(b"target-typed-secret")
        hop2 = broker._resolve_askpass_secret(token, "vq2@hl.t57.c4i.vn's password: ")
        t2.join(timeout=2)
        assert hop2 is not None and bytes(hop2) == b"target-typed-secret"

        assert len(seen_prompts) == 2
        assert (seen_prompts[0].username, seen_prompts[0].hostname, seen_prompts[0].attempt) == (
            "root",
            "86.145.1.28",
            1,
        )
        assert (seen_prompts[1].username, seen_prompts[1].hostname, seen_prompts[1].attempt) == (
            "vq2",
            "hl.t57.c4i.vn",
            1,
        )

        # Committing after auth stores each hop under its OWN connection id.
        broker.mark_authenticated(SessionId("session-jump-1"))
        assert stored == [
            (ConnectionId("MayTrungGianTramDao"), "jump-typed-secret"),
            (ConnectionId("hl-t57-TD"), "target-typed-secret"),
        ]
    finally:
        broker.close()


def test_unlisted_proxyjump_never_receives_destination_password() -> None:
    host_lookups: list[tuple[str, str]] = []
    broker = InteractionBroker(
        secret_timeout=2,
        host_key_timeout=2,
        password_lookup=lambda cid: (
            "dest-only-password" if cid == ConnectionId("hl-t57-TD") else None
        ),
        connection_target_resolver=lambda _origin, _u, _h: None,
        host_password_lookup=lambda host, user: (
            host_lookups.append((host, user)) or "bastion-host-pass"
            if (host, user) == ("10.9.9.9", "bastion")
            else None
        ),
    )
    try:
        token = _prepare_context(broker)
        hop = broker._resolve_askpass_secret(token, "bastion@10.9.9.9's password: ")
        assert hop is not None
        assert bytes(hop) == b"bastion-host-pass"
        assert host_lookups == [("10.9.9.9", "bastion")]
    finally:
        broker.close()


def test_resolve_daemon_password_target_walks_nested_proxyjump_chain() -> None:
    records = (
        ConnectionRecord(
            id="vq-50",
            nickname="vq-50",
            host="vq-50",
            hostname="10.0.0.50",
            username="ops",
            data={},
        ),
        ConnectionRecord(
            id="MayTrungGianTramDao",
            nickname="MayTrungGianTramDao",
            host="MayTrungGianTramDao",
            hostname="86.145.1.28",
            username="root",
            data={"proxy_jump": ["vq-50"]},
        ),
        ConnectionRecord(
            id="hl-t57-TD",
            nickname="hl-t57-TD",
            host="hl-t57-TD",
            hostname="hl.t57.c4i.vn",
            username="vq2",
            data={"proxy_jump": ["MayTrungGianTramDao"]},
        ),
        ConnectionRecord(
            id="hl-t34-vrsVQ1",
            nickname="hl-t34-vrsVQ1",
            host="hl-t34-vrsVQ1",
            hostname="192.168.100.68",
            username="ssr",
            data={"proxy_jump": ["hl-t34"]},
        ),
        ConnectionRecord(
            id="hl-t52",
            nickname="hl-t52",
            host="hl-t52",
            hostname="hl.t52.c4i.vn",
            username="vq2",
            data={"proxy_jump": ["vq-50"]},
        ),
        ConnectionRecord(
            id="hl-t52-vrsVQ1",
            nickname="hl-t52-vrsVQ1",
            host="hl-t52-vrsVQ1",
            hostname="192.168.100.68",
            username="ssr",
            data={"proxy_jump": ["hl-t52"]},
        ),
    )
    by_id = {r.id: r for r in records}
    fake_repo = types.SimpleNamespace(
        list_records=lambda: records,
        get_record=lambda cid: by_id.get(str(cid)),
        add_listener=lambda _cb: None,
    )
    service = ConnectionApplicationService(fake_repo, allow_cross_thread_commands=True)

    assert service.resolve_daemon_password_target(
        ConnectionId("hl-t57-TD"), "root", "86.145.1.28"
    ) == ConnectionId("MayTrungGianTramDao")
    assert service.resolve_daemon_password_target(
        ConnectionId("hl-t57-TD"), "ops", "10.0.0.50"
    ) == ConnectionId("vq-50")
    assert service.resolve_daemon_password_target(
        ConnectionId("hl-t52-vrsVQ1"), "vq2", "hl.t52.c4i.vn"
    ) == ConnectionId("hl-t52")
    assert (
        service.resolve_daemon_password_target(
            ConnectionId("hl-t57-TD"), "wronguser", "86.145.1.28"
        )
        is None
    )
