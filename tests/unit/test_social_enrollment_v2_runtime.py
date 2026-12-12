"""Trusted assembly, real RSA/public registries, direct-role pin and installation."""

import json
import os
from copy import deepcopy
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask
from jwt.algorithms import RSAAlgorithm
from sqlalchemy.engine import Engine

from app.services import social_enrollment_v2_runtime as runtime
from app.services import social_messaging_device_verification_deadline_evidence_v1 as evidence
from app.services.social_enrollment_v2_reservation_contract import dedicated_reservation_key_id


@pytest.fixture(scope="module")
def keys():
    return tuple(rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(5))


@pytest.fixture
def configured(tmp_path, monkeypatch, keys):
    evidence_key, statement, client, service, token = keys

    def public(key, kid):
        value = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
        return {"kty": value["kty"], "n": value["n"], "e": value["e"], "kid": kid, "alg": "RS256", "use": "sig"}

    def pem(key, name):
        path = tmp_path / name
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        path.chmod(0o600)
        return str(path)

    def jwks(key, kid, name):
        path = tmp_path / name
        path.mkdir()
        (path / "jwks.json").write_text(json.dumps({"keys": [public(key, kid)]}))
        return str(path)

    before, after = 1_000_000_000_000, 2_000_000_000_000
    ej = public(evidence_key, "temporary")
    ej["kid"] = dedicated_reservation_key_id(
        key_fingerprint=evidence._public_key(ej).fingerprint, trust_revision=1, not_before=before, not_after=after
    )
    credentials_path = str(tmp_path / "credentials.json")
    credentials = dict(
        schema=runtime.CREDENTIAL_SCHEMA,
        database="synthetic_runtime",
        host="127.0.0.1",
        port=55444,
        roles={
            name: dict(username=name, password="synthetic-password-no-connection-" + name)
            for name in ("synthetic_writer", "synthetic_finalizer")
        },
    )
    monkeypatch.setattr(
        runtime,
        "read_operator_json",
        lambda path: deepcopy(credentials) if path == credentials_path else pytest.fail("unexpected credential path"),
    )
    monkeypatch.setattr(
        Engine, "connect", lambda *_args, **_kwargs: pytest.fail("assembly opened a database connection")
    )
    cfg = dict(
        JWT_ISSUER="https://identity.example",
        JWKS_DIR=jwks(token, "viewer", "viewer"),
        SOCIAL_MOBILE_AUTHORIZATION_VIEWER_OAUTH_CLIENT_ID="viewer-client",
        SOCIAL_SESSION_ISSUANCE_BACKEND_ID="social-backend",
        SOCIAL_SESSION_ISSUANCE_SERVICE_PRINCIPAL="service:social",
    )
    manifest = dict(
        schema=runtime.SCHEMA,
        version=1,
        enabled=True,
        databaseCredentialsPath=credentials_path,
        challengeWriter=dict(roleName="synthetic_writer", roleOid=20001),
        finalizer=dict(roleName="synthetic_finalizer", roleOid=20002),
        socialOrigin="https://social.example",
        service=dict(
            clientJwksDir=jwks(client, "client", "client"),
            serviceJwksDir=jwks(service, "service", "service"),
            signingKeyId="service",
            signingKeyPath=pem(service, "service.pem"),
        ),
        evidenceSigningKeyPath=pem(evidence_key, "evidence.pem"),
        deadlineTrustRecords=[
            dict(public_jwk=ej, trust_revision=1, not_before=before, not_after=after, revoked_at=None)
        ],
        selectedEvidenceKid=ej["kid"],
        selectedEvidenceRevision=1,
        statementTrustRecords=[
            dict(
                public_jwk=public(statement, "statement"),
                revision=1,
                not_before=before,
                not_after=after,
                revoked_at=None,
            )
        ],
    )
    return cfg, manifest


def test_disabled_has_no_key_credential_or_engine_access(monkeypatch):
    monkeypatch.setattr(runtime, "read_operator_json", lambda *_: pytest.fail("file access"))
    assert runtime.build_enrollment_application_runtime({}, None) is None
    assert runtime.build_enrollment_application_runtime({}, {"enabled": False}) is None


def test_real_assembly_keeps_two_factories_and_shared_writer_replay(configured):
    cfg, manifest = configured
    result = runtime.build_enrollment_application_runtime(cfg, manifest)
    try:
        writer = result.issuance.owner.lifecycle._factory
        finalizer = result.enrollment.operations.composition._factory
        assert writer is result.enrollment.challenge._factory
        assert writer is result.issuance.replay._session_factory is result.enrollment.replay._session_factory
        assert finalizer is result.enrollment.operations.lifecycle._factory and finalizer is not writer
        assert [e.url.username for e in result.engines] == ["synthetic_writer", "synthetic_finalizer"]
        assert "synthetic-password" not in repr(result)
        channels = (*result.enrollment.service_configs, *result.issuance.service_configs)
        assert len(channels) == 8
        assert all(config.clock_skew_seconds == 0 for config in channels)
        assert all(
            config.clock_skew_seconds == 0
            for ingress in (result.enrollment, result.issuance)
            for config in ingress._configs.values()
        )
        app = Flask("native-runtime-assembly")
        assert runtime.install_enrollment_application_runtime(app, result) is True
        paths = {rule.rule for rule in app.url_map.iter_rules()}
        assert len([p for p in paths if p.startswith("/internal/v2/social/")]) == 10
        before = tuple(app.url_map.iter_rules())
        with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
            runtime.install_enrollment_application_runtime(app, result)
        assert tuple(app.url_map.iter_rules()) == before
    finally:
        result.close()


@pytest.fixture
def unix_configured(configured, monkeypatch):
    cfg, manifest = configured
    credentials = runtime.read_operator_json(manifest["databaseCredentialsPath"])
    credentials.pop("host")
    credentials.update(
        schema=runtime.UNIX_CREDENTIAL_SCHEMA,
        transport="unix_socket_only",
        socketDirectory="/run/hxxi-r07-msg-v2/postgres",
    )
    monkeypatch.setattr(runtime, "read_operator_json", lambda _: deepcopy(credentials))
    return cfg, manifest, credentials


@pytest.mark.parametrize("unix_only", [False, True])
def test_selected_transport_reaches_both_driver_connections(configured, unix_configured, monkeypatch, unix_only):
    import sqlalchemy

    cfg, manifest, credentials = unix_configured
    if not unix_only:
        credentials.pop("transport")
        credentials.pop("socketDirectory")
        credentials.update(schema=runtime.CREDENTIAL_SCHEMA, host="127.0.0.1")
    original = sqlalchemy.create_engine
    calls = []

    def create(url, **kwargs):
        calls.append((url, kwargs))
        return original(url, **kwargs)

    monkeypatch.setattr(sqlalchemy, "create_engine", create)
    result = runtime.build_enrollment_application_runtime(cfg, manifest)
    try:
        assert len(calls) == 2
        expected_host = credentials["socketDirectory"] if unix_only else "127.0.0.1"
        assert [url.host for url, _ in calls] == [expected_host, expected_host]
        assert [url.username for url, _ in calls] == ["synthetic_writer", "synthetic_finalizer"]
        for engine, (_, options) in zip(result.engines, calls):
            _, driver = engine.dialect.create_connect_args(engine.url)
            assert driver["host"] == expected_host and driver["port"] == 55444
            assert driver["dbname"] == "synthetic_runtime" and not engine.url.query
            assert (options["connect_args"].get("hostaddr") == "") is unix_only
            assert options["hide_parameters"] is True
    finally:
        result.close()


@pytest.mark.parametrize("host", ["localhost", "::1", "0.0.0.0", "192.0.2.1", "/run/new-postgres", "", None])
def test_v1_does_not_gain_other_transports(configured, host):
    _, manifest = configured
    credentials = runtime.read_operator_json(manifest["databaseCredentialsPath"])
    credentials["host"] = host
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime._database_credentials(credentials)


@pytest.mark.parametrize(
    "change",
    [
        {"schema": runtime.CREDENTIAL_SCHEMA},
        {"transport": "tcp"},
        {"transport": "unix"},
        {"host": "127.0.0.1"},
        {"hostaddr": "127.0.0.1"},
        {"service": "other"},
        {"dsn": "postgresql://other"},
        {"options": "-c role=other"},
        {"port": True},
        {"port": 0},
        {"port": 65536},
        {"port": "55617"},
        {"database": "other-db"},
        {"database": "postgres?host=other"},
        {"socketDirectory": "relative"},
        {"socketDirectory": "127.0.0.1"},
        {"socketDirectory": "/"},
        {"socketDirectory": "//run/new"},
        {"socketDirectory": "/run/../other"},
        {"socketDirectory": "/run/./new"},
        {"socketDirectory": "/run//new"},
        {"socketDirectory": "/run/new/"},
        {"socketDirectory": "/run/new,127.0.0.1"},
        {"socketDirectory": "/run/new with spaces"},
        {"socketDirectory": "/run/new\x00"},
        {"socketDirectory": "/run/new\n"},
        {"socketDirectory": "@abstract"},
        {"socketDirectory": None},
    ],
)
def test_unix_credentials_fail_before_engine_creation(unix_configured, monkeypatch, change):
    import sqlalchemy

    cfg, manifest, credentials = unix_configured
    credentials.update(change)
    calls = []
    monkeypatch.setattr(sqlalchemy, "create_engine", lambda *_args, **_kwargs: calls.append(True))
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime.build_enrollment_application_runtime(cfg, manifest)
    assert calls == []


@pytest.mark.parametrize(
    "change", ["same_role", "wrong_oid", "extra_role", "missing_role", "wrong_user", "short_password"]
)
def test_unix_configuration_preserves_separate_role_pins_and_credentials(unix_configured, change):
    cfg, manifest, credentials = unix_configured
    if change == "same_role":
        manifest["finalizer"] = manifest["challengeWriter"]
    elif change == "wrong_oid":
        manifest["finalizer"]["roleOid"] = True
    elif change == "extra_role":
        credentials["roles"]["unexpected"] = credentials["roles"]["synthetic_writer"]
    elif change == "missing_role":
        credentials["roles"].pop("synthetic_finalizer")
    elif change == "wrong_user":
        credentials["roles"]["synthetic_writer"]["username"] = "synthetic_finalizer"
    else:
        credentials["roles"]["synthetic_writer"]["password"] = "short"
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime.build_enrollment_application_runtime(cfg, manifest)


@pytest.mark.parametrize("transport", [(True, True, True), (False, False, True), (True, True, False), None])
def test_unix_connection_requires_socket_and_no_tcp_listener(transport):
    calls = []
    rows = iter((("db", "writer", "writer", 20001, 160015), transport))
    cursor = SimpleNamespace(
        execute=lambda sql: calls.append(sql), fetchone=lambda: next(rows), close=lambda: calls.append("close")
    )
    connection = SimpleNamespace(cursor=lambda: cursor, rollback=lambda: calls.append("rollback"))
    if transport == (True, True, True):
        runtime._verify_direct_role_connection(connection, database="db", role="writer", role_oid=20001, unix_only=True)
    else:
        with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
            runtime._verify_direct_role_connection(
                connection, database="db", role="writer", role_oid=20001, unix_only=True
            )
    assert "inet_server_addr()" in calls[1]
    assert calls[-2:] == ["close", "rollback"]


@pytest.mark.parametrize(
    "change", ["extra_field", "literal_enabled", "same_role", "wrong_key", "wrong_trust_revision", "relative_key"]
)
def test_incomplete_or_mismatched_configuration_never_installs(configured, change):
    cfg, original = configured
    m = deepcopy(original)
    if change == "extra_field":
        m["requestClock"] = 123
    elif change == "literal_enabled":
        m["enabled"] = "true"
    elif change == "same_role":
        m["finalizer"] = m["challengeWriter"]
    elif change == "wrong_key":
        m["evidenceSigningKeyPath"] = m["service"]["signingKeyPath"]
    elif change == "wrong_trust_revision":
        m["selectedEvidenceRevision"] = 2
    else:
        m["evidenceSigningKeyPath"] = "relative.pem"
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime.build_enrollment_application_runtime(cfg, m)


@pytest.mark.parametrize(
    "row",
    [
        ("wrong", "writer", "writer", 20001, 160015),
        ("db", "writer", "other", 20001, 160015),
        ("db", "writer", "writer", 20002, 160015),
        ("db", "writer", "writer", 20001, 170000),
        None,
    ],
)
def test_direct_database_identity_is_pinned_before_owner_work(row):
    calls = []
    cursor = SimpleNamespace(
        execute=lambda sql: calls.append(sql), fetchone=lambda: row, close=lambda: calls.append("close")
    )
    connection = SimpleNamespace(cursor=lambda: cursor, rollback=lambda: calls.append("rollback"))
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime._verify_direct_role_connection(connection, database="db", role="writer", role_oid=20001)
    assert calls[-2:] == ["close", "rollback"]
    assert calls[0].startswith("SELECT current_database()")


def test_direct_role_identity_success_leaves_no_initialization_transaction():
    calls = []
    cursor = SimpleNamespace(
        execute=lambda _: None,
        fetchone=lambda: ("db", "writer", "writer", 20001, 160015),
        close=lambda: calls.append("close"),
    )
    runtime._verify_direct_role_connection(
        SimpleNamespace(cursor=lambda: cursor, rollback=lambda: calls.append("rollback")),
        database="db",
        role="writer",
        role_oid=20001,
    )
    assert calls == ["close", "rollback"]


def test_operator_json_rejects_duplicate_fields_and_symlinks(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    path.write_text('{"enabled":true,"enabled":false}')
    path.chmod(0o600)
    original = os.fstat
    monkeypatch.setattr(
        runtime.os,
        "fstat",
        lambda fd: SimpleNamespace(st_mode=original(fd).st_mode, st_size=original(fd).st_size, st_uid=0),
    )
    with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
        runtime.read_operator_json(str(path))
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        runtime.read_operator_json(str(link))


def test_native_entrypoint_preserves_base_private_recipient_runtime(monkeypatch):
    from app import config, factory
    from app.blueprints.internal_social_messaging_recipient import internal_social_messaging_recipient_bp
    from app.services import social_message_delivery_runtime_v1 as delivery
    from app.services import social_messaging_private_routes as private_routes

    app = Flask(__name__)
    app.register_blueprint(internal_social_messaging_recipient_bp)
    cfg = {"SOCIAL_MESSAGING_RECIPIENT_INTERNAL_ENABLED": True}
    owner = SimpleNamespace(close=lambda: pytest.fail("unexpected runtime close"))
    calls = []

    def reject_reinstall(*args, **kwargs):
        pytest.fail("base factory already installed private recipient runtime")

    monkeypatch.setenv("SOCIAL_ENROLLMENT_V2_CONFIG_PATH", "/native.json")
    monkeypatch.setenv("SOCIAL_MESSAGE_DELIVERY_CONFIG_PATH", "/delivery.json")
    monkeypatch.setattr(runtime, "read_operator_json", lambda path: {"enabled": True})
    monkeypatch.setattr(config, "get_config", lambda: cfg)
    monkeypatch.setattr(runtime, "build_enrollment_application_runtime", lambda settings, manifest: owner)
    monkeypatch.setattr(factory, "create_social_mobile_app", lambda settings: app)
    monkeypatch.setattr(private_routes, "install_private_messaging", reject_reinstall)
    monkeypatch.setattr(
        runtime,
        "install_enrollment_application_runtime",
        lambda target, instance: calls.append(("native", target, instance)),
    )
    monkeypatch.setattr(
        delivery,
        "install_message_delivery",
        lambda target, instance, path: calls.append(("delivery", target, instance, path)),
    )

    assert runtime.create_social_enrollment_v2_app() is app
    assert calls == [("native", app, owner), ("delivery", app, owner, "/delivery.json")]
    assert app.blueprints[internal_social_messaging_recipient_bp.name] is internal_social_messaging_recipient_bp
