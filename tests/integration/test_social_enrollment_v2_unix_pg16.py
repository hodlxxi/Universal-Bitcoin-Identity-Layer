"""Opt-in disposable PG16 transport tests, not a migrated preview acceptance.

These tests create their own empty clusters under pytest's private temporary
directory. They accept no DSN, DATABASE_URL, existing data directory or service.
The native assembly and its direct-connection hooks run without patching guards.
No canonical data, enrollment, migration, receipt or Full grant is written.
"""

import os
from pathlib import Path
import secrets
import socket
import subprocess
from types import SimpleNamespace

import pytest
from sqlalchemy import URL, create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app.services import social_enrollment_v2_runtime as runtime
from tests.unit import test_social_enrollment_v2_runtime as assembly_tests

keys = assembly_tests.keys
configured = assembly_tests.configured
REAL_CONNECT = Engine.connect
ACK = "R07_ENROLLMENT_UNIX_PG16"
ROLES = ("hxxi_r07_v2_private", "hxxi_r07_v2_refresh")


@pytest.fixture(scope="module")
def clusters(tmp_path_factory):
    selected = os.environ.get(ACK)
    if selected is None:
        pytest.skip("explicit disposable Unix PG16 tests not selected; POSTGRESQL=NOT_RUN")
    assert selected == "1", "explicit disposable test acknowledgement required"
    assert os.geteuid() != 0, "initdb test must run as an unprivileged user"
    binaries = Path(os.environ.get(ACK + "_BIN", "/usr/lib/postgresql/16/bin")).resolve()
    for name in ("initdb", "pg_ctl", "postgres", "pg_config"):
        assert (binaries / name).is_file(), "PostgreSQL 16 test binaries required"
    children = []
    environment = {k: v for k, v in os.environ.items() if not k.startswith("PG")}

    def run(stage, *args):
        result = subprocess.run(args, capture_output=True, text=True, timeout=60, env=environment)
        assert result.returncode == 0, f"disposable PG16 {stage} failed, exit={result.returncode}"
        return result.stdout.strip()

    assert Path(run("bindir", str(binaries / "pg_config"), "--bindir")).resolve() == binaries
    library = Path(run("pkglibdir", str(binaries / "pg_config"), "--pkglibdir")).resolve()
    assert (library / "plpgsql.so").is_file(), "matching installation PL/pgSQL required"
    assert "PostgreSQL) 16." in run("version", str(binaries / "postgres"), "--version")

    def create(*, tcp=False):
        root = tmp_path_factory.mktemp("r07uds")
        root.chmod(0o700)
        data, sockets = root / "data", root / "s"
        sockets.mkdir(mode=0o700)
        port = 55617
        if tcp:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
        assert len(str(sockets / (".s.PGSQL." + str(port))).encode()) < 108
        password = secrets.token_hex(32)
        role_passwords = {role: secrets.token_hex(32) for role in ROLES}
        password_file = root / "admin-password"
        password_file.write_text(password)
        password_file.chmod(0o600)
        run(
            "initdb",
            str(binaries / "initdb"),
            "-D",
            str(data),
            "--no-locale",
            "--encoding=UTF8",
            "--username=r07_unix_admin",
            "--auth-local=scram-sha-256",
            "--auth-host=reject",
            "--pwfile=" + str(password_file),
        )
        (data / "postgresql.auto.conf").write_text(
            f"listen_addresses = '{'127.0.0.1' if tcp else ''}'\nport = {port}\n"
            f"unix_socket_directories = '{sockets}'\n"
            "unix_socket_permissions = 0700\npassword_encryption = 'scram-sha-256'\n"
            "log_statement = 'none'\nlog_min_error_statement = 'panic'\n"
        )
        run("start", str(binaries / "pg_ctl"), "-D", str(data), "-l", str(root / "postgres.log"), "-w", "start")
        children.append(data)
        password_file.unlink()
        admin = create_engine(
            URL.create(
                "postgresql+psycopg2",
                username="r07_unix_admin",
                password=password,
                host=str(sockets),
                port=port,
                database="postgres",
            ),
            hide_parameters=True,
            poolclass=NullPool,
            connect_args={"hostaddr": "", "connect_timeout": 5},
        )
        try:
            # The assembly fixture forbids its engines from connecting during
            # construction. Bootstrap only this newly created cluster directly.
            with REAL_CONNECT(admin).execution_options(isolation_level="AUTOCOMMIT") as db:
                assert 160000 <= int(db.exec_driver_sql("SHOW server_version_num").scalar_one()) < 170000
                assert Path(db.exec_driver_sql("SHOW data_directory").scalar_one()).resolve() == data.resolve()
                # Verify the installation's procedural language before any fixture DDL.
                db.exec_driver_sql("DO $$ BEGIN NULL; END $$ LANGUAGE plpgsql")
                db.exec_driver_sql("CREATE DATABASE r07_unix_test")
                db.exec_driver_sql("COMMENT ON DATABASE r07_unix_test IS 'r07-enrollment-unix-disposable-v1'")
                for role in ROLES:
                    db.exec_driver_sql(
                        f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %s",
                        (role_passwords[role],),
                    )
                role_oids = dict(
                    db.execute(
                        text("SELECT rolname,oid::bigint FROM pg_roles WHERE rolname IN (:a,:b)"),
                        {"a": ROLES[0], "b": ROLES[1]},
                    ).all()
                )
            return SimpleNamespace(
                sockets=str(sockets),
                port=port,
                role_passwords=role_passwords,
                role_oids=role_oids,
                admin_url=admin.url.set(database="r07_unix_test"),
            )
        finally:
            admin.dispose()

    try:
        yield create
    finally:
        # Stop only exact clusters created above. Retain their data/logs in pytest temp.
        for data in reversed(children):
            run("stop", str(binaries / "pg_ctl"), "-D", str(data), "-m", "fast", "-w", "stop")


@pytest.fixture(scope="module")
def unix_target(clusters):
    return clusters()


def assemble(configured, target, monkeypatch, *, socket_directory=None, password=None, wrong_oid=False):
    cfg, manifest = configured
    manifest["challengeWriter"] = dict(roleName=ROLES[0], roleOid=target.role_oids[ROLES[0]])
    manifest["finalizer"] = dict(roleName=ROLES[1], roleOid=target.role_oids[ROLES[1]] + (1 if wrong_oid else 0))
    credentials = dict(
        schema=runtime.UNIX_CREDENTIAL_SCHEMA,
        transport="unix_socket_only",
        database="r07_unix_test",
        socketDirectory=target.sockets if socket_directory is None else socket_directory,
        port=target.port,
        roles={
            role: dict(username=role, password=target.role_passwords[role] if password is None else password)
            for role in ROLES
        },
    )
    monkeypatch.setattr(runtime, "read_operator_json", lambda _: credentials)
    # The existing assembly fixture forbids connection during construction.
    result = runtime.build_enrollment_application_runtime(cfg, manifest)
    monkeypatch.setattr(Engine, "connect", REAL_CONNECT)
    return result


def test_native_engines_connect_as_two_pinned_roles_over_unix_only(configured, unix_target, monkeypatch):
    instance = assemble(configured, unix_target, monkeypatch)
    try:
        for engine, role in zip(instance.engines, ROLES):
            # NullPool must verify every fresh physical connection, not just the first.
            for _ in range(2):
                with engine.connect() as db:
                    row = db.exec_driver_sql(
                        "SELECT current_database(),current_user,session_user,inet_server_addr(),"
                        "inet_server_port(),current_setting('listen_addresses')"
                    ).one()
                    assert tuple(row) == ("r07_unix_test", role, role, None, None, "")
    finally:
        instance.close()


def test_environment_cannot_redirect_socket_connection_to_tcp(configured, unix_target, monkeypatch):
    for key, value in dict(
        PGHOSTADDR="127.0.0.1", PGHOST="127.0.0.1", PGPORT="5432", PGDATABASE="wrong_database", PGUSER="wrong_role"
    ).items():
        monkeypatch.setenv(key, value)
    instance = assemble(configured, unix_target, monkeypatch)
    try:
        for engine in instance.engines:
            with engine.connect() as db:
                assert db.exec_driver_sql("SELECT inet_server_addr() IS NULL").scalar_one() is True
    finally:
        instance.close()


def test_direct_connection_rejects_wrong_role_oid(configured, unix_target, monkeypatch):
    instance = assemble(configured, unix_target, monkeypatch, wrong_oid=True)
    try:
        with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
            instance.engines[1].connect()
    finally:
        instance.close()


def test_socket_schema_rejects_cluster_that_also_listens_on_tcp(configured, clusters, monkeypatch):
    target = clusters(tcp=True)
    admin = create_engine(
        target.admin_url, poolclass=NullPool, hide_parameters=True, connect_args={"hostaddr": "", "connect_timeout": 5}
    )
    try:
        with REAL_CONNECT(admin) as db, db.begin():
            # A role-controlled search_path must not hide a live TCP listener.
            db.exec_driver_sql(
                "CREATE FUNCTION public.current_setting(text) RETURNS text LANGUAGE sql AS $$ "
                "SELECT CASE WHEN $1 = 'listen_addresses' THEN '' ELSE pg_catalog.current_setting($1) END $$"
            )
            db.exec_driver_sql("ALTER ROLE " + ROLES[0] + " SET search_path = public,pg_catalog")
    finally:
        admin.dispose()
    instance = assemble(configured, target, monkeypatch)
    try:
        with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
            instance.engines[0].connect()
    finally:
        instance.close()


@pytest.mark.parametrize("wrong", ["socket", "password"])
def test_unavailable_socket_or_wrong_password_has_no_fallback(configured, unix_target, monkeypatch, wrong):
    changes = {"socket_directory": unix_target.sockets + "/missing"} if wrong == "socket" else {"password": "0" * 64}
    monkeypatch.setenv("PGHOSTADDR", "127.0.0.1")
    instance = assemble(configured, unix_target, monkeypatch, **changes)
    try:
        with pytest.raises(DBAPIError):
            instance.engines[0].connect()
    finally:
        instance.close()


def test_set_role_does_not_substitute_for_direct_login(unix_target):
    engine = create_engine(
        unix_target.admin_url,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={"hostaddr": "", "connect_timeout": 5},
    )
    try:
        with engine.connect() as db:
            db.exec_driver_sql("SET ROLE " + ROLES[0])
            with pytest.raises(runtime.EnrollmentRuntimeConfigurationError):
                runtime._verify_direct_role_connection(
                    db.connection.driver_connection,
                    database="r07_unix_test",
                    role=ROLES[0],
                    role_oid=unix_target.role_oids[ROLES[0]],
                    unix_only=True,
                )
    finally:
        engine.dispose()
