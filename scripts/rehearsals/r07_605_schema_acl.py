#!/usr/bin/env python3
"""Rehearse the exact #605 schema in a new private Unix-only PG16 cluster.

No existing database/DSN/data directory is accepted. Source, SQL migrations and
native attestors remain unchanged. This is a disposable schema/ACL rehearsal,
not application deployment, canonical admission or a real enrollment run.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import traceback
from contextlib import closing
from datetime import datetime, timezone

HEAD = "0b0dd66490f8df06d74f8e921a7d092b2d81a6da"
ROLE_PREFIX = "hxxi_r07_v2_"
ROLES = tuple(
    ROLE_PREFIX + name
    for name in ("owner", "web", "private", "refresh", "ingress", "worker")
)
ALIASES = ("hodlxxi", "hodlxxi_canonical_owner", "hodlxxi_canonical_publisher")
DATABASE = "hxxi_r07_msg_v2"
PORT = 55617


def digest(value):
    return hashlib.sha256(value).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n")


def source_plan(repo):
    files = sorted((repo / "migrations").glob("*.sql"))
    texts = {p.name: re.sub(r"--[^\n]*", "", p.read_text()) for p in files}
    creators = {}
    for name, sql in texts.items():
        for table in re.findall(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)",
            sql,
            re.I,
        ):
            if table in creators:
                raise RuntimeError("duplicate migration creator")
            creators[table] = name
    dependencies = {p.name: set() for p in files}
    for name, sql in texts.items():
        refs = set(
            re.findall(
                r"(?:REFERENCES|ALTER\s+TABLE|LOCK\s+TABLE)\s+(?:ONLY\s+)?(?:public\.)?([a-z_][a-z0-9_]*)",
                sql,
                re.I,
            )
        )
        refs.update(
            re.findall(r"'(?:public\.)?([a-z_][a-z0-9_]*)'::regclass", sql, re.I)
        )
        dependencies[name].update(
            creators[t] for t in refs if t in creators and creators[t] != name
        )
    canonical = (
        (repo / "docs/data/task2b-canonical-migration-order.txt")
        .read_text()
        .splitlines()
    )
    social = None
    for node in ast.parse(
        (repo / "tests/integration/message_delivery_pg16.py").read_text()
    ).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "MIGRATIONS" for t in node.targets
        ):
            social = list(ast.literal_eval(node.value))
    if social is None:
        raise RuntimeError("pinned Social migration plan missing")
    actions = [
        "2026-07-20_action_step_up_challenges.sql",
        "2026-07-20_action_operations.sql",
        "2026-07-21_action_step_up_operation_binding.sql",
    ]
    for sequence in (canonical, social, actions):
        for before, after in zip(sequence, sequence[1:]):
            dependencies[after].add(before)
    seal = canonical[-2]
    for name in dependencies:
        if name not in canonical[-2:] and name != "2026-11-28_oauth_code_nonce.sql":
            dependencies[seal].add(name)
    remaining = set(dependencies)
    order = []
    while remaining:
        ready = sorted(name for name in remaining if not dependencies[name] & remaining)
        if not ready:
            raise RuntimeError("migration dependency cycle")
        order.append(ready[0])
        remaining.remove(ready[0])
    if len(order) != 46:
        raise RuntimeError("pinned migration set changed")
    return {
        "order": order,
        "dependencies": {k: sorted(v) for k, v in dependencies.items()},
        "migration_managed_tables": creators,
        "files": [
            {"name": name, "sha256": digest((repo / "migrations" / name).read_bytes())}
            for name in order
        ],
    }


def policy_for(names, challenge, authority, message):
    """Freeze a proposed least-privilege mapping before any grants or probes.

    Two native profiles come from pinned source/fixture. New web and ingress
    profiles get direct, bounded grants, not ownership or native role membership.
    Canonical group grants come only from the unchanged canonical migration.
    Any native catalog conflict is a STOP, never a reason to enlarge this policy.
    """
    known = set(challenge)
    finalizer = {name: {"SELECT"} for name in known}
    update = (
        "users",
        "oauth_clients",
        "oauth_tokens",
        "oauth_codes",
        "sessions",
        "current_entitlement_evidence",
        "oauth_browser_generations",
        "social_messaging_device_bindings",
        "social_messaging_device_authorization_requests",
        "social_device_ed25519_association_chains",
        "social_device_admission_challenges",
        "social_device_enrollment_admission_receipts",
    )
    for name in update:
        finalizer.setdefault(name, set()).add("UPDATE")
    finalizer.setdefault("social_session_issuers", set()).add("UPDATE (client_id)")
    inserts = (
        "oauth_tokens",
        "social_messaging_device_bindings",
        "social_messaging_device_authorization_requests",
        "social_session_v2_offers",
        "social_session_v2_parents",
        "social_session_v2_acceptances",
        "social_session_v2_issuances",
        "social_preaccepted_enrollment_v2_atomic_acceptances",
        "social_device_ed25519_association_chains",
        "social_device_ed25519_association_events",
        "social_device_enrollment_admission_receipts",
    )
    for name in inserts:
        finalizer.setdefault(name, set()).add("INSERT")
    finalizer.setdefault(
        "social_preaccepted_enrollment_v2_atomic_acceptances", set()
    ).add("UPDATE")
    for name, grants in message.items():
        finalizer.setdefault(name, set()).update(grants)
    for name in (
        "social_registered_device_challenges_v1",
        "social_registered_device_sessions_v1",
        "social_registered_device_revocations_v1",
    ):
        finalizer[name] = {"INSERT", "SELECT"}
    for name, grants in authority.items():
        finalizer[name] = set(grants)
    web = {
        name: {"SELECT", "INSERT", "UPDATE"}
        for name in (
            "users",
            "oauth_clients",
            "oauth_codes",
            "oauth_tokens",
            "sessions",
        )
    }
    web.update(
        {
            name: {"SELECT", "INSERT"}
            for name in (
                "oauth_browser_generations",
                "oauth_session_generations",
                "oauth_session_code_bindings",
            )
        }
    )
    ingress = {
        name: {"SELECT", "INSERT"}
        for name in (
            "canonical_auto_import_intents_v1",
            "canonical_auto_import_scripts_v1",
            "canonical_auto_import_pairs_v1",
        )
    }
    ingress.update(
        {
            name: {"SELECT"}
            for name in (
                "users",
                "canonical_genesis_records",
                "canonical_effective_authority_edges_v1",
                "canonical_admission_edges",
            )
        }
    )
    ingress["current_entitlement_evidence"] = {"SELECT", "UPDATE"}
    policy = {
        ROLES[0]: {},
        ROLES[1]: web,
        ROLES[2]: {k: set(v) for k, v in challenge.items()},
        ROLES[3]: finalizer,
        ROLES[4]: ingress,
        ROLES[5]: {},
    }
    for tables in policy.values():
        if not set(tables) <= set(names):
            raise RuntimeError("policy references missing migrated tables")
    return {
        role: {
            name: sorted(grants) for name, grants in sorted(tables.items()) if grants
        }
        for role, tables in policy.items()
    }


def catalog(connection):
    queries = {
        "relations": "SELECT c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY c.relname",
        "columns": "SELECT c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE n.nspname='public' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum",
        "constraints": "SELECT c.relname,k.conname,k.contype,pg_get_constraintdef(k.oid,false) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' ORDER BY c.relname,k.conname",
        "indexes": "SELECT tablename,indexname,indexdef FROM pg_indexes WHERE schemaname='public' ORDER BY tablename,indexname",
        "triggers": "SELECT c.relname,t.tgname,pg_get_triggerdef(t.oid,false) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal ORDER BY c.relname,t.tgname",
        "table_acl": "SELECT c.relname,pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m') ORDER BY 1,2,3,4",
        "column_acl": "SELECT c.relname,a.attname,pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid CROSS JOIN LATERAL aclexplode(a.attacl) x WHERE n.nspname='public' AND a.attnum>0 ORDER BY 1,2,3,4,5",
        "memberships": "SELECT pg_get_userbyid(roleid),pg_get_userbyid(member),admin_option,inherit_option,set_option FROM pg_auth_members WHERE member IN (SELECT oid FROM pg_roles WHERE rolname LIKE 'hxxi_r07_v2_%' OR rolname IN ('hodlxxi','hodlxxi_canonical_owner','hodlxxi_canonical_publisher')) ORDER BY 1,2",
    }
    result = {}
    queries.update(
        {
            "role_attributes": "SELECT rolname,rolcanlogin,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls,rolconfig FROM pg_roles WHERE rolname LIKE 'hxxi_r07_v2_%' OR rolname IN ('hodlxxi','hodlxxi_canonical_owner','hodlxxi_canonical_publisher') ORDER BY rolname",
            "function_acl": "SELECT p.oid::regprocedure::text,pg_get_userbyid(x.grantor),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x WHERE n.nspname='public' ORDER BY 1,2,3,4",
            "schema_acl": "SELECT n.nspname,pg_get_userbyid(n.nspowner),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) x WHERE n.nspname='public' ORDER BY 1,2,3,4",
            "database_acl": "SELECT d.datname,pg_get_userbyid(d.datdba),CASE WHEN x.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END,x.privilege_type,x.is_grantable FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) x WHERE d.datname=current_database() ORDER BY 1,2,3,4",
        }
    )
    with connection.cursor() as cursor:
        for name, query in queries.items():
            cursor.execute(query)
            result[name] = [list(row) for row in cursor.fetchall()]
        cursor.execute(
            "SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid),pg_get_userbyid(p.proowner),p.prosecdef,p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' ORDER BY 1"
        )
        result["functions"] = [
            [r[0], digest(r[1].encode()), r[2], r[3], r[4]] for r in cursor.fetchall()
        ]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--pg-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo, binaries, output = (
        args.repo.resolve(),
        args.pg_bin.resolve(),
        args.output.resolve(),
    )
    if os.geteuid() == 0:
        raise SystemExit("STOP: run as an unprivileged user")

    def git(*a):
        return subprocess.check_output(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(repo),
                *a,
            ],
            text=True,
        ).strip()

    if git("rev-parse", "HEAD") != HEAD or git("status", "--porcelain=v1"):
        raise SystemExit("STOP: exact clean #605 checkout required")
    for key in list(os.environ):
        if key.startswith("PG"):
            del os.environ[key]
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    sys.path.insert(0, str(repo))
    import psycopg2
    from psycopg2 import sql
    from sqlalchemy import create_engine, URL, text
    from sqlalchemy.schema import CreateTable, CreateIndex
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import NullPool
    from app.models import Base
    from app.services.social_enrollment_v2_catalog_roles import (
        challenge_writer_privileges_for_relations,
        ChallengeWriterCatalogPin,
        catalog_role_scope,
        MESSAGE_DELIVERY_WRITER_PRIVILEGES,
    )
    from app.services.social_enrollment_v2_finalization_storage import (
        AUTHORITY_ACLS,
        attest_native_schema,
    )
    from app.services import social_enrollment_v2_runtime as native_runtime

    plan = source_plan(repo)
    dump(output / "migration-plan.json", plan)
    report = {
        "schema": "hodlxxi.r07.exact-head.schema-acl-rehearsal.v1",
        "head": HEAD,
        "source_tree": git("rev-parse", "HEAD^{tree}"),
        "harness_sha256": digest(Path(__file__).read_bytes()),
        "runner_commit": os.environ.get("GITHUB_SHA"),
        "execution_environment": (
            "GITHUB_ACTIONS_DISPOSABLE"
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else "LOCAL_EXECUTOR"
        ),
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "result": "RUNNING",
        "bootstrap": "NOT_RUN",
        "migrations": [],
        "role_connections": [],
        "role_operations": [],
        "native_attestation": "NOT_RUN",
        "grants_adjusted_after_probes": False,
        "policy_status": "PROPOSED_MAPPING_DERIVED_FROM_PINNED_SOURCE_NOT_DEPLOYED",
        "owner_policy": "NOLOGIN; only migration administrator may SET ROLE for ownership checks",
        "permission_probe_semantics": "Real SQL on migrated relations. Zero-row DML isolates ACL checks; it is not business-flow/enrollment acceptance. A users row is also round-tripped and rolled back.",
        "scope": "new local disposable cluster only; no VPS, working preview/staging/production, deployment or GitHub mutation",
    }
    state = Path(tempfile.mkdtemp(prefix="hxxi-r07-schema-", dir="/tmp"))
    state.chmod(0o700)
    data, sockets = state / "data", state / "s"
    sockets.mkdir(mode=0o700)
    password = secrets.token_hex(32)
    passwords = {role: secrets.token_hex(32) for role in ROLES}
    hidden_values = [password, *passwords.values()]

    def sanitized(value):
        result = str(value)
        for secret in hidden_values:
            result = result.replace(secret, "[REDACTED]")
        return result[:1500]

    def execute_binary(stage, arguments):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        value = subprocess.run(
            arguments, capture_output=True, text=True, timeout=60, env=env
        )
        if value.returncode:
            raise RuntimeError(stage + " exit=" + str(value.returncode))
        return value.stdout.strip()

    version = execute_binary("version", [str(binaries / "postgres"), "--version"])
    if "PostgreSQL) 16." not in version:
        raise SystemExit("STOP: PostgreSQL 16 required")
    if (
        Path(
            execute_binary("bindir", [str(binaries / "pg_config"), "--bindir"])
        ).resolve()
        != binaries
    ):
        raise SystemExit("STOP: mixed PostgreSQL installation")
    library = Path(
        execute_binary("pkglibdir", [str(binaries / "pg_config"), "--pkglibdir"])
    )
    if not (library / "plpgsql.so").is_file():
        raise SystemExit("STOP: matching PL/pgSQL absent")
    report["postgres"] = {
        "version": version,
        "postgres_sha256": digest((binaries / "postgres").read_bytes()),
        "plpgsql_sha256": digest((library / "plpgsql.so").read_bytes()),
    }
    pwfile = state / "admin-password"
    pwfile.write_text(password + "\n")
    pwfile.chmod(0o600)
    started = False
    admin = None

    def connect(role, *, database=DATABASE):
        return psycopg2.connect(
            dbname=database,
            user=role,
            password=password if role == "r07_schema_admin" else passwords[role],
            host=str(sockets),
            hostaddr="",
            port=PORT,
            connect_timeout=5,
            sslmode="disable",
            gssencmode="disable",
            options="-c statement_timeout=30000 -c lock_timeout=2000",
        )

    try:
        execute_binary(
            "initdb",
            [
                str(binaries / "initdb"),
                "-D",
                str(data),
                "--no-locale",
                "--encoding=UTF8",
                "--username=r07_schema_admin",
                "--auth-local=scram-sha-256",
                "--auth-host=reject",
                "--pwfile=" + str(pwfile),
            ],
        )
        (data / "postgresql.auto.conf").write_text(
            f"listen_addresses = ''\nport = {PORT}\nunix_socket_directories = '{sockets}'\nunix_socket_permissions = 0700\npassword_encryption = 'scram-sha-256'\nlog_statement = 'none'\nlog_min_error_statement = 'panic'\n"
        )
        execute_binary(
            "start",
            [
                str(binaries / "pg_ctl"),
                "-D",
                str(data),
                "-l",
                str(state / "postgres.log"),
                "-w",
                "start",
            ],
        )
        started = True
        pwfile.unlink()
        admin = connect("r07_schema_admin", database="postgres")
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute("DO $$ BEGIN NULL; END $$ LANGUAGE plpgsql")
            for role in ROLES:
                cur.execute(
                    sql.SQL(
                        "CREATE ROLE {} {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS {} PASSWORD %s"
                    ).format(
                        sql.Identifier(role),
                        sql.SQL("NOLOGIN" if role == ROLES[0] else "LOGIN"),
                        # The pinned native peer-role contract explicitly checks
                        # rolinherit=True. PG16 memberships below already pin
                        # INHERIT TRUE and SET FALSE, so their effective rights
                        # do not change with this future-membership default.
                        sql.SQL("INHERIT" if role in ROLES[2:4] else "NOINHERIT"),
                    ),
                    (passwords[role],),
                )
            for role in ALIASES:
                cur.execute(
                    sql.SQL(
                        "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
                    ).format(sql.Identifier(role))
                )
            cur.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(DATABASE), sql.Identifier(ROLES[0])
                )
            )
        admin.close()
        admin = connect("r07_schema_admin")
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(
                "SELECT current_database(),inet_server_addr(),inet_server_port(),current_setting('listen_addresses'),current_setting('server_version_num'),current_setting('data_directory')"
            )
            identity = cur.fetchone()
            if (
                identity[:4] != (DATABASE, None, None, "")
                or Path(identity[5]).resolve() != data.resolve()
            ):
                raise RuntimeError("new Unix-only cluster identity mismatch")
            report["cluster_identity"] = {
                "database": identity[0],
                "server_addr": identity[1],
                "server_port": identity[2],
                "listen_addresses": identity[3],
                "major16": 160000 <= int(identity[4]) < 170000,
                "data_directory_owned": True,
                "plpgsql_noop": "PASS",
            }
            cur.execute("REVOKE ALL ON DATABASE " + DATABASE + " FROM PUBLIC")
            cur.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            cur.execute(
                "SELECT oid,rolname FROM pg_roles WHERE rolname LIKE 'hxxi_r07_v2_%'"
            )
            role_oids = {name: oid for oid, name in cur.fetchall()}
            for role in ROLES[1:]:
                cur.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                        sql.Identifier(DATABASE), sql.Identifier(role)
                    )
                )
                cur.execute(
                    sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(
                        sql.Identifier(role)
                    )
                )
        for role in ROLES:
            entry = {
                "role": role,
                "expected": "DENY_NOLOGIN" if role == ROLES[0] else "DIRECT_LOGIN",
            }
            try:
                with closing(connect(role)) as connection, connection.cursor() as cur:
                    if role in ROLES[2:4]:
                        native_runtime._verify_direct_role_connection(
                            connection,
                            database=DATABASE,
                            role=role,
                            role_oid=role_oids[role],
                            unix_only=True,
                        )
                        entry["native_connection_pin"] = "PASS"
                    cur.execute(
                        "SELECT current_user,session_user,oid::bigint,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls FROM pg_roles WHERE rolname=current_user"
                    )
                    row = cur.fetchone()
                    entry["result"] = (
                        "PASS"
                        if tuple(row[:3]) == (role, role, role_oids[role])
                        and not any(row[3:])
                        and role != ROLES[0]
                        else "FAIL"
                    )
            except psycopg2.Error as error:
                no_login = role == ROLES[0] and "notpermittedtologin" in re.sub(
                    r"\s+", "", str(error).lower()
                )
                entry.update(
                    sqlstate=error.pgcode,
                    result="PASS_EXPECTED_NOLOGIN" if no_login else "FAIL",
                )
            report["role_connections"].append(entry)
        if any(e["result"] == "FAIL" for e in report["role_connections"]):
            raise RuntimeError("direct role identity failed")
        with admin.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')"
            )
            if cur.fetchone()[0] != 0:
                raise RuntimeError("bootstrap database not empty")
            cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(ROLES[0])))
            core = [
                table
                for table in Base.metadata.sorted_tables
                if table.name not in plan["migration_managed_tables"]
            ]
            ddl = []
            for table in core:
                ddl.append(
                    str(CreateTable(table).compile(dialect=postgresql.dialect())) + ";"
                )
                ddl.extend(
                    str(CreateIndex(index).compile(dialect=postgresql.dialect())) + ";"
                    for index in sorted(table.indexes, key=lambda i: i.name)
                )
            # Reconstruct the pre-migration core, as the pinned Social PG16 fixture
            # already does for the two generation keys. The nonce migration is
            # likewise replayed from its original additive column boundary.
            rewind = [
                "ALTER TABLE oauth_tokens DROP CONSTRAINT uq_oauth_token_generation_owner",
                "ALTER TABLE sessions DROP CONSTRAINT uq_session_generation_owner",
                "ALTER TABLE oauth_codes DROP COLUMN nonce",
            ]
            cur.execute("BEGIN")
            try:
                for statement in [*ddl, *rewind]:
                    cur.execute(statement)
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
            report["bootstrap"] = "PASS_DERIVED_LEGACY_BASE"
            report["bootstrap_tables"] = [t.name for t in core]
            report["bootstrap_late_additions_replayed"] = rewind
            report["bootstrap_ddl_sha256"] = digest("\n".join([*ddl, *rewind]).encode())
        for item in plan["files"]:
            name = item["name"]
            raw = (repo / "migrations" / name).read_text()
            entry = dict(item, sequence=len(report["migrations"]) + 1, result="RUNNING")
            report["migrations"].append(entry)
            with admin.cursor() as cur:
                if name == "2026-11-24_canonical_membership_roles.sql":
                    cur.execute("RESET ROLE")
                try:
                    outer = re.search(r"(?m)^BEGIN;\s*$", raw) is not None
                    cur.execute(raw if outer else "BEGIN;\n" + raw + "\nCOMMIT;")
                    entry["result"] = "PASS"
                except psycopg2.Error as error:
                    cur.execute("ROLLBACK")
                    entry.update(
                        result="STOP",
                        sqlstate=error.pgcode,
                        reason=sanitized(error.diag.message_primary),
                    )
                    raise RuntimeError("unchanged migration failed: " + name) from None
            dump(output / "result.json", report)
            print("MIGRATION PASS " + name, flush=True)
        with admin.cursor() as cur:
            cur.execute("RESET ROLE")
            cur.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' UNION SELECT viewname FROM pg_views WHERE schemaname='public'"
            )
            names = {r[0] for r in cur.fetchall()}
            challenge = challenge_writer_privileges_for_relations(names)
            policy = policy_for(
                names, challenge, AUTHORITY_ACLS, MESSAGE_DELIVERY_WRITER_PRIVILEGES
            )
            dump(output / "frozen-role-policy.json", policy)
            report["frozen_policy_sha256"] = digest(
                (output / "frozen-role-policy.json").read_bytes()
            )
            for role, tables in policy.items():
                for table, grants in tables.items():
                    for grant in grants:
                        cur.execute(
                            sql.SQL(
                                "GRANT " + grant + " ON TABLE public.{} TO {}"
                            ).format(sql.Identifier(table), sql.Identifier(role))
                        )
            cur.execute(
                sql.SQL("GRANT hodlxxi TO {} WITH INHERIT TRUE, SET FALSE").format(
                    sql.Identifier(ROLES[1])
                )
            )
            cur.execute(
                sql.SQL(
                    "GRANT hodlxxi_canonical_publisher TO {} WITH INHERIT TRUE, SET FALSE"
                ).format(sql.Identifier(ROLES[5]))
            )
            for role in ROLES[2:4]:
                cur.execute(
                    sql.SQL(
                        "GRANT pg_read_all_settings TO {} WITH INHERIT TRUE, SET FALSE"
                    ).format(sql.Identifier(role))
                )
            signatures = (
                "execute_social_enrollment_v2_native_effects(text,text,text,text,text,text,text)",
                "create_registered_device_message_challenge_v1(text,text,text,text,text)",
            )
            for signature in signatures:
                cur.execute(
                    sql.SQL(
                        "GRANT EXECUTE ON FUNCTION public." + signature + " TO {}"
                    ).format(sql.Identifier(ROLES[3]))
                )

        def probe(role, label, statement, allowed):
            entry = {
                "role": role,
                "operation": label,
                "expected": "ALLOW" if allowed else "DENY",
                "sql": statement,
            }
            with closing(connect(role)) as connection:
                try:
                    with connection.cursor() as cur:
                        cur.execute(statement)
                    entry["actual"] = "ALLOW"
                    entry["result"] = "PASS" if allowed else "FAIL"
                except psycopg2.Error as error:
                    entry["actual"] = "DENY"
                    entry["sqlstate"] = error.pgcode
                    entry["result"] = (
                        "PASS" if not allowed and error.pgcode == "42501" else "FAIL"
                    )
                finally:
                    connection.rollback()
            report["role_operations"].append(entry)

        # Real parsed/executed DML against migrated tables; false predicates avoid
        # creating enrollment/Full records and isolate SQL privileges from facts.
        tests = {
            ROLES[1]: [
                ("read users", "SELECT id FROM public.users LIMIT 0", True),
                (
                    "insert identity",
                    "INSERT INTO public.users(id,pubkey,created_at) SELECT 'synthetic','synthetic',now() WHERE false",
                    True,
                ),
                (
                    "update login",
                    "UPDATE public.users SET last_login=last_login WHERE false",
                    True,
                ),
                (
                    "manual Full insert",
                    "INSERT INTO public.current_entitlement_evidence(evidence_id) SELECT NULL WHERE false",
                    False,
                ),
            ],
            ROLES[2]: [
                (
                    "read challenge",
                    "SELECT challenge_id FROM public.social_device_admission_challenges LIMIT 0",
                    True,
                ),
                (
                    "insert challenge",
                    "INSERT INTO public.social_device_admission_challenges(challenge_id) SELECT NULL WHERE false",
                    True,
                ),
                (
                    "insert native association",
                    "INSERT INTO public.social_enrollment_v2_native_associations SELECT * FROM public.social_enrollment_v2_native_associations WHERE false",
                    False,
                ),
            ],
            ROLES[3]: [
                (
                    "read receipts",
                    "SELECT * FROM public.social_device_enrollment_admission_receipts LIMIT 0",
                    True,
                ),
                (
                    "insert receipt",
                    "INSERT INTO public.social_device_enrollment_admission_receipts SELECT * FROM public.social_device_enrollment_admission_receipts WHERE false",
                    True,
                ),
                (
                    "delete receipt",
                    "DELETE FROM public.social_device_enrollment_admission_receipts WHERE false",
                    False,
                ),
            ],
            ROLES[4]: [
                (
                    "insert import intent",
                    "INSERT INTO public.canonical_auto_import_intents_v1(intent_id) SELECT NULL WHERE false",
                    True,
                ),
                (
                    "read import pair",
                    "SELECT * FROM public.canonical_auto_import_pairs_v1 LIMIT 0",
                    True,
                ),
                (
                    "manual Full insert",
                    "INSERT INTO public.current_entitlement_evidence(evidence_id) SELECT NULL WHERE false",
                    False,
                ),
                (
                    "write native receipt",
                    "INSERT INTO public.social_device_enrollment_admission_receipts SELECT * FROM public.social_device_enrollment_admission_receipts WHERE false",
                    False,
                ),
            ],
            ROLES[5]: [
                (
                    "publish evidence SQL privilege only",
                    "INSERT INTO public.current_entitlement_evidence(evidence_id) SELECT NULL WHERE false",
                    True,
                ),
                (
                    "read canonical edge",
                    "SELECT * FROM public.canonical_auto_effective_edges_v1 LIMIT 0",
                    True,
                ),
                (
                    "read OAuth secrets",
                    "SELECT client_secret FROM public.oauth_clients LIMIT 0",
                    False,
                ),
                (
                    "write native receipt",
                    "INSERT INTO public.social_device_enrollment_admission_receipts SELECT * FROM public.social_device_enrollment_admission_receipts WHERE false",
                    False,
                ),
            ],
        }
        for role, operations in tests.items():
            for label, statement, allowed in operations:
                probe(role, label, statement, allowed)
            probe(
                role,
                "DDL denied",
                "CREATE TABLE public.r07_forbidden_probe(id integer)",
                False,
            )
            probe(
                role,
                "role creation denied",
                "CREATE ROLE r07_forbidden_probe_role",
                False,
            )
            probe(role, "assume owner denied", "SET ROLE " + ROLES[0], False)
            probe(
                role,
                "truncate evidence denied",
                "TRUNCATE public.current_entitlement_evidence",
                False,
            )
        # A real identity record, with no entitlement, is round-tripped then rolled back.
        with closing(connect(ROLES[1])) as connection, connection.cursor() as cur:
            cur.execute(
                "INSERT INTO public.users(id,pubkey,created_at,is_active) VALUES(%s,%s,now(),true)",
                ("00000000-0000-4000-8000-000000000001", "02" + "1" * 64),
            )
            cur.execute(
                "UPDATE public.users SET last_login=now() WHERE id=%s",
                ("00000000-0000-4000-8000-000000000001",),
            )
            if cur.rowcount != 1:
                raise RuntimeError("identity roundtrip did not affect one row")
            connection.rollback()
            report["identity_row_roundtrip"] = "PASS_ROLLED_BACK_NO_FULL"
        with admin.cursor() as cur:
            cur.execute("BEGIN")
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(ROLES[0])))
            cur.execute("CREATE TABLE public.r07_owner_probe(id integer)")
            cur.execute("ROLLBACK")
            report["owner_operator_ddl"] = "PASS_VIA_ADMIN_SET_ROLE_NOT_DIRECT_LOGIN"
        engine = create_engine(
            URL.create(
                "postgresql+psycopg2",
                username=ROLES[3],
                password=passwords[ROLES[3]],
                host=str(sockets),
                port=PORT,
                database=DATABASE,
            ),
            poolclass=NullPool,
            hide_parameters=True,
            connect_args={"hostaddr": "", "connect_timeout": 5},
        )
        diagnostic = []

        def observe_guard(frame, event, argument):
            # Read-only tracing observes exceptions before the unchanged source
            # sanitizer removes their context. Never read keys, tokens, SQL
            # parameters, rows, connection reprs or other arbitrary locals.
            if event != "exception" or not frame.f_code.co_filename.startswith(
                str(repo / "app/services")
            ):
                return observe_guard
            _, error, _ = argument
            error_class = type(error).__name__
            if error_class not in (
                "FinalizationDenied",
                "CatalogRoleDenied",
                "TypeError",
                "AssertionError",
            ) and not getattr(error, "pgcode", None):
                return observe_guard
            item = {
                "file": Path(frame.f_code.co_filename).name,
                "function": frame.f_code.co_name,
                "line": frame.f_lineno,
                "error_class": error_class,
            }
            if getattr(error, "pgcode", None):
                item["sqlstate"] = error.pgcode
            local = frame.f_locals
            relation = local.get("relation")
            if isinstance(relation, dict) and isinstance(relation.get("relname"), str):
                item["relation"] = relation["relname"]
            for key in ("name", "canonical"):
                value = local.get(key)
                if (
                    type(value) is bool
                    or type(value) is str
                    and re.fullmatch(r"[a-z][a-z0-9_]*", value)
                ):
                    item[key] = value
            for key in ("seen", "expected"):
                value = local.get(key)
                if isinstance(value, (set, frozenset)) and all(
                    type(v) is str and re.fullmatch(r"[a-z][a-z0-9_]*", v)
                    for v in value
                ):
                    item[key] = sorted(value)
            if frame.f_code.co_name == "_attest_shared_acl":

                def safe_acl(value):
                    if not isinstance(value, (set, frozenset)):
                        return None
                    if not all(
                        isinstance(p, tuple)
                        and len(p) == 2
                        and type(p[0]) is int
                        and type(p[1]) is str
                        and p[1]
                        in (
                            "SELECT",
                            "INSERT",
                            "UPDATE",
                            "DELETE",
                            "TRUNCATE",
                            "REFERENCES",
                            "TRIGGER",
                        )
                        for p in value
                    ):
                        return None
                    return [list(v) for v in sorted(value)]

                actual = safe_acl(local.get("actual"))
                accepted = local.get("accepted")
                if actual is not None:
                    item["actual_acl"] = actual
                if isinstance(accepted, tuple):
                    candidates = [safe_acl(v) for v in accepted]
                    if all(v is not None for v in candidates):
                        item["accepted_acls"] = candidates
            if len(diagnostic) < 64 and item not in diagnostic:
                diagnostic.append(item)
            return observe_guard

        previous_trace = sys.gettrace()
        try:
            sys.settrace(observe_guard)
            with Session(engine) as session, session.begin(), catalog_role_scope(
                session, ChallengeWriterCatalogPin(ROLES[2], role_oids[ROLES[2]])
            ):
                attest_native_schema(session.connection())
            report["native_attestation"] = "PASS"
        except Exception as error:
            report["native_attestation"] = {
                "result": "STOP",
                "error_class": type(error).__name__,
                "frames": [
                    {
                        "file": Path(f.filename).name,
                        "function": f.name,
                        "line": f.lineno,
                    }
                    for f in traceback.extract_tb(error.__traceback__)
                    if str(repo) in f.filename
                ],
            }
        finally:
            sys.settrace(previous_trace)
            engine.dispose()
        report["native_failure_trace"] = diagnostic
        with admin.cursor() as cur:
            report["remaining_records"] = {}
            for label, query in (
                ("users", "SELECT count(*) FROM public.users"),
                (
                    "full_evidence",
                    "SELECT count(*) FROM public.current_entitlement_evidence WHERE identity_class='full'",
                ),
                (
                    "enrollment_receipts",
                    "SELECT count(*) FROM public.social_device_enrollment_admission_receipts",
                ),
                (
                    "import_intents",
                    "SELECT count(*) FROM public.canonical_auto_import_intents_v1",
                ),
            ):
                cur.execute(query)
                report["remaining_records"][label] = cur.fetchone()[0]
        report["result"] = (
            "PASS"
            if report["native_attestation"] == "PASS"
            and all(t["result"] == "PASS" for t in report["role_operations"])
            else "STOP"
        )
    except Exception as error:
        report["result"] = "STOP"
        report["failure"] = {
            "class": type(error).__name__,
            "message": sanitized(error),
            "sqlstate": getattr(error, "pgcode", None),
        }
    finally:
        if admin is not None and not admin.closed:
            try:
                admin.rollback()
                with admin.cursor() as cur:
                    cur.execute("RESET ROLE")
                snap = catalog(admin)
                dump(output / "catalog.json", snap)
                baseline = {
                    k: v
                    for k, v in snap.items()
                    if k
                    not in (
                        "role_attributes",
                        "function_acl",
                        "schema_acl",
                        "database_acl",
                    )
                }
                report["baseline_public_catalog_revision"] = "sha256:" + digest(
                    json.dumps(
                        baseline, sort_keys=True, separators=(",", ":"), default=str
                    ).encode()
                )
                report["schema_revision_contract"] = (
                    "public-catalog-and-role-bindings-v2"
                )
                report["schema_revision"] = "sha256:" + digest(
                    json.dumps(
                        snap, sort_keys=True, separators=(",", ":"), default=str
                    ).encode()
                )
                report["schema_is_final"] = len(report["migrations"]) == 46 and all(
                    m["result"] == "PASS" for m in report["migrations"]
                )
            except Exception as error:
                report["catalog_capture"] = "STOP_" + type(error).__name__
            admin.close()
        if started:
            try:
                execute_binary(
                    "stop",
                    [
                        str(binaries / "pg_ctl"),
                        "-D",
                        str(data),
                        "-m",
                        "fast",
                        "-w",
                        "stop",
                    ],
                )
                report["cluster_stopped"] = True
            except Exception as error:
                report["cluster_stopped"] = False
                report["result"] = "STOP"
        report["private_state_retained"] = str(state)
        report["private_state_retention"] = (
            "until_ephemeral_runner_teardown_no_export"
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else "retained_locally_no_drop_or_recursive_delete"
        )
        report["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        report["applied_migration_count"] = sum(
            m["result"] == "PASS" for m in report["migrations"]
        )
        dump(output / "result.json", report)
        print(
            "R07 "
            + report["result"]
            + " migrations="
            + str(report["applied_migration_count"])
            + "/46 schema_final="
            + str(report.get("schema_is_final", False)),
            flush=True,
        )
    return 0 if report["result"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
