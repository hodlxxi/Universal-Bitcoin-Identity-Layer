"""Exercise the staging ACL profile in an explicitly disposable PG16 cluster."""

import os
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from app.services.social_enrollment_v2_catalog_roles import ChallengeWriterCatalogPin
from app.services.social_enrollment_v2_finalization_contract import FinalizationDenied
from app.services.social_enrollment_v2_finalization_storage import _staging_evidence_read_acl
from tests.integration.canon_v2_disposable_pg import disposable_postgres_engine


def test_staging_evidence_reader_cannot_use_role_switch_to_write():
    if os.environ.get("CANON_V2_DISPOSABLE_PG_ACK") is None:
        pytest.skip("explicit disposable PG16 cluster absent")
    assert Path("/proc/self/ns/net").readlink() != Path("/proc/1/ns/net").readlink()
    admin = disposable_postgres_engine(os.environ["CANON_V2_TEST_DATABASE_URL"])
    database = "hodlxxi_staging_v124a"
    staging = create_engine(admin.url.set(database=database))
    reader = create_engine(staging.url.set(username="hodlxxi_staging"))
    finalizer = create_engine(staging.url.set(username="ubid_v2_staging_finalizer"))
    created = False
    try:
        with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as db:
            db.exec_driver_sql("CREATE ROLE hodlxxi_staging LOGIN")
            db.exec_driver_sql("CREATE ROLE ubid_v2_staging_finalizer LOGIN")
            db.exec_driver_sql("CREATE ROLE ubid_v2_staging_challenge NOLOGIN")
            db.exec_driver_sql("CREATE ROLE r07_switch_only NOLOGIN")
            db.exec_driver_sql(f"CREATE DATABASE {database} OWNER hodlxxi_staging")
            created = True
        with staging.begin() as db:
            db.exec_driver_sql("CREATE TABLE public.current_entitlement_evidence (id integer)")
            db.exec_driver_sql("GRANT SELECT ON public.current_entitlement_evidence TO hodlxxi_staging")
            reader_oid = db.exec_driver_sql("SELECT 'hodlxxi_staging'::regrole::oid").scalar_one()
            writer_oid = db.exec_driver_sql("SELECT 'ubid_v2_staging_challenge'::regrole::oid").scalar_one()
            table = {
                "oid": db.exec_driver_sql("SELECT 'public.current_entitlement_evidence'::regclass::oid").scalar_one()
            }
            assert db.exec_driver_sql(
                "SELECT pg_has_role('hodlxxi_staging', 'pg_database_owner', 'MEMBER')"
            ).scalar_one()

        def attest():
            with finalizer.connect() as db:
                db._catalog_role_pin = ChallengeWriterCatalogPin("ubid_v2_staging_challenge", writer_oid)
                return _staging_evidence_read_acl(db, table)

        assert attest() == ((reader_oid, "SELECT"),)
        with staging.begin() as db:
            db.exec_driver_sql("GRANT pg_write_all_data TO r07_switch_only WITH INHERIT TRUE, SET FALSE")
            db.exec_driver_sql("GRANT r07_switch_only TO hodlxxi_staging WITH INHERIT FALSE, SET TRUE")
        may_update = text("SELECT has_table_privilege('public.current_entitlement_evidence', 'UPDATE')")
        with reader.begin() as db:
            assert db.execute(may_update).scalar_one() is False
            db.exec_driver_sql("SET LOCAL ROLE r07_switch_only")
            assert db.execute(may_update).scalar_one() is True
        with pytest.raises(FinalizationDenied):
            attest()
        with staging.begin() as db:
            db.exec_driver_sql("REVOKE r07_switch_only FROM hodlxxi_staging")
        assert attest() == ((reader_oid, "SELECT"),)
    finally:
        reader.dispose()
        finalizer.dispose()
        staging.dispose()
        if created:
            with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as db:
                db.exec_driver_sql(f"DROP DATABASE {database}")
                db.exec_driver_sql(
                    "DROP ROLE r07_switch_only, ubid_v2_staging_challenge, "
                    "ubid_v2_staging_finalizer, hodlxxi_staging"
                )
        admin.dispose()
