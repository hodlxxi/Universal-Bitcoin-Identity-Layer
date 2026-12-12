# Native Enrollment V2 database transport

The operator-selected Enrollment V2 runtime can assemble two direct-role
connections against a Unix-only PostgreSQL 16 cluster. This is a source
capability, not an installer, preview deployment or permission to enable
admission. The existing application manifest schema and public routes do not
change. Ordinary app construction remains unchanged.

## Versioned credentials

The root-owned, bounded `databaseCredentialsPath` file retains the existing
duplicate-field, symlink and permission checks. No request or environment
variable selects its database transport.

| Credential schema | Complete field vocabulary | Accepted endpoint |
|---|---|---|
| `ubid.social_enrollment_v2.database_credentials.v1` | `schema`, `database`, `host`, `port`, `roles` | Exactly `host = "127.0.0.1"`; existing TCP behavior |
| `ubid.social_enrollment_v2.database_credentials.v2` | `schema`, `transport`, `database`, `socketDirectory`, `port`, `roles` | Exactly `transport = "unix_socket_only"`; an absolute normalized directory |

Version 2 rejects a `host`, `hostaddr`, `dsn`, `service`, query or options field.
The directory must contain only ASCII letters, digits, underscore, dash, dot
and slash, with a single leading slash. Root, relative paths, abstract sockets,
trailing/repeated slashes, dot components, whitespace, NUL and host lists are
rejected. The directory is passed as libpq's `host`, with no URI parsing or TCP
fallback. An explicit empty `hostaddr` prevents inherited `PGHOSTADDR` from
turning that host into a TCP address. Database, username, password and port are
also supplied explicitly. Invalid or unavailable transport fails closed.

Both versions retain the same database identifier, integer-port bounds and
closed, two-role credential mapping. The role names must match the distinct
challenge writer and finalizer pins. Their passwords, OIDs and directly
authenticated session identities are still checked. Pools remain separate and
use `NullPool`. No schema/ACL attestor, ownership policy, freshness check,
service assertion, device proof or signing-key separation is weakened.

For the proposed `r07-msg-v2` preview, the operator must explicitly select the
new credential schema with these public endpoint fields:

| Field | Proposed value |
|---|---|
| `schema` | `ubid.social_enrollment_v2.database_credentials.v2` |
| `transport` | `unix_socket_only` |
| `database` | `hxxi_r07_msg_v2` |
| `socketDirectory` | `/run/hxxi-r07-msg-v2/postgres` |
| `port` | `55617` |

This table omits the required role credentials deliberately. Generate them
only in the separately approved new environment; never copy credentials from
working staging/production or store them in documentation. Existing v1 files
are not rewritten, and a rollback to older source requires its matching v1
configuration rather than silently translating a v2 file to TCP.

## Physical connection checks

Every newly opened physical connection still verifies the exact database,
`current_user`, `session_user`, role OID and PostgreSQL major version 16 before
owner work. In version 2 it additionally requires both server IP/port functions
to return NULL, and `listen_addresses` to be empty. A Unix connection to a
cluster that also listens on TCP is rejected. Initialization rolls back before
the application receives the connection. The transport-check functions are
qualified with `pg_catalog`, so a role-controlled `search_path` cannot hide a
TCP listener by shadowing `current_setting`.

Construction does not connect or check socket availability. A successful HTTP
login page or an assembled engine therefore does not prove a private native
operation works. The installer must separately prove directory/socket
ownership, UID/group isolation, exact role ACLs, migrated schema and private
proxy boundaries. Filesystem symlinks and mounts at the socket path require
that host-level gate; this credential parser does not claim to attest them.

## Verification and remaining preview gates

The unit suite checks both credential versions and rejection of endpoint/role
ambiguity without opening a database. The opt-in integration suite creates its
own empty PG16 clusters in private pytest temporary directories, with SCRAM
local authentication, generated test passwords, no existing DSN or restored
database, and a no-op PL/pgSQL check before fixture DDL. It exercises the actual
native assembly engines and connection hooks. Data/log directories are retained
after the exact test clusters stop.

```bash
R07_ENROLLMENT_UNIX_PG16=1 \
R07_ENROLLMENT_UNIX_PG16_BIN=/usr/lib/postgresql/16/bin \
python -m pytest -q tests/integration/test_social_enrollment_v2_unix_pg16.py
```

The dedicated CI workflow requires all seven PG16 cases to execute without
skips. Its deliberately TCP-enabled negative target is a second disposable
loopback-only test cluster, never a working preview or staging service.

These transport tests do **not** verify the complete native migrated catalog,
all six proposed runtime roles, canonical publication or real Alice/Bob Full.
The fixed catalog identities `hodlxxi`, `hodlxxi_canonical_owner` and
`hodlxxi_canonical_publisher` and their existing attestors remain unchanged.
Fresh-cluster compatibility-role mapping and deterministic empty-schema
bootstrap still need separate real-schema proof before installation. No grant,
migration, receipt, origin, manifest, key, service or deployment is changed by
including this source. #588 remains an independent acceptance gate.
