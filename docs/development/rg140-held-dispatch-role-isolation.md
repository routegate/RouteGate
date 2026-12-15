# RG-140 — Held dispatch must have an independent database owner

Status: **security prerequisite / NO-GO for executable dispatch**, November 2026.

## Deployment boundary at the 10 December 2026 checkpoint

The dedicated migrator installs the protected schema atomically after checking
the canonical migration catalog through both database connections. The
ordinary Manager runtime login remains outside the protected namespace. The
disposable PostgreSQL/systemd rehearsal uses the existing Coordinator,
independent dispatch and traffic-verification keys, and an explicitly
mounted Agent exchange. See [CI on `4baf00e8`](https://github.com/routegate/RouteGate/actions/runs/47458934125).

Production activation requires deployment acceptance. In the disposable
rehearsal the Coordinator uses its own login to issue a held operation,
approve recovery observation and confirm
retirement. The login can read the configuration needed to recheck the
candidate. It can append recovery approvals and invoke the protected issue
and confirmation functions. The write functions stamp the originating
database session and transaction into their immutable receipts. Direct
writes to runtime tables, issue and confirmation receipts, and Agent results
are denied.

The disposable HTTP and Reality rehearsals give the Agent exchange a separate
login. It can read the columns needed for exchange and append claims, results
and recovery observations. Two restricted functions take the Agent and human
locks required for delivery. The login has no UPDATE grant on the locked
tables and cannot execute the issuance or confirmation writers or insert
recovery approvals. Ordinary Manager stays outside the protected schema.

The dedicated migrator provisions both logins after the protected schema has
been installed by the database owner. Run the role command as the PostgreSQL
administrator, following the same separation as Manager runtime role
provisioning. Supply the existing Manager role name and a previously
preserved 64-character hexadecimal password from a restricted file.
The command reads the password on stdin and activates SCRAM authentication
after applying the grants. It refuses an existing role or PUBLIC grants
that would widen either role's privileges.

```sh
cd /opt/routegate-manager
runuser -u postgres -- env -i PATH=/usr/bin:/bin \
  'ROUTEGATE_MIGRATOR_DATABASE_URL=postgres:///routegate?host=/var/run/postgresql&user=postgres' \
  /usr/local/bin/routegate-migrate --create-held-exchange-role routegate_agent_exchange \
  --held-exchange-manager-role routegate_runtime < exchange-password
runuser -u postgres -- env -i PATH=/usr/bin:/bin \
  'ROUTEGATE_MIGRATOR_DATABASE_URL=postgres:///routegate?host=/var/run/postgresql&user=postgres' \
  /usr/local/bin/routegate-migrate --create-held-coordinator-role routegate_held_coordinator \
  --held-coordinator-manager-role routegate_runtime < coordinator-password
```

The exchange login can read relevant columns across rows and append exchange
evidence directly. The Coordinator login belongs exclusively to the service
that validates operator signatures and independently signed traffic proof.
The SQL writers trust that service to verify the signatures. Provisioning
requires the protected schema from the matching release build.

The shipped Manager binary has a separate local command mode for the
Coordinator. Use it from a restricted operator service account with the
following environment variables supplied by deployment configuration.

| Variable | Value |
| --- | --- |
| `ROUTEGATE_HELD_COORDINATOR_DATABASE_URL` | Restricted Coordinator PostgreSQL connection |
| `ROUTEGATE_HELD_COORDINATOR_AUDIENCE` | Deployment UUID |
| `ROUTEGATE_HELD_COORDINATOR_DISPATCH_PUBLIC_KEY` | Ed25519 operator-approval public key, 64 hex characters |
| `ROUTEGATE_HELD_COORDINATOR_VERIFIER_PUBLIC_KEY` | Independent Ed25519 traffic-verification public key, 64 hex characters |

```sh
routegate-manager held-coordinator issue < signed-dispatch.json
routegate-manager held-coordinator approve-recovery < signed-recovery.json
routegate-manager held-coordinator confirm < signed-traffic-proof.json
```

Each invocation reads one bounded JSON object. Use `decision` for dispatch
and recovery, or `proof` for confirmation, plus a base64-encoded
`signature`. The signers retain their private keys and use the existing
domain-separated signed payloads. The command reuses the existing receipt
and replay checks. Issuance and recovery revalidate the signed actor's live
Manager session and permissions under the operation locks.

The disposable CI run invokes this command for issuance, recovery approval
and independent terminal confirmation. For a protected deployment,
`ROUTEGATE_HELD_EXCHANGE_DATABASE_URL` enables the Agent routes on Manager.
Use the restricted exchange login on the same PostgreSQL endpoint as the
ordinary runtime login. Manager requires external migrations, a loopback
HTTP listener and an HTTPS public URL. It verifies the exchange credentials
before starting the HTTP listener. Leave the variable unset for the default
deployment.

The TLS-terminating proxy must replace `X-Forwarded-Proto` with the incoming
scheme on its loopback connection, as the shipped nginx template does.
Manager advertises credential removal on the HTTPS heartbeat and requires
HTTPS for claims, results and recovery. An Agent with both
`experimental_runtime_mutation_fencing` and
`experimental_credential_removal` uses the configured HTTPS Manager URL
without following redirects. Recovery also requires the existing pinned
audience, approval public key and Agent generation.

The disposable acceptance uses the shipped Manager process behind an HTTPS
reverse proxy. Each scenario starts with a fresh PostgreSQL database owned by
an unprivileged migration login. The PostgreSQL administrator provisions
Manager, Coordinator and Agent exchange logins through the migrator. The
Manager login prepares and stages revocation. Coordinator signs nothing
itself and uses the independent proofs supplied by the test signers.

With the protected exchange configured, Manager also mounts the operator API
under `/api/v1/credential-revocations`. Every request requires HTTPS and an
active human super-admin session with `system:manage`, `configs:apply` and
`vpn_users:disable`.

| Request | Input and outcome |
| --- | --- |
| `GET /api/v1/credential-revocations/accounts/{id}/status` | Read the exact applied baseline for preparation, or the current operation and its stage. Confirmation requires a verified operation and its candidate still applied. |
| `POST /api/v1/credential-revocations` | Supply `accountId`, `serverId`, `baselineVersionId`, `baselineHash` and `sharedProcessRestartAcknowledged: true`. Manager prepares the operation and returns its ID. |
| `GET /api/v1/credential-revocations/{id}/preview` | Read the bound baseline, candidate and runtime hashes. |
| `POST /api/v1/credential-revocations/{id}/stage` | Supply the reviewed `candidateHash` and `confirmSharedProcessRestart: true`. Manager returns the unsigned, session-bound decision with its approval expiry. The same live session can retrieve it again before expiration. |
| `POST /api/v1/credential-revocations/{id}/cancel` | Cancel a prepared operation before issuance. |

In an enabled deployment, the account’s **Settings** page offers the same
workflow. The operator reviews the candidate and explicitly approves the
shared restart, then downloads the short-lived unsigned decision. The page
can resume a prepared operation after reload. It waits for the authoritative
status before displaying confirmed removal.

On the independent signing host, run the shipped local command under the
approval role. Use a deployment-pinned audience and traffic verifier public
key. Take the operation, account, server and candidate hash from the
independent review. The command requires a separate confirmation of the
shared restart and refuses an expired or mismatched draft.

```sh
umask 077
routegate-manager held-sign-dispatch --key /path/to/dispatch-approval.pem \
  --audience "$deployment_uuid" --verifier-public-key "$traffic_verifier_public_hex" \
  --operation "$reviewed_operation_id" --account "$reviewed_account_id" \
  --server "$reviewed_server_id" --candidate-hash "$reviewed_candidate_hash" \
  --confirm-shared-restart < unsigned-decision.json > signed-dispatch.json
```

The key file must be an Ed25519 PKCS#8 PEM file owned by the approval role
with owner-only permissions, such as mode `0600`. The command signs locally
and needs no database or network access. Submit the resulting file from the
separate Coordinator role using `held-coordinator issue`. Staging alone
creates no Agent job. CI exercises the handoff from Manager's HTTPS API
through the local signer to the restricted Coordinator command.

### Independent traffic verification

Before issuing the job, the independent verifier opens and holds a working
target VPN session and retains the target's existing client configuration.
After the Agent result arrives, the Coordinator exports its signed-proof
inputs. The export contains the exact report digest, target IDs, result
receipt time, expected continuity check and pinned verifier key hash.

```sh
umask 077
routegate-manager held-coordinator export-traffic-challenge "$operation_id" > traffic-challenge.json
```

Check that the held target session ended. After the receipt time, actually try
to reconnect to the same node using the cached target credential. Verify a
fresh connection for a remaining account, or verify that the listener is
healthy with no VLESS accounts when the challenge requires an empty listener.
Record the time of the last observation in RFC 3339. Keep the Manager and
verifier clocks synchronized. Coordinator needs the signed proof within two
minutes of that observation.

On the separate verifier host, sign only the observations you made. Supply
the deployment and target IDs from the verification plan and use the key that
was pinned at issuance. This command records manual observations. It does
not run client probes or treat the Agent's success report as traffic evidence.

```sh
umask 077
routegate-manager held-sign-traffic --key /path/to/traffic-verifier.pem \
  --audience "$deployment_uuid" --operation "$operation_id" \
  --account "$reviewed_account_id" --server "$reviewed_server_id" \
  --observed-at "$observed_at_rfc3339" \
  --old-session-terminated --cached-credential-rejected \
  --continuity "$observed_continuity" < traffic-challenge.json > signed-traffic-proof.json
```

Use `remaining_account_reconnected` or `empty_listener_verified` according to
the check actually completed. Send only the signed proof to Coordinator and
run `held-coordinator confirm < signed-traffic-proof.json` there. Keep the
verifier key and VPN credentials on the verifier host. Coordinator reloads
the exact result and commits the terminal state only after verification.

Production acceptance still requires deployment of the protected identities,
keys and HTTPS proxy, with validation of the full lifecycle in that topology.
The protected schema stays outside the numbered migration catalog.

## Historical integration checkpoint — 23 November 2026

Fresh installs now provision separate migration-owner and Manager runtime
logins, and installer/update/restore database round trips pass CI 3108 at
`815918cb`. Older deployment descriptions below are historical rationale;
legacy installations retain their original startup mode until explicit cutover.

The #695 issuance transaction (`0161fb3b`) is adapted in
`revocations/removal_dispatch_issue.go`, reusing canonical live-human
`lockRemovalDispatchActor` checks, signature verification and server-first
serialization. It creates one immutable receipt, exact held version/job and
counter increment atomically; retries read the same receipt. No production
route calls it, and canonical migration history remains 170.

Historical issuance SQL is held only in
`backend/internal/db/testdata/held_dispatch/issuance.{up,down}.sql`. The existing
opt-in disposable PostgreSQL role rehearsal exercises the writer with this
fixture, a real restricted runtime login and the canonical grant provisioner.
It covers forged signature, missing stage, runtime SQL/issuance denial,
rollback after the final write, concurrent issue, exact receipt readback,
revoked-human replay refusal, generic Agent poll denial and retained history.
The poll assertion uses the actual Agent token hash, correcting the old test's
server-ID argument. This is a source integration milestone, not deployment
support or a completed revocation operation.

Do not install the fixture SQL on an existing system. Activating a private
schema while serving with a legacy owner login correctly fails the startup
isolation guard. Production activation still requires supported credential
cutover, independently authenticated operator signing/coordinator isolation,
and the existing scoped claim/result and terminal transitions. Do not provide
owner credentials or a signing key to ordinary Manager to bypass these gates.

## Scoped Agent exchange integration

The #696–697 Manager exchange is adapted to the canonical issuance fixture.
`ClaimHeldRemoval` rechecks the Agent bearer after acquiring the existing
server-first lock, binds the original credential generation, requires fresh
negotiated capabilities and revalidates the original human session/permissions
through the same SQL gate as issuance. An immutable claim pins its first
expiry; retries cannot extend it. `AcceptHeldRemovalResult` requires a prior
claim and exact, bounded success evidence. Identical repeats are accepted;
conflicts are rejected. Late evidence remains recordable after delivery expires.
Neither call activates the config, changes account status or releases the node.

The adapted HTTP handlers mount only when explicitly supplied an isolated
transport. Production router and Agent Runner do not enable them yet. The
ordinary task DTO remains unchanged; the shared Manager removal request type
has one definition, exposed only in the authenticated Agent envelope. SQL for
claims/results stays in the existing opt-in `testdata/held_dispatch` fixture,
not production migrations. The independent Agent-side contract remains intact.

The PostgreSQL/HTTP fixture uses real Agent bearer format with **no human auth
context** on requests. It checks capability gating, another Agent, original
operator permission revocation, bounded request size, no-claim refusal,
non-extending redelivery, expired delivery, late/idempotent results, conflicting
evidence and reservation/history retention. Ordinary runtime login cannot read
the protected exchange. This is transport integration, not real VPN execution
or release acceptance; Agent deadline enforcement and terminal transitions
remain required before production mounting.

## Concrete current boundary

The standard `install.sh` PostgreSQL setup creates a login `routegate`,
makes it **database owner**, and supplies this same login in Manager's
`ROUTEGATE_DATABASE_URL`. `backend/internal/app/app.go::Start` calls
`db.Connect` and then `db.Migrate` on **the same pool**, before serving
requests; `backend/internal/db/migrator.go` executes migrations on that pool.
Thus, under this deployment profile, schema/table objects created by migration
are normally **owned by the Manager runtime's login**.

The reviewed historical #713 migration 176 (not yet ported) creates a private
`routegate_dispatch` schema and `held_removals` table and then executes
`REVOKE ALL ... FROM PUBLIC`. PostgreSQL object ownership is not removed by
`REVOKE FROM PUBLIC`. With the existing deployment role, this would leave
the normal Manager able to inspect/mutate its own supposedly privileged
dispatch schema. A read-only signed preflight using a supplied Ed25519 public
key does **not** fix this: production still needs an independent trusted
decision signer and an issuance role inaccessible to ordinary Manager code.

**Do not cherry-pick legacy 176 or rename it to 171 without actual role
separation and new CI tests.** A false isolation claim here could let a
compromised Manager bypass the separation between original human consent and
a privileged Agent task.

## Required design before enabling held jobs

1. Provision a dedicated **migration/object-owner role** and a distinct
   least-privileged **Manager runtime login**; a third, independently
   authenticated coordinator may hold narrowly scoped dispatch/receipt grants.
   The Manager runtime must not be an object owner, database superuser,
   `CREATEROLE` or member of the privileged roles.
2. Move startup migrations to a privileged, explicit **one-shot migration
   phase** (not the ordinary Manager pool). Specify atomic upgrades for
   already-installed systems, never silently rotate or break their live DB
   credentials. Role setup, backup, rollback and read-only inspection must be
   separately reviewed and tested in disposable CI/VPS fixtures.
3. Test PostgreSQL ownership/ACLs with a **real runtime connection**, not
   only the migration owner's connection. The runtime must be unable to
   `USAGE` or access `routegate_dispatch` tables, INSERT receipts, replay a
   signed permission, change held jobs into generic `pending` jobs, or
   discover the coordinator's private key. The signing key must not be
   derived from existing Manager secrets, user input, or the Manager database.
4. Protect even under crashes: a committed held receipt must be immutable,
   retried without re-issuing on ambiguous COMMIT outcomes, and invisible to
   `ClaimNextConfigTask`. An Agent can claim one narrowly scoped task only
   through a separately authenticated and bounded channel. The result must
   carry independently checked runtime evidence before any terminal
   account/subscription/UX update.
5. Preserve the established **161–170** reservation and non-executable
   confirmation semantics, maintain strict `super_admin` permissions, and
   reject downgrades that would destroy held history.

## CI guard

`backend/internal/db/credential_revocation_held_owner_boundary_integration_test.go`
checks whether `routegate_dispatch` exists. When absent (as expected for
current 170) it passes without creating issuance authority. If a future
migration creates it, the test **fails** when the ordinary Manager runtime
login owns the namespace or has schema `USAGE`. This guard is only a negative
release tripwire, **not** a substitute for runtime role separation or
end-to-end grant/denial tests.

## Deployment safety

This note changes **no live database, installer, role, credential or VPS**.
Until the independently provisioned privilege boundary is built and audited,
keep the signed decision checker as **dormant read-only preflight** and RG-140
as **NO-GO**. The earlier proven two-account Manager→Agent→Reality fixture
continues to demonstrate scoped local execution only, not authorized delivery.


## Manager startup fail-closed check

`backend/internal/db/held_dispatch_runtime_isolation.go` provides the
read-only `CheckHeldDispatchRuntimeIsolation` check, invoked from
`backend/internal/app/app.go::Start` immediately after migration and **before**
any account backfill, worker startup or HTTP serving. A current-schema 170
database has no `routegate_dispatch` namespace, so normal startup continues.
If that namespace exists but Manager's login owns it or has schema `USAGE`,
startup refuses to proceed with `ErrUnsafeHeldDispatchRuntimeRole`.
Catalog inspection errors are also fail-closed.

`TestCredentialRemovalStartupRefusesOwnerOnlyHeldDispatch` proves on
ephemeral PostgreSQL that `REVOKE ALL FROM PUBLIC` does not protect against
object-owner login, and that the guard rejects exactly this unsafe state.
It then drops the disposable schema and verifies that the guard allows
startup again. This **does not** provision the separately owned schema,
grant coordinator authority, execute an Agent job or change production roles.


## Disposable independent-login PostgreSQL ACL rehearsal

`TestCredentialRemovalHeldDispatchSeparateRolesRehearsal` runs only when
`ROUTEGATE_TEST_HELD_ROLE_REHEARSAL=1` **and** the supplied PostgreSQL database
is the disposable `routegate_ci` with a superuser CI connection. It creates
an ephemeral NOLOGIN schema owner and a distinct NOINHERIT/NOCREATEROLE
Manager runtime LOGIN with a random test-only password. The separate
`pgxpool` connects with that real runtime login, can read a granted public
`schema_migrations` table, but cannot read, insert or create inside
`routegate_dispatch`, or `SET ROLE` to the owner. A temporary owner-role
membership must immediately make the guard reject the runtime even if
NOINHERIT hides current schema privileges; revocation must restore isolation.
All disposable namespace and global test roles are explicitly dropped.

The startup boundary also rejects privileged roles (`SUPERUSER`,
`CREATEROLE`, `CREATEDB`, `BYPASSRLS`), protected-schema owner membership,
database ownership or CREATE privilege and effective SET ROLE escalation
(`session_user != current_user`) once the protected namespace exists.

This proves one **necessary ACL prerequisite** using real separate sessions,
not yet application-wide runtime grants, migration ownership transfer,
credential cutover or production coordinator isolation. **It changes
nothing on current installed VPS.**


## First opt-in one-shot migration plumbing (not deployed)

The new source-only `backend/cmd/routegate-migrate` tool requires both
`ROUTEGATE_MIGRATOR_DATABASE_URL` and `ROUTEGATE_DATABASE_URL`. They
must refer to the same host/port/database but different PostgreSQL login
identities. The tool connects to both accounts, rejects runtime membership
in the migration-owner role, rechecks the dispatch boundary, runs the existing
forward-only `db.Migrate` **as migrator**, and then uses the normal runtime
login to verify the complete migration catalog **read-only**. It does not
print database URLs or credentials, and is not packaged by the installer.

`ROUTEGATE_DATABASE_MIGRATION_MODE=external` is an explicit Manager
opt-in: startup **never calls db.Migrate** in this mode. It reads the exact
`schema_migrations` catalog, refusing absent, pending or unrecognized
migration filenames before HTTP serving. Default mode `startup` is unchanged
for all existing production installations and tests; the installer does not
set `external`.

This is *preparatory plumbing*, not a supported deployment or a credential
cutover. The role provisioner, ownership/DEFAULT PRIVILEGES, per-table
SELECT/INSERT/UPDATE/DELETE grants, secrets distribution, schema upgrades,
rollback/backup and coordinator service are still unimplemented. Never put
the privileged migrator URL into the Manager systemd environment. Prove the
new role model on an isolated database before changing a live deployment.


## Review hardening: pre-migration guard and privilege escalation tests

Manager now checks `CheckHeldDispatchRuntimeIsolation` **before and after**
its configured migration phase, so an already-created unsafe private schema
cannot receive additional DDL before refusing HTTP startup. The disposable
two-login rehearsal also grants and removes `CREATEDB` and database
`CREATE` on the normal runtime login, proving that both are rejected.
Partial CI schema setup is cleaned even if a multi-statement grant fails.
The source-only migrator treats context cancellation as failure, never as
successful completion.

## External-mode runtime owner check reused from historical Draft #647

The current schema 170 has no private held-dispatch schema. Checking only
`routegate_dispatch` would therefore allow a separate source-only migrator
to report success even if Manager still owns its database or public tables.
Canonical #812 now adapts the previously reviewed `CheckRuntimeOwnership`
preflight from [historical Draft #647](https://github.com/routegate/RouteGate/pull/647)
into the single `CheckExternalMigrationRuntimeRole` helper. Both explicit
Manager `external` mode and the source-only migrator call that same
SELECT-only gate. It refuses owner-capable membership (including
`NOINHERIT` / `SET ROLE`), elevated PostgreSQL role attributes, database or
public-schema `CREATE` grants, database/public-object ownership and active
role switching **even when the protected schema does not yet exist**.

The existing future-schema-specific held-dispatch guard remains in place;
ordinary `startup` mode and installed credentials are intentionally
unchanged. The previously tested but unmerged runtime DML-grant policy
([#639](https://github.com/routegate/RouteGate/pull/639) and
[#652](https://github.com/routegate/RouteGate/pull/652)) remains a separate
review source, not duplicated or silently incorporated in this change.
Neither this guard nor a green migration-readiness check provisions runtime
DML grants, validates a complete Manager deployment, authorizes held
dispatch, or permits a production role switch.

## Migration ledger search-path hardening (canonical #812)

Both the read-only external readiness check and the actual migration runner
now address the existing ledger as `public.schema_migrations` explicitly.
This covers CREATE, applied-version SELECT and INSERT; it does **not** rename
or rewrite any historical migration identity. The disposable PostgreSQL
`TestExternalMigrationRejectsShadowedLedgerLookup` also executes the real
migrator through a connection with a shadowing `pg_temp.schema_migrations`.
The corresponding CI result must be checked on the exact commit before release.

## Historical SQL role PR disposition (not yet integrated)

| Historical Draft | Review result for schema 170 | Disposition |
| --- | --- | --- |
| [#647](https://github.com/routegate/RouteGate/pull/647) | Owner-capable runtime refusal is adapted in `CheckExternalMigrationRuntimeRole` | Reuse complete for this guard; retain historical PR pending final audit |
| [#639](https://github.com/routegate/RouteGate/pull/639) | `ProvisionRuntimeRole` hard-codes a schema-175 table allowlist and refuses any other schema version | **Do not cherry-pick**; requires a separately reviewed schema-170 grant inventory and installer/credential design |
| [#652](https://github.com/routegate/RouteGate/pull/652) | `CheckRuntimeRequiredPrivileges` uses #639's schema-175 allowlist | **Not implemented** in canonical #812; a successful owner/readiness preflight is not proof that Manager can run with restricted grants |

These historical branches have diverged from the canonical migration history;
their original `000160_*` and later identities conflict with current-main's
forward-only migration numbering. Compare behavior and tests, not full branch
trees. Do not close, delete, merge, rebase or rewrite those branches as a
side effect of this documentation. Current role separation is still **NO-GO**
for live deployment, and executable held dispatch remains disabled.
