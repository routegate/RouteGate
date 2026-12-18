# RG-140 consolidation ledger — v0.2.0 (review-only)

**Canonical consolidation candidate:** `integration/rg140-v020-consolidated-20261116`.  
**Base:** `main` at `edad1229b87babba5fd9513e220e1291a5f934ff`.  
**Preserved source snapshot:** Draft [#789](https://github.com/routegate/RouteGate/pull/789) at `81c0c9a9c34bfcbac384444c67b9563d51ddeb5e`.  
**Alternative, not to merge blindly:** Draft [#811](https://github.com/routegate/RouteGate/pull/811) at `63f6ec7d5dba48568e81e4d6425927c6684ee31d`.  
**Issue/acceptance:** [#545](https://github.com/routegate/RouteGate/issues/545) for verified runtime revocation; [#509](https://github.com/routegate/RouteGate/issues/509) and [#538](https://github.com/routegate/RouteGate/issues/538) are related, not interchangeable.

**Status: NOT RELEASE-READY / NO-GO. No production deployments, schema writes or Agent credential removal.**

## Release review on 17 December 2026

This checkpoint supersedes earlier implementation inventories below. The
historical entries describe the commits at which they were recorded.

- The canonical migration is 000171_server_client_hostname. The runtime
  grant inventory and restricted role checks now exist. See the
  [runtime role review](rg140-schema170-runtime-role-review.md) for rollback
  behavior and the remaining deployment checks.
- For #545, backend/internal/app/app.go validates a separate exchange login
  when ROUTEGATE_HELD_EXCHANGE_DATABASE_URL is set. The HTTP router mounts
  both operator and Agent removal routes only with that exchange. Staging
  alone records intent. Verify the separate Coordinator, Agent execution,
  old session termination and unaffected user traffic before reporting
  revocation. TestCredentialRemovalManagerAgentReality exercises this path
  in isolation. A normal installation does not establish that it is enabled.
- For #509 and #538, record the client, platform and refresh outcome for
  both the affected and unchanged devices. Keep the historical 503 cause
  unresolved until contemporaneous evidence is available.
- For #715, the NL installation started at rc.3. Upgrades to rc.4 and rc.5
  used the local updater. The [panel rehearsal](https://github.com/routegate/RouteGate/actions/runs/50000238685)
  used a simulated release listing. See the 18 December checkpoint for
  the subsequent signed rehearsal. Verify a fresh external installation
  with real DNS, TLS and client traffic.
  Keep publication and independent review pending.


## Repository consolidation checkpoint — 17 December 2026

The original repository ID is 1224779806. The separately created fork has
no unique commits, tags, releases or workflow artifacts. The canonical
module rename and build metadata compatibility passed all three
[documentation](https://github.com/routegate/RouteGate/actions/runs/50141450023),
[Workspace](https://github.com/routegate/RouteGate/actions/runs/50141450003)
and [CI](https://github.com/routegate/RouteGate/actions/runs/50141450010) workflows
at commit `1357d12c`. The current main and historical tags still have older
download or signer identities; deleting the fork does not establish that
historical installations can upgrade. See the
[repository transfer and historical installation boundary](../architecture/verified-host-updates.md#repository-transfer-and-historical-installations).
All ten published Linux archives (five historical tags, each amd64 and
arm64) matched their published SHA-256 checksums. The six updater toolchain
files in both architectures of rc.1 and rc.2 also matched the corresponding
tag source byte-for-byte. The archived attestations name the former signer;
inspection of certificate and subject metadata is not a full cryptographic
attestation verification. Existing installer URL tests now cover all five
pinned tags and the existing toolchain transaction test rehearses exact
rollback from the canonical toolchain to each historical RC toolchain.

The RG-102 validation archives both report embedded commit
`731cc8e99f434ffcc240619d45707b5c61e8b09b`, whereas the tag resolves to
`f545ddd3ca615afb3db9b746ba000eedc4ca9ae2`. This is a historical provenance
discrepancy, not evidence by itself of tampering; that validation archive
must not be treated as an approved upgrade source. Historical GitHub release
descriptions also retain former-owner URLs outside the tracked documentation.
No historical release metadata or assets have been changed.

All three checks at `de3f98f` completed successfully:
[documentation](https://github.com/routegate/RouteGate/actions/runs/50147811812),
[CI](https://github.com/routegate/RouteGate/actions/runs/50147811802) and
[Workspace](https://github.com/routegate/RouteGate/actions/runs/50147811804).
The existing manual release workflow now has a second disposable Hybrid
baseline for the actual published RC.2 amd64 archive (pinned SHA-256 and
tag commit, validated by the historical manifest contract). The old installer
does not guarantee pre-APT checksum rejection or record the archive digest
in its state file; the current installer still tests both invariants. The
historical baseline lacks the new migrator binary and is not judged against
the new manifest's required entries. The signed rehearsal requires the
historical verifier to reject a candidate accepted by independently staged,
root-owned canonical tools, then uses those tools to invoke the same
verified transaction, exercises rollback, checks exact old updater recovery,
and verifies the installed canonical updater after successful retry.
[Manual run 37](https://github.com/routegate/RouteGate/actions/runs/50165016580)
built and signed the candidate and passed the ci-test signed Hybrid path.
RC.2 archive installation, interrupted-install recovery, administrator setup,
authenticated heartbeat and sing-box installation passed. The RC.2 path
stopped before applying VPN configuration: its historical client API returns
HTTP 200 before the configuration is applied, while the canonical contract
requires 409. This is a historical defect, not permission to weaken canonical
delivery. The revised isolated fixture observes the RC.2 response without
printing credentials, creates usable subscriptions after apply, and exercises
canonical unapplied-client refusal and invalid-target preservation after
migration. The pinned RC.2 nginx template also adds a duplicate Referrer-Policy
to subscription responses; the updater preserves existing nginx rather than
blindly replacing custom TLS configuration. The fixture accepts only the
specific old header pair when measuring historical payload continuity,
then requires the canonical single no-referrer header after upgrade. Any
remaining proxy difference is a distinct release blocker, not a passed gate.
[Manual run 38](https://github.com/routegate/RouteGate/actions/runs/50166900073)
built and signed the candidate, passed ci-test Hybrid and exercised real RC.2
rollback (including the database and persistent VLESS stream), followed by
canonical verified upgrade and verifier promotion. RC.2 acceptance failed at
the strict post-upgrade Referrer-Policy check: the historical duplicate
survived. The transaction now reconciles only the recognized legacy nginx
layout, preserves unrelated site directives, retains the original in its
backup, validates nginx before/after change, reloads it and restores the
original on rollback. Unknown layouts fail closed. The existing interrupted
Hybrid transaction fixture tests exact nginx rollback, convergence and
repeated application, and the real Hybrid rehearsal checks the nginx hash on
rollback and the strict single policy immediately after upgrade. Local
function-level rehearsal using the pinned historical HTTP/TLS template and
stubbed service commands passed; real nginx/systemd acceptance is pending.
Publication remains tag-push-only; a manual rehearsal must not create or move
a release or tag.

[Manual run 39](https://github.com/routegate/RouteGate/actions/runs/50169361966)
on `e52e4585ad117e8c11e414d5f9546f645c9f8119` passed both signed
Hybrid paths, including strict post-update subscription headers on RC.2,
exact nginx rollback, and uninterrupted established Reality traffic. The
[ordinary CI](https://github.com/routegate/RouteGate/actions/runs/50169061702)
passed all seven jobs after a retry of the isolated runner port-conflict
failure. [Documentation](https://github.com/routegate/RouteGate/actions/runs/50169061693)
and [Workspace Integration](https://github.com/routegate/RouteGate/actions/runs/50169061546)
passed. These prove the signed **host** transaction; the full Manager-panel
discovery/stage/confirmation/dispatch/restart path remains a separate gate.

Reviewing that path exposed a specific divergence from the Agent worker:
the Manager-facing dispatcher flattened reserved rollback-incomplete exit
75 and signal termination into ordinary `ERR`. It now propagates explicit
bounded `UNK` and keeps the existing stage pin, reusing Manager's existing
unknown-outcome handling. Ordinary rejection and success remain unchanged.
The existing Python dispatcher tests are now invoked by Installer CI; the Go
response parser regression covers normal, unknown and malformed responses.
Local Python regression passed; Go compiler validation is pending in CI.
This checkpoint does not yet assert real Manager-panel acceptance.

[CI](https://github.com/routegate/RouteGate/actions/runs/50250278291),
[Workspace](https://github.com/routegate/RouteGate/actions/runs/50250278084)
and [Documentation](https://github.com/routegate/RouteGate/actions/runs/50250277696)
passed on `1763b85c134e7fa9aadc52fe87bfa587fada8f9e`.
The next manual release rehearsal replaces only the synthetic ci-test
baseline with a comparable, **unpublished and unsigned** test RC
(`v0.2.0-rc.999`). A test-only transport is copied into that baseline
after the real candidate has been built, signed and uploaded; the fixed
discovery and asset URLs map to a runner-local HTTP fixture serving the
exact candidate bytes. No production verifier, repository identity,
signer policy, dispatch socket, UI request or update transaction is mocked.
The historical RC.2 signed scenario remains unchanged. The synthetic
scenario first rehearses root rollback as before, then uses a real browser
on the installed Settings UI to discover, stage, cancel confirmation once,
confirm exactly once and check the reconnected version. It reads the
persisted job chain and waits for the root transaction's lock and stage
pin to be released, then rechecks the exact build/schema, subscriptions
and real VPN stream. A lost Manager response may remain explicitly unknown;
the test does not turn that record into a success. Local fixture and syntax
tests are not equivalent to actual runner acceptance; the new signed
manual rehearsal is pending.

## Signed panel acceptance checkpoint — 18 December 2026

At `3cbc78a2372a3ace761613b66fb8182001bae4ba`,
[CI](https://github.com/routegate/RouteGate/actions/runs/50276162169),
[Workspace](https://github.com/routegate/RouteGate/actions/runs/50276162378),
[Documentation](https://github.com/routegate/RouteGate/actions/runs/50276162374)
and the [signed manual release rehearsal](https://github.com/routegate/RouteGate/actions/runs/50276391342)
all passed. The isolated synthetic comparable RC baseline used a runner-local
release transport, real signed candidate artifacts and the installed browser
UI. After the rollback rehearsal, the browser confirmed exactly one Apply;
the Manager restarted and the exact target build, commit and schema were
observed. The persisted terminal apply record remained
`apply_outcome_unknown` because the response was lost. The root lock and
pin were released, the established VLESS stream survived and both
subscriptions remained usable across restart and IP change. This is
observed continuity, not a durable successful-transaction receipt. The
separate published RC.2 baseline also passed.

The follow-up admission change uses the existing stage pin and stage
admission lock to reject a different candidate while an earlier pin remains,
before any new apply job or dispatch. Missing or empty safe pin state allows
normal admission; unsafe state fails closed. No new updater, database
schema or retry path is introduced. At
`8079663450ad379897410764b425bbd0c9f6d363`,
[CI](https://github.com/routegate/RouteGate/actions/runs/50280450308),
[Workspace](https://github.com/routegate/RouteGate/actions/runs/50280450330),
[Documentation](https://github.com/routegate/RouteGate/actions/runs/50280450256)
and [signed rehearsal #41](https://github.com/routegate/RouteGate/actions/runs/50284129987)
passed; the publication step was skipped. The browser terminal apply record
again remained outcome unknown (lost response, not replayed).

The exact-head [Backend tests](https://github.com/routegate/RouteGate/actions/runs/50280450308/job/155085118485)
ran (not skipped) all four Manager/Agent Reality scenarios: normal delivery,
result loss before and after commit, and restart failure. The logs confirm
old streams were severed and the unaffected account retained access. The
independent signer/Coordinator/exchange, rejection of unverified traffic
proof, terminal rollback, concurrent confirmation and exact replay were
exercised in disposable CI. This does not activate the protected exchange on
ordinary installations. The follow-up test-only change reuses the installed
Hybrid rehearsal to require absent operator and Agent removal routes (HTTP
404 on the Manager loopback listener) and a fresh Agent heartbeat without
the credential-removal capability, before and after canonical upgrade.
It does not alter installer defaults or provision any new permission.
The added Python regression passed locally; full runner validation is pending.

External acceptance for #545 (independent exchange/Coordinator/Agent
revocation with existing-session and unaffected-account evidence), #715
(clean external VPS, public DNS/TLS/ACME, reboot and independent client
traffic), #509/#538 device-refresh evidence and repository branch/tag
protection verification remain open. No release, tag rewrite, main change,
host deployment or fork deletion is authorized by this checkpoint. Current
main and historical published artifacts retain the former repository
identity, so fork deletion remains on hold. The isolated rehearsal does
not substitute for external acceptance; status remains NO-GO.

## Rollback consolidation checkpoint — 2 December 2026

The generated bootstrap and real Reality traffic checks passed in [CI 3169](https://github.com/routegate/RouteGate/actions/runs/46859928375) on `63a0247f`. That run also verified schema 170 → 155 and snapshot recovery. The November audit below records the earlier state.

| Historical changes | Coverage in #812 |
| --- | --- |
| #651, #654, #655 | Shared Management and Hybrid rollback withholds service startup after database recovery, required file restoration or systemd reload fails. The Manager publication scripts and the full deploy script propagate the result of their database rollback. |
| #656, #657 | The common migration-mode guard checks the installed and backup environment before database rollback. Matching modes permit restoration of a changed unit. The historical byte-for-byte environment and unit guard is broader than this check. |
| #658 | The restored Workspace leg exercises the shared database restore with a restricted Manager login after restoring its grants. |

The four shell suites covering shared rollback and Manager publication passed locally with service and database stubs after `b727b27e`. The Manager update suite also passed with the mode-change regression on `ca1226bf`. GitHub Actions had no run for `ca1226bf` at this checkpoint. Full service rollback with real systemd and PostgreSQL remains open.

The PRs form a dependency chain. #642 feeds #643, #648 feeds #649, and #653 feeds #654. Review downstream changes before retiring those branches.

## PostgreSQL credential conversion review — 3 December 2026

| Historical source | Consolidated status |
| --- | --- |
| #687 | Reuses the isolated session rehearsal. Committed `NOLOGIN` rejects a new connection but leaves an existing session alive. The fixture drains only the old role's sessions and verifies the control login stays connected. |
| #688 | Reuses the SELECT-only check for incoming memberships, including indirect membership. The check validates the pinned role OID and name. |
| #689 and #692 | Reuses the SELECT-only check for prepared transactions, including alternate owners in the target database and the old role in other databases. Both the role and database identity are pinned. |
| #677–#680 | The startup latch and durable publication are consolidated below. Coordinating interrupted host conversion and fencing older binaries remain open. |

The CI rehearsal uses a separate disposable PostgreSQL 16 container with prepared transactions enabled. The checks have no installer or Manager startup caller and make no changes to schema 170. Before enabling a legacy conversion, admission, session drain and catalog checks must be serialized under one host operation. Commit the login restriction before draining sessions, and preserve recovery state across process loss.

## Startup and rollback during credential conversion — 3 December 2026

Manager now checks the historical `/var/lib/routegate-credential-mode` path before opening PostgreSQL. A pending entry, a partial or unreadable directory, and invalid file types withhold startup. An absent directory keeps the normal startup path. A traversable directory containing a regular pin and no pending entry can reach database admission in external migration mode.

Ordinary administrative update, down-migration and restore paths refuse to proceed when the conversion directory exists. This includes a pin-only directory because the consolidated updater does not verify the historical pin. CI runs the actual Manager as an unprivileged user in a disposable chroot and checks that refused states stop before database initialization. The shell rollback fixtures exercise pending, partial, pin-only and symbolic-link states without reaching systemd or PostgreSQL.

This adapts the startup gate from #677 and the pending-state refusal from #664. The new publisher section records publication support. Recovery after an interrupted conversion and protection for older Manager binaries still require integration. The host latch is a startup observation; production conversion still needs the database session and authority controls above.

## Durable credential conversion intent — 3 December 2026

The first-publication primitive from #661 and #678–#680 persists `conversion.pending` before publishing `restore.pin`. It retains the state after success, a crash or any uncertain publication. A second writer cannot overwrite or adopt the first writer's state. The publisher checks the approved native Manager executable and the service account before writing, then rechecks the account after intent becomes durable.

CI exercises the historical durability and process-exclusion tests against the consolidated Manager. It also tests interruption just after syncing the pending directory, and checks the published state against the consolidated rollback entry points. Both Manager publication scripts leave services stopped when conversion state appears during an interrupted update.

The publisher is a library for a future conversion workflow. It has no installer entry point. The corresponding workflow must hold the host lock and finish database admission, session drain and verification before any recovery procedure clears pending state.

## Interrupted credential conversion recovery checks — 3 December 2026

Recovery has two read-only checks. The pending-state reader uses the same exact
pin format as the writer. It requires a root-owned directory with mode 0700 or
0711 containing only an empty private pending marker and a root-owned
single-link pin with mode 0600. It rejects incomplete publication, symlinks,
unsafe permissions and unexpected entries without changing the latch. Valid pin
syntax alone does not establish that the installed files or effective unit
match the stored digests.

The PostgreSQL check reuses the existing membership and prepared-transaction
checks in a read-only transaction. It requires a dedicated idle connection to
the pinned database with cluster-wide session visibility. It verifies the old
role by name and OID, committed NOLOGIN and zero remaining sessions for its OID
across databases. The disposable rehearsal keeps an old session open in a
second database and verifies that a prepared transaction owned by an alternate
login in the target database still blocks recovery.

| Condition before releasing the latch | Required evidence |
| --- | --- |
| Host exclusion | Hold the shared host lock, keep services stopped and exclude older Manager binaries that do not check the latch. |
| Interrupted publication | Verify the pending record and revalidate the installed executable, protected environment and effective systemd unit against the pin. |
| Old PostgreSQL identity | Independently identify the intended cluster, database and old role. Commit NOLOGIN, drain sessions, check incoming memberships and prepared transactions, and exclude concurrent administrative changes. OIDs alone do not identify a cluster. |
| External Manager admission | Use the shared read-only runtime check from Manager and `routegate-migrate --check-runtime` to verify the intended restricted runtime login, its grants and the exact migration journal. This establishes database admission before service readiness. |
| Final startup state | The chroot rehearsal confirms 0700 withholds access, 0711 with an intact marker still blocks startup, and 0711 with only a 0600 pin permits external-mode database admission. The reader accepts both pending layouts so recovery can recheck after interruption. |

These checks have no recovery command or installer caller. They neither clear
the pending marker nor alter the marker directory or PostgreSQL roles. Ordinary
rollback still withholds recovery whenever the conversion directory exists.

## Installed Manager and loaded unit verification — 3 December 2026

The pending-state check reuses the publisher's exact pin format and SHA-256
implementation. It hashes the three installed files through protected
directory descriptors. It refuses symlinks, multi-link files, unsafe ownership
and writable ancestors, and requires mode 0600 for the environment file.
Diagnostics disclose the file or property that failed, without pin contents or
credentials.

The loaded systemd unit must use the expected fragment, environment file,
service account, working directory and executable command. A loaded drop-in,
a unit that needs daemon reload or a service that is not stopped prevents
verification. CI compares properties from the real systemd manager and
exercises an actual drop-in on a disposable unit, under the shared host-lock
helper. The fixture never starts that unit. The property check verifies the
listed effective settings and is not a byte comparison of systemd's internal
state.

The pending-installation check is read-only and requires the caller to retain
the shared host lock. The existing restore path still refuses every conversion
state. Releasing the marker requires a recovery coordinator that keeps host
exclusion while verifying the pending record and both PostgreSQL identities.

## PostgreSQL target identity during credential recovery — 3 December 2026

The database verification takes an independently trusted PostgreSQL system
identifier, the database name and OID, and the old and replacement role
identities. It verifies the old-role fence from a distinct administrative
connection on the pinned primary. It then observes a random transaction-scoped
advisory lock owned by the replacement backend in the pinned database and
checks that backend's PostgreSQL login. Database and role names, OIDs and
connection URLs alone cannot establish that the two connections reach the
same server instance.

The replacement connection stays in a read-only transaction through the same
runtime admission checks that Manager and `routegate-migrate --check-runtime`
use. The probe lock is released on success and refusal. CI provisions a
restricted runtime login and compares two disposable PostgreSQL clusters with
identical database and runtime role names. It also covers an incorrect
database, an incorrect role OID and a missing runtime grant on the correct
primary.

The PostgreSQL capture and verification share one catalog query. The recovery
coordinator must capture the target on its independently trusted primary,
check the intended database name and publish the record before changing old
login admission. During recovery it must hold the shared host lock and
exclude concurrent changes to administrative authority, routing and installed
files.

Version 2 of `restore.pin` binds the captured system identifier, database
name and OID, and old and runtime role names and OIDs to the Manager file
digests in one publication. It stores no connection credentials. PostgreSQL
names use hexadecimal UTF-8 so quoted names do not create extra record lines.
The writer and reader reject version 1 for pending recovery because it lacks
target identity. The host check returns the target from the same record whose
file digests it verified.

A process-exit rehearsal reopens the pin after the final directory sync and
recovers the original identity with `conversion.pending` intact. PostgreSQL
tests capture the identities before NOLOGIN, verify after the fence, and reject
an old role recreated under the same name.

## Explicit credential recovery completion — 3 December 2026

The recovery operation validates the shared host lock descriptor, verifies
the stopped Manager against the pin and checks PostgreSQL via the installed
migrator. The read-only migrator mode uses the pinned target on stdin and the
runtime connection from the verified Manager environment file. It requires
the installer's single-line quoted environment format with explicit external
mode. The independent administrative connection is provided by the caller.

Completion removes the marker and syncs the directory while its mode is
0700, which still blocks unprivileged Manager startup. Only after that write
is durable does it grant traversal with mode 0711. A pin-only directory that
remains closed after interruption can be rechecked and completed. The
completed layout can also be rechecked while the service remains stopped.

CI exercises the operation with the compiled migrator and two disposable
PostgreSQL clusters. The test checks lock contention, rejection of the wrong
cluster, interruption after marker removal, a failed final sync followed by
re-closing the directory, and a repeat from the still-closed directory. The systemd and process observations in this combined fixture are
substituted with the known stopped-service state. Separate CI tests cover both
using a real Manager and systemd.

The release includes the explicit root-only command
`routegate-credential-recovery`. The installer places it in
`/usr/local/sbin` when it is present in the verified release bundle. Older
bundles remain installable. The command reads the independent administrative
PostgreSQL URL from standard input and acquires the canonical host lock itself.
From a root shell, redirect a protected file containing the single administrative
URL into the command.

```bash
routegate-credential-recovery < /root/routegate-recovery-admin-url
```

The caller must keep older Manager binaries excluded and serialize database
administrative changes. A successful command leaves Manager stopped for the
operator to start and verify.

## Manager readiness after credential recovery — 3 December 2026

The clean-host CI job reuses the disposable PostgreSQL installation and the
installer-generated Manager environment. It installs the verified release
bundle's Manager, migrator, migration catalog and canonical systemd unit onto
the runner. Only fixture loopback ports are remapped.

The real unit must log a latch refusal with conversion pending. The explicit
recovery command is installed from the archive before the test. It must
refuse while the host lock is held and while the old database role can log
in. After disabling that login, the command acquires the host lock and
completes recovery. systemd starts and restarts the bundled Manager, which
must answer its HTTP health endpoint as the unprivileged service account
while PostgreSQL sees the restricted runtime role in use. The old role must
remain NOLOGIN.

This is an isolated acceptance test for manual recovery from a pinned state.
The regular installer and updater have no new automatic conversion step.

## Credential recovery command in platform updates — 3 December 2026

The role-aware updater installs the recovery command from the verified
bundle on Management and Hybrid nodes. Manager tooling shares the same
snapshot and restore code: the backup records which executables existed
before the update. Rollback restores the previous bytes of an existing
command or removes the new command if the old installation lacked it. A
legacy candidate bundle without the command removes the active copy. VPN
nodes leave this Manager command outside their update scope.

An existing updater applies a bundle before promoting its replacement
scripts. The first update from a toolchain that predates this change promotes
the new updater. Reapplying the same verified bundle with the promoted
updater delivers the command. The compatibility test runs the updater from
`69e6796c` for the first apply and its installed replacement for the second.
When both applies start in the same second, the newer updater gives the
second backup a numeric suffix and preserves the first snapshot.

The updater checks the optional file during bundle verification, and checks
the Manager tool backup before restoring PostgreSQL. New tool files are
staged beside their destination and published by rename. CI covers both
previous states on Management and Hybrid and confirms the command is
untouched on VPN nodes. The published-release SIGTERM rehearsal also checks
that a real Hybrid rollback removes the candidate command while restoring
the previous Manager, Agent and PostgreSQL schema.

## Host lock consolidation — 3 December 2026

The install, update, recovery, Manager publication, production-like rollback cycle, and Agent repair entry points now serialize on `/run/lock/routegate-update.lock`. Installer and recovery keep their existing operation locks for compatibility with older tools and take them after the shared lock. The rollback cycle keeps its outer workflow lock and holds the shared lock across both deploys and all validations. Nested deploy and down-migration commands use the same inherited descriptor and reject a missing or mismatched descriptor.

The lock tests use real `flock` and disposable paths. They check contention before host mutation, compatibility with the legacy locks, inherited lifetime after parent exit, the nested database boundary and both success and failure boundaries of the rollback cycle. This covers the compatible locking changes from #665–#668 and #674–#675. The conversion pin and remaining maintenance entry points still require their own review.

## Production-like maintenance lock coverage — 3 December 2026

The direct service operations now acquire the shared host lock before checking or changing the host: Manager-only start, sing-box/WireGuard/Hysteria2/MTProto restarts and MTProto port reconciliation. They retain it through readiness checks and config recovery. Control-plane restart and certificate renewal delegate to the installed recovery tool and use its lock. Read-only validation can still run inside an update or rollback cycle.

The frontend and bootstrap publication workflows also take the shared host lock after their existing workflow lock because they write into the same web root used by platform updates. The isolated tests exercise contention for all six direct mutating operations and verify that a Manager start and its readiness probe both hold the lock. This covers #676 in the consolidated tree.

## Release rollback acceptance — 3 December 2026

[CI 3176](https://github.com/routegate/RouteGate/actions/runs/47037205264), [Workspace 1171](https://github.com/routegate/RouteGate/actions/runs/47037205306) and [Documentation 305](https://github.com/routegate/RouteGate/actions/runs/47037205229) passed on `0397d54e`. The published-schema rehearsal upgraded 104 → 155 → 170 and downgraded to 155. Management and Hybrid held services stopped after a failed PostgreSQL restore. On successful restore, systemd ran the published v0.2.0-rc.2 Manager and Agent, Manager passed HTTP readiness and the restored database recorded the Agent heartbeat. Candidate processes in these rollback fixtures were stand-ins.

The three publication and deploy scripts share the down-migration inventory and execution sequence. The common helper checks the complete range before applying any down file, verifies the backup schema afterward, and then lets the callers restore the snapshot through the existing transaction and migration-mode policy. The published-schema rehearsal uses the same helper and checks that a missing down file leaves the newest schema in place.

Remaining release acceptance includes an update from the published services to actual candidate binaries, interruption and traffic continuity during Hybrid updates, and clean-host DNS/TLS acceptance. The protected revocation path still requires controlled provisioning of separate signer/coordinator authority and an authorized production transport. Historical branches remain sources for the dependency and semantic duplicate review.

## Installer archive identity — 4 December 2026

The candidate restores the early archive gate from the #719/#791 review
line. The installer verifies the checksum and the bundle contract before
writing installation ownership state or installing packages. Credentials are
durably recorded using system entropy before the installer publishes the
resolved version and checksum together in its private state file. A resume
must match both fields before package or service
changes. An older interrupted state missing either field requires manual
review. Completed installations retain their separate idempotency path.

The isolated test uses actual tar archives and checksum files. It checks
rejection of a corrupt archive, a different valid archive with the same
version, and a state without a checksum. It also checks that the original
archive resumes with the same recorded state. This closes the archive gate
regression while public DNS/ACME, external client and reboot acceptance
remain independently tracked in #715.

## Native Hybrid installation and recovery CI — 4 December 2026

Reuses the clean-host rehearsal from `3fd270ba` and consumes the verified
amd64 artifact already built by CI. A separate Ubuntu 24.04 runner invokes
the packaged installer, rejects a bad checksum before APT or service
changes, and resumes the same archive after a one-time test certificate
issuance failure. The test activates the administrator through nginx HTTPS,
restarts the installed systemd services and waits for PostgreSQL to record
a fresh authenticated heartbeat from the same Agent. It also re-runs the
completed installer and checks state and credentials remain identical.
The certificate authority is local to the runner. Public DNS, Let's Encrypt,
an external VPN client and reboot remain part of #715 acceptance.

The native job also reuses the registered-Agent data-plane rehearsal. It runs
sing-box on the installed Hybrid, checks Hiddify and v2rayNG subscription
delivery through the installed nginx, and confirms rejected configuration and
a runtime restart preserve the applied connection and real client traffic.

## Hybrid update and interruption acceptance — 4 December 2026

The published-schema Backend CI test now starts the actual candidate Manager
and Agent built from source, checks their running executables, and verifies a
fresh heartbeat. Its systemd fixture restores the published v0.2.0-rc.2
pair and database after TERM. A separate loopback SOCKS stream stays open
through that cycle.

The updater toolchain test sends TERM during the Hybrid health check, after
both candidate binaries are installed. It runs the real update transaction
with disposable service and database stubs, requires exit 143, checks
database restore was called and the baseline files returned, and retries the
same bundle successfully.

External acceptance in #715 still needs public DNS and ACME, a real reboot,
and a real client using an existing subscription across an update and rollback
on an isolated host. The Backend fixture uses dedicated systemd units and a
separate loopback proxy. The native Hybrid install test exercises real Reality
traffic on the fresh installation.

## Hybrid update and rollback evidence — 15 December 2026

- [RouteGate CI 3243](https://github.com/routegate/RouteGate/actions/runs/49595682326)
  exercised the published `v0.2.0-rc.2` services on schema `000155`, actual
  candidate Manager and Agent on `000170`, and TERM rollback to `000155`.
  It checked the restored release binaries, Manager HTTP readiness, Agent
  heartbeat, PostgreSQL account data, and a separate loopback SOCKS stream.
- [RouteGate Release 28](https://github.com/routegate/RouteGate/actions/runs/49596133505)
  applied the signed `v0.2.0` artifact through the installed updater on an
  isolated Hybrid. It verified the installed schema, both existing device
  subscriptions and real VLESS/Reality traffic. The manual run skipped
  release publication.
- [RouteGate CI 3244](https://github.com/routegate/RouteGate/actions/runs/49601346768/job/152747329738)
  forced an Agent startup failure on schema `000170`, proved restoration of
  PostgreSQL data and services, checked the original subscriptions and real
  traffic, and then reapplied the candidate successfully.

The native Hybrid rehearsal also keeps a single VLESS connection open
across the failed update, rollback, and successful retry. External
[acceptance #715](https://github.com/routegate/RouteGate/issues/715) still
requires a clean public VPS, public DNS and ACME, reboot and external
client validation.

## Completion audit — 19 November 2026

This section supersedes older status/count/next-step notes below; those notes
remain provenance, not a queue of new architecture work. Baseline inspected:
`a31fdd3a2f8ecf0a354cc018f8676ee19a1ef354` (107 commits, 251 changed files,
79 non-test Go files). All six ordinary CI jobs except Manager-to-Reality
passed in run `44399731535`; Workspace `44399731980` and Docs `44399731585`
also passed. The failing bootstrap reached `config_apply/witness_unavailable`.

### First blocker: accidental recovery opt-in after legacy installation

The missing running witness is the immediate rejection, **not the root reason
an ordinary new node entered experimental recovery**. After mandatory shared
admission was added to legacy tasks, successful `vpn_core_install` left an
idle directory containing `runtime.lock`. `prepareRuntimeMutationHeartbeat`
used directory existence to advertise `runtimeMutationFencingV1`; Manager
persisted that capability, and the next ordinary first apply required an
already running sing-box. Default bootstrap does not set the experimental flag.

The narrow fix reuses `RuntimeMutationIdleForPlatformUpdate` in heartbeat
capability selection. A completed shared lease is not enrollment. Explicit
opt-in, prior Manager acknowledgement, unresolved markers, unknown files,
unsafe state and lock contention retain conservative negotiation. Actual
dispatch still acquires the same durable lease. No witness validation, Manager
sticky policy, lock, journal, dispatcher or offline enrollment code is bypassed
or replaced. Already stuck nodes are **not** automatically unlocked/reset.

The new HTTP-heartbeat regression reproduces install completion -> capability
exchange -> first-apply admission; it fails with the old predicate and passes
with the fix. Negative cases cover retained/held install intent, unknown state,
explicit opt-in and a Manager that already persisted fencing. Existing missing,
corrupt and untrusted witness tests remain unchanged. Real E2E must separately
confirm the complete bootstrap; callback admission alone is not VPN traffic.

### Existing work and remaining transfers

| Area / source | Verified state and disposition |
| --- | --- |
| #789 snapshot | Preserved as the consolidation's initial identical tree; experimental source ancestry was already excluded by that one-parent snapshot. Later scope cuts are documented below. |
| Canonical SQL | One ordinal each at 160–170; 160 is unchanged. Source comparison confirms legacy #713 160 -> current 161 and 173 -> 168 have identical executable SQL. 174 -> 169 and 175 -> 170 are adapted with current human super-admin authority. No 175/176 collision was imported. |
| #647 | External runtime owner/membership refusal is already adapted in the shared `CheckExternalMigrationRuntimeRole`; do not port a second guard. |
| #639 / #652 | New-role issuer and required-grant check are adapted to one operation-level canonical-170 policy. External Manager startup and the dedicated migrator now check missing grants. See `rg140-schema170-runtime-role-review.md`; installer/update/restore credential cutover is still pending. |
| #713 / #703 | Held dispatch/transport, terminal evidence/commit, retirement and failed-result handling remain reuse sources. Current production router and Runner do not mount credential removal. The current two-user Reality contract test proves local effect, not that complete product path. |
| #811 | Session-authorized preparation was selectively ported. Alternative 161–165 schema and dispatch identity path must not be merged wholesale. |
| Shared admission | Agent and detached update worker now both call `BeginRuntimeMutation`; the earlier ownership review's claim that the worker takes no lock is stale. Real worker/Agent restart and mixed-version compatibility remain acceptance gaps. |
| Duplicates | Hash scan found no byte-identical non-test Go files involving this PR. The two trust-boundary validators are intentional. This is not a claim of an exhaustive semantic duplicate audit. |

### Finite completion gates (no new parallel subsystems)

1. **Bootstrap regression:** land the narrow capability fix and obtain green
   generated-command -> Agent -> first apply -> real Reality E2E. Never clear
   old ambiguous intents to manufacture success.
2. **Canonical dispatch prerequisites:** adapt #639/#652 role/grant wiring to
   schema 170 using the existing external migrator and guard. Verify installer,
   update and restore ownership boundaries in disposable environments before
   adapting #713 protected dispatch tables; no legacy migration cherry-pick.
3. **Complete the existing revocation path:** adapt #713/#703 held issuance,
   authenticated claim/result, independent terminal evidence, atomic terminal
   state and retired-credential fence; connect one human-authorized production
   entry point and one Agent path. Acceptance is the issue #545 two-account
   test through those actual entry points, including truthful subscription/UI
   state. Do not build a parallel dispatcher or infer success from HTTP 200.
4. **Failure and upgrade acceptance:** retain/reconcile exact outcomes across
   lost ACK, process restart and failed apply using existing receipts and locks;
   test detached worker lifetime and old/new Agent compatibility. Missing
   evidence stays blocked; no general automatic unlock.
5. **Release verification:** final exact-head full CI, canonical 160 -> final
   schema upgrade/history preservation, targeted semantic duplicate review,
   two-user live-session revocation and unrelated Hybrid/account preservation;
   reconcile separately scoped installer/site/release sources before v0.2.0
   acceptance. Green ordinary traffic alone cannot close #545.
6. **Git retirement proposal:** record each source's transferred paths, unique
   remainder and dependent PR bases, then request separate approval for closing
   PRs/deleting refs/history cleanup. #639/#647/#652/#713/#789/#811 are still
   open Drafts. The RG-140 search returned 100 results (capped, not a total);
   the clone has 646 remote-ref entries across the whole project. Neither count
   is a deletion list. No source branch is approved for deletion by this audit.

Offline genesis activation is not needed to fix gate 1. New protocols,
per-device VPN identities and a generalized recovery architecture are outside
this completion scope. Gates 2–4 remain real engineering/integration work;
this audit does not recast them as already completed or as documentation-only.

## What has actually been consolidated

1. On the consolidation branch, the first commit `de84758c0419df76c59932b48a68edcb3cecde37` has **one parent, current `main`**, and uses the *identical Git tree SHA* `2301ba6c136c2c05d2de16fce16350ba38701b70` from #789. Thus its code is initially identical to the already-tested large integration preview, but its **461 experimental commits are not ancestors** of this new branch.
2. Next, ported **only** the new *unmounted session-authorized preparation adapter* from the #811 lineage, with its unit and PostgreSQL integration tests. This supplies authenticated human super-admin + explicit shared-process-impact acknowledgement instead of trusting a caller-supplied audit actor. It adds **no SQL migration, API endpoint, Agent task or job**.

This is **history consolidation and the first narrow reconciliation**, not the completion of the end-to-end revocation workflow. The inherited #789 snapshot includes Hybrid/Grafana and website/release changes, which must be scoped/split on review **before merging**; it must not be treated as a small RG-140-only PR.

## Canonical migration numbering decision — provisional

| Ordinal | Consolidation candidate (preserved from #789) |
| --- | --- |
| 161 | `000161_credential_revocation_preparations` |
| 162 | `000162_runtime_recovery_reservations` |
| 163 | `000163_runtime_recovery_challenge_ledger` |
| 164 | `000164_runtime_recovery_attempt_ledger` |
| 165 | `000165_runtime_recovery_observation_nonce` |
| 166 | `000166_runtime_pre_dispatch_checkpoint` |
| 167 | `000167_runtime_recovery_enrollment_preparation` |

The alternate #811 branch implements **different SQL at 161** and assigns **unrelated operations to 162–165**. These two histories are **not** safe to merge, concatenate, rename or cherry-pick. Any reviewed additional durable object must be integrated as a separate migration **168+**, subject to verifying existing production and test database schema state and upgrade safety. Never assume unmerged migration numbers were executed on production.

## Deduplication decisions

| Source | Current decision | Reason |
| --- | --- | --- |
| #789 / #784 / #783 | Keep as immutable reference until final review | Existing recovery, Agent, journal, Manager evidence, tests and 161–167 schema |
| #737 | Keep pending differential review | Disposable two-user VLESS/Reality test and later Agent hardening may not be identical |
| #713 | Keep pending differential review | Earlier distinct recovery history; unverified unique hardening |
| #811 (and #806/#808/#809/#810) | Do **not** merge full stack | Alternative SQL and unmounted duplicate/parallel dispatch model |
| #811 authorized preparation + tests | **Ported** | Isolated, no schema conflict, typed session identity; still dormant |
| #811 schema-162..165 confirmation/claim/task reservations | **Not ported** | Collide with canonical migration ordinals and recovery architecture |
| #811 identity parser / Agent token matcher | Pending protocol gap analysis | Identity check alone is not authenticated execution or receipt |
| #811 claim-readback/concurrency tests | Pending adaptation | Incompatible alternate dispatch tables; avoid tests of wrong contract |
| #745/#746 | Preserve through #789 | Their changes are ancestors of the consolidated source snapshot |

A branch being an ancestor of a survivor is evidence that its **commits** are preserved in that survivor, **not** proof that its PR can safely be closed. Check reviews, external consumers, unique revisions and dependent PR bases first. Avoid deleting canary/ops branches without verifying whether they hold operational recovery history.

## Non-negotiable acceptance before changing `main`

- [ ] Code/ADR diff: identify which RG-140 actions are really mounted versus intentionally dormant. No completed-via-HTTP-200 inference.
- [ ] Verify all authorization, replay and result evidence bindings to current Agent identity and candidate version.
- [ ] Real PostgreSQL migration upgrade and rollback/downgrade history: exact ordinal 160→167; never re-use 161–165 from #811.
- [ ] Check Agent's durable, one-shot failure/recovery semantics across restart, stale generation, lost reply and simultaneous tasks.
- [ ] Disposable two-or-more-user sing-box VLESS/Reality run, including old-session termination and unrelated-user preservation.
- [ ] Fail-closed account/subscription UX and unrelated node/Hybrid continuity.
- [ ] Exact-head Backend/Agent/Workspace/installer/website/traffic CI all green.
- [ ] Independent review of exact final diff and a deliberate scoped merge approval.
- [ ] **Only after** code, tests and dependency review: close obsolete PRs and delete obsolete branch refs; never rewrite `main` or claim GitHub PR metadata/history can be erased.

## Working protocol to prevent another fork

1. Before implementing a feature, search **both source tips** and this ledger for an existing function and proven acceptance gap.
2. State the exact failing test or missing contract, choose a minimal change and record it here.
3. Keep development on the one consolidation branch or a small review branch *based directly on it*.
4. Never equate a green isolated Draft with a release-ready RG-140 implementation.
5. Do not open a new alternative migration lineage.

## Consolidation cut — isolated RG-140 from release/installer/site work

- Exact reviewed starting point: #812 branch commit `17e710b35b56261bcdcf6bbc762460df878fbfa7`.
- Reverted **29 changed unrelated paths** to their `main` blobs or removed
  the files that did not exist in `main`: website Pages/snapshot, release
  promotion and tag enforcement, public quick start, Grafana/Hybrid installer,
  release candidate scripts, installer documentation and published website.
  These changes remain intact in [source #789](https://github.com/routegate/RouteGate/pull/789)
  and the dedicated installer/release branch history; this is **scope separation,
  not deletion of user work**.
- `.github/workflows/ci.yml` now retains **all RG-140-specific Backend and Agent
  test steps** from the integration source but uses the current `main` installer,
  bootstrap, frontend and website CI jobs. This deliberately removes release
  publication rehearsal and disposable native Grafana/Hybrid jobs from this
  RG-140 PR; they are tested in their own release candidate line.
- Retained `deploy/nginx/routegate.conf.example` because subscription bearer
  protection is related to RG-140 #509/#538; verify its privacy and continuity
  effect independently before merge.
- Do NOT claim the entire branch is release-ready solely from this scope cut.
  Validate the exact new head. Issue #545 two-account runtime-revocation end-to-end
  acceptance remains separate from healthy ordinary VPN traffic tests.

## Verified Manager → Agent delivery gap and historical success replay

At consolidated commit `3a175d301a22521a86e361d957b27776caa99277`, `backend/internal/http/router.go` registers generic Agent task poll/result endpoints, **no credential-revocation operator endpoint**. `backend/internal/agents/repository.go::ClaimNextConfigTask` only claims existing generic `config_apply_jobs` and supplies `rendered_config`/hash; the current `agent/internal/heartbeat/runner.go::dispatchTaskUnfenced` switch does **not** handle `TaskKindCredentialRemoval`. The scoped `CredentialRemovalExecutor.Execute` is dormant in production. The target #545 behavior remains **unimplemented end to end**; ordinary Manager→Reality traffic and the isolated Agent two-user Reality systemd test are **not** proof of live credential revocation.

Do not wire the dormant executor to a generic `config_apply` job: the approved DB reservation, one-use operator confirmation, exact task identity, Agent acknowledgement, final runtime evidence, and fail-closed pending UI are not yet a single reviewed execution boundary. Plan one authorized end-to-end workflow, not a second journal.

**Receipt correction:** replay of a historical `succeeded` removal receipt now uses the *same strictly increasing service generation proof* as initial completion; non-advancing systemd monotonic timestamps trigger `recovery_required` with no re-execution. Includes a concrete persisted-receipt replay regression, not a new task protocol.


## Historical full Manager–Agent Reality E2E discovered (do not rewrite it)

During reconciliation, found independent October Draft [#703](https://github.com/routegate/RouteGate/pull/703),
HEAD `b32ab7f92c0cea65e256b3fbe0e650d3f30757ae`, stacked on [#697](https://github.com/routegate/RouteGate/pull/697).
Its [exact-head CI](https://github.com/routegate/RouteGate/actions/runs/42183503313) and Workspace Integration were **SUCCESS**.
The old CI explicitly builds Agent and Manager test binaries and runs
`TestCredentialRemovalManagerAgentReality` with a disposable PostgreSQL database,
isolated systemd and pinned sing-box 1.12.8. The test proves the old isolated
stack could terminate an existing VLESS/Reality stream, reject the removed UUID,
and preserve the second account. **It does not prove the current production
`router.go` mounts that operation.** In #703 the Agent credential-removal
claim/result endpoints are **explicitly mounted only into an isolated test
`http.ServeMux`** via `agents.Handler.MountHeldRemoval`.

Reusable, exact source files:
- `backend/internal/db/credential_removal_manager_reality_integration_test.go`
- `agent/internal/tasks/credential_removal_manager_reality_test.go`
- `agent/internal/tasks/credential_removal_manager_child_test.go`
- `backend/internal/agents/removal_transport.go` (old isolated transport)
- `agent/internal/client/held_removal.go` (old task client)

**Why not cherry-pick #703:** The legacy stack has
`000160_credential_revocation_preparations.up.sql`, but current `main`
uses schema **160 for traffic checkpoints**. It then introduces unrelated
recovery schemas 161–172 and dispatch/transport schemas 173–177, while our
canonical #812 lineage already owns 161–167 for different objects. Its
`ExecuteHeld` and privileged dispatch contracts are not interchangeable
with the #812 fenced Agent or task claims. Preserve source #703 and #713
until source-level parity and authorization review are complete.

**Reconciliation rule:** Use that **already validated test fixture** as the
reference for eventual modern isolated two-account E2E, and port/adapt only
the necessary code after defining one Manager human-authorization → immutable
task → authenticated Agent claim → exact result/evidence → status transition
boundary. Any additional approved schema uses **168+** in #812's canonical
line; never import legacy migration numbers or expose unreviewed
`MountHeldRemoval` routes in production. Keep operator confirmation and
lost-acknowledgement behavior fail-closed.

## Modern cross-module compatibility gate (no dispatch)

An opt-in CI test exports **real PostgreSQL-backed Manager** `Service.Prepare`
candidate bytes from an isolated applied baseline into a mode-0600 ephemeral file,
then invokes **the actual Agent** `verifyRemovalRuntimeDelta` and
`CredentialRemovalExecutor.Execute` with a fake local service controller.
It checks exact post-removal runtime hash, rejection before mutation on tampered
input and read-only replay. No production Agent task is claimed, no human
execution approval is fabricated by Manager, and **no real sing-box restart or
network session termination is claimed by this gate**.

This fake-service contract test is intentionally narrower than the new
real-systemd Manager-prepared Reality test documented below. The authenticated
production delivery/result lifecycle still needs a separately reviewed 168+
schema adaptation; no legacy SQL was imported. The ephemeral fixtures contain
test Reality private material and must never be checked into Git or uploaded
as CI artifacts.


## Manager-prepared two-user sing-box/Reality execution verified

The historical two-account traffic acceptance from [#703](https://github.com/routegate/RouteGate/pull/703) /
[#713](https://github.com/routegate/RouteGate/pull/713) has now been **adapted**
to the **current** Manager PostgreSQL `Service.Prepare` output and existing
Agent `CredentialRemovalExecutor`, with no conflicting SQL or production
route imported.

- Manager fixture: `backend/internal/db/credential_revocation_agent_contract_export_test.go`.
  Before rendering the applied baseline, configure a disposable `localhost`
  Reality SNI and temporary listener port. The candidate comes from the
  actual `vpn_credential_revocations` row, not handwritten Agent JSON.
- Live fixture: `agent/internal/tasks/credential_removal_manager_reality_contract_test.go`.
  Run pinned sing-box 1.12.8 as a **new isolated systemd unit**, exercise two
  independent VLESS credentials over loopback, execute the Manager-prepared
  removal, check both pre-existing streams end on the shared process restart,
  check second account reconnects, and verify durable report replay.
- Strict denial proof: ported the legacy #703 negative probe (HTTP `GotConn`
  for the *local* proxy, reject network timeouts, reject any request arriving
  at the test HTTP origin, reject successful/non-5xx HTTP responses). This
  prevents proxy death or test-network hangs from being counted as revoked-UUID
  rejection.
- CI: the disposable PostgreSQL/backend job in `.github/workflows/ci.yml`
  generates a private mode-0600 candidate fixture, downloads/checksums the
  pinned sing-box binary and runs the test with sudo **only on the ephemeral
  GitHub Actions VM**. Fixture is deleted, no artifacts/credentials published.
  The dedicated live-Reality test step is **SUCCESS** at
  [run 43983861513](https://github.com/routegate/RouteGate/actions/runs/43983861513).

**Precisely what this proves:** the current Manager's candidate bytes and
the current Agent executor can revoke a targeted UUID on real sing-box/Reality
while preserving the other account's fresh access, in isolation.

**Precisely what it does NOT prove:** this test directly invokes the Agent
executor with a synthetic task ID. It does **not** prove a live human
confirmation endpoint, immutable authorized dispatch, Agent HTTP claim,
durable acknowledged result, separate independently verified terminal
observation, session/account state transition or subscription token retirement.
The `vpn_credential_revocations` prepared ledger retains its fail-closed
reservation, and **RG-140 #545 remains NO-GO**.

**Next implementation boundary:** adapt the *already reviewed* isolated
claim/result and confirmation contracts from #703/#713 to the canonical
161–169 history. Choose collision-free new **170+** migration(s), with
exact Agent identity, one-use dispatch, transport loss/unknown outcome
reconciliation and independently verified terminal proof; the human consent
ledger is now preserved separately but is **not yet executable**.
Do not simply mount the legacy test-only HTTP endpoints or route a removal
task through the generic config-apply queue.


## Canonical 168–169: immutable proposed task IDs and human approval

These are **selective ports of the original reviewed #713 code**, not
another parallel authority/transport implementation. The legacy source
migration 173 is now `000168_credential_removal_dispatch_bindings` and legacy
174 is now `000169_credential_removal_dispatch_authorizations`. They follow
our existing 161–167 schema. The original 160 preparation SQL and the current
161 SQL were compared: identical executable statements, with a comment-only
difference. **Old 173/174 names must never be cherry-picked in addition.**

- `backend/internal/revocations/prepared_integrity.go` independently
  rechecks in a read-only repeatable-read snapshot that the prepared frozen
  candidate and applied node/account/Agent generation/hashes still match.
  This **does not** issue authorization.
- `removal_job_binding.go` uses server → preparation lock order and
  `vpn_credential_revocation_dispatch_bindings` to assign **stable, never
  yet issued** candidate version/job UUIDs. A concurrent retry returns
  the same IDs, while direct SQL changes, forged hashes/generation and
  destructive downgrade fail closed. Original prepared reservation continues
  to reject generic config-apply jobs.
- `removal_dispatch_approval.go` records **explicit fresh human consent**
  bound to exactly those IDs, the original candidate hashes, Agent generation,
  one user/session and an expiry no later than two minutes. It creates no
  actual config version, config apply job, Agent task or result.
- `removal_dispatch_actor.go` and SQL migration 169 **tighten legacy #713
  `admin` permission** to match our current authorized preparation: an active
  human **`super_admin`**, live and unrevoked session, with all three
  permissions `system:manage`, `configs:apply` and
  `vpn_users:disable`. These grants are rechecked **under database locks**;
  caller-supplied identity is not trusted. PostgreSQL also independently
  refuses direct INSERT of an ordinary admin or incomplete permission set.
- Both DOWN migrations refuse to discard a nonempty durable history.

Tests: `backend/internal/db/credential_revocation_dispatch_binding_integration_test.go`
and `credential_revocation_dispatch_approval_integration_test.go`, run
early with real PostgreSQL in the existing Backend CI job. Targeted
migration 168, migration 169, and direct-SQL privilege-bypass steps were
**SUCCESS** on [run 43986030449](https://github.com/routegate/RouteGate/actions/runs/43986030449)
at exact code HEAD `4e716db8622959be6a45a790000c8ccdc9f8376d`; the
full CI run may still be in progress and must be inspected separately.

**No change to the release gate:** a consent row can neither authorize itself
nor prove an Agent executed anything. No HTTP endpoint/Runner handler consumes
this row. A future reviewed **170+** stage must atomically consume a *fresh*
human decision under its original account/Agent/node locks and admission gate,
create a narrowly held work item and account for connection-loss/unknown
outcomes. Only after authenticated Agent delivery and independently
verified real traffic evidence may a terminal PostgreSQL/UX/subscription
transition be considered. Until then RG-140 #545 remains **NO-GO**.

**Branch cleanup:** keep #703/#713/#811 and related draft sources until
their unique code and tests are accounted for. Never delete an unmerged
branch solely because this PR currently builds; no `main` or VPS changes.


## Canonical migration 170: non-executable intent staging

Selective port of the reviewed #713 legacy migration 175 plus transaction-bound
admission gate: `000170_credential_removal_dispatch_stages`.
A stage is **NOT** a config version, executable job, Agent claim or proof of
revoke. Under the original server → preparation → Agent → user/session locks,
it rechecks applied baseline, original Agent credential generation, frozen
168 UUID/hash binding and fresh 169 nonce/approval. Both Go and SQL require
current active human `super_admin` with `system:manage`, `configs:apply`,
`vpn_users:disable` (legacy `admin` discarded). Ordinary config_apply
remains blocked by P0141; history is immutable and downgrade is non-destructive.
The adapted old PostgreSQL tests check concurrent staging, forged job IDs,
stale Agent, revoked human session, cancellation and lock-wait invalidation.

**No production dispatcher or HTTP route is mounted; no task, version,
subscription or VPN account is changed.** The actual trusted held-dispatch
and authenticated result path remain for a reviewed, separate **171+** stage.
RG-140 v0.2.0 remains NO-GO.

- Schema-170 direct-SQL regression verifies that even a stored, originally
  valid approval cannot be staged after the original super_admin's live role
  is revoked: PostgreSQL refuses the INSERT (P0154) independently of the
  stale browser role claims, and no stage is persisted.


## Independent signed removal intent preflight (no migration / no issue)

Selected read-only legacy #713 `RemovalDispatchDecision` and Ed25519 verifier
are now adapted to our 168–170 PostgreSQL authorization/staging sources.
`backend/internal/revocations/removal_dispatch_authority.go` independently
matches the original Manager-side human approval, exact account/node, Agent
generation, version/job IDs, baseline and candidate hashes, expiry, audience
and nonce against a signature from a **separately supplied public verifier
key**. It uses current `authenticatedRevocationActor` plus the locked live
`super_admin` and three-grant validation from schema 169/170.

The private signing key is generated **only in the isolated test**, and this
code does not provision an actual independent signer/coordinator or elevate the
Manager runtime to signing authority. No HTTP route or task is introduced.
The legacy #713 held-issued version/job path requires additional isolation
of dedicated SQL roles; it remains unported, pending security review.

The targeted PostgreSQL regression denies wrong keys, unsigned decisions,
tampering with every bound field, and session revocation after a valid
signature. It checks no config version/job/stage is allocated by verification.
This remains a **non-executable preflight**; actual dispatch/receipt/terminal
proof still NO-GO.


## Blocking owner/privilege issue before new held-dispatch schema 171

`install.sh` provisions the `routegate` login as database owner and
`app.Start` runs migrations using the same runtime `db.Connect` pool.
Thus historical #713 migration 176's `REVOKE FROM PUBLIC` cannot isolate
its held-removal table from the ordinary Manager **which is its owner**.
Do **not** port it as new 171 until a split migration-owner/runtime-role
and independent coordinator are implemented. See
`docs/development/rg140-held-dispatch-role-isolation.md`.

New early PostgreSQL negative CI guard
`TestCredentialRemovalHeldDispatchOwnerIsolationGate` fails if a future
`routegate_dispatch` namespace is still owned by, or USAGE-granted to,
the ordinary Manager runtime role. The test is not a grant of authority or
a substitute for complete DB-role isolation. No production permissions,
credentials, nodes or application startup behavior changed.

- Added fail-closed Manager startup check `CheckHeldDispatchRuntimeIsolation` and
  disposable PostgreSQL regression proving a schema owner bypasses PUBLIC
  revocation. The check runs before Manager services and is inactive on
  canonical 170 where private held dispatch schema is absent.


### Two-login role-isolation rehearsal (no production cutover)

Added a gated disposable PostgreSQL `routegate_ci` test with independent
schema-owner NOLOGIN and Manager-runtime LOGIN (NOINHERIT / NOCREATEROLE).
An actual second PG session proves public read with private schema denial,
forged receipt denial, no SET ROLE to owner, then deliberately grants owner
membership to prove the startup guard fails even for non-inherited roles.
The test drops the disposable test schema and roles. Not a production migration
or replacement runtime connection. Future migration/installer work still NO-GO.


### Explicit read-only external migration mode (not deployed)

Added an opt-in `ROUTEGATE_DATABASE_MIGRATION_MODE=external` Manager path:
verify complete `schema_migrations` catalog with SELECT-only and fail
startup on any missing/foreign migration instead of running DDL.
Default `startup` is unchanged. Added source-only
`backend/cmd/routegate-migrate`: separate migrator and runtime database
URLs are required, identities cannot match or inherit the migration owner,
and post-migration catalog/held-dispatch isolation is revalidated through
the runtime login. Not installed, no migration 171, no production cutover.

## Schema-170 role-policy inventory and shared authority guard (17 Nov 2026)

- Existing `CheckExternalMigrationRuntimeRole` now supplies the **one shared**
  ownership/administrator test when the future private `routegate_dispatch`
  namespace exists. `CheckHeldDispatchRuntimeIsolation` reuses it and adds
  only the namespace-specific `USAGE`/`CREATE` ACL denial. Previously the
  two checks could diverge (e.g. REPLICATION or public-relation ownership).
  Two-login PostgreSQL regressions cover both escalations and recovery when
  the extra authority is removed. Reuse, not a new runtime role subsystem.
- Historical [#639](https://github.com/routegate/RouteGate/pull/639)
  and [#652](https://github.com/routegate/RouteGate/pull/652) remain the
  sources for grant issuance and missing-grant detection **patterns**, but
  their static schema-175 table list is **not** valid for current schema 170.
  A read-only scan of all 95 current `.up.sql` migration files reconstructed
  **74 candidate public base table names** versus 76 in #639:
  11 canonical tables are absent from #639 (one traffic checkpoint and
  ten `vpn_runtime_*` recovery/checkpoint relations), while 13 legacy
  `runtime_recovery_*` relations are absent from canonical migrations.
  This is a source-level inventory, **not** yet a successful live catalog
  attestation or an authorization to grant DML to every table.
- `TestRG140Schema170PublicTableInventory` now compares the names from
  migrations with the actual `pg_catalog.pg_class` public base-table
  catalog on disposable PostgreSQL after applying schema 170; it deliberately
  excludes the special read-only `schema_migrations` journal and performs
  **no privilege changes**. It is called in the **existing** external
  migration preflight CI step, not through a parallel grant-policy system.
  Check the current exact-HEAD test result before treating the inventory
  as verified.
- **Next safe action:** distinguish ordinary Manager DML from privileged
  issuance-only tables and verify every allowed table/sequence operation under
  a truly restricted LOGIN. Adapt #639/#652 only after that reviewed
  least-privilege matrix exists; never use `GRANT ALL ON ALL TABLES`, copy
  schema-175 names wholesale, switch live credentials, import legacy schema
  176 as canonical 171, or claim an executable Agent job.
- Work is exclusively in Draft #812. `main`, existing VPS, installed
  Manager configuration, Git history and legacy branch/PR retention are
  unchanged. **RG-140 #545 / v0.2.0 remains NO-GO.**
