# Storage-side XFS allocator

`artex-storage` is a trusted service on the Linux amd64/arm64 host that owns the
XFS filesystem backing ARTEX's shared RWX data volume. It runs as storage-host
root with access to that filesystem's block device and project quota operations.
It is deployed and supervised separately from Kubernetes task workloads. The
runner connects over mutually authenticated TLS; it needs neither a hostPath nor
an allocator Unix socket, block device, quota capability, or allocator host access.

The transport exposes only `POST /v1/ensure/{task}`. A successful response verifies
or creates the existing pair of workspace/audit reservations. Limits and store
identity come from storage-admin configuration and are independently pinned by
the runner. Retention, staging, cleanup and ledger initialization remain trusted
storage-host CLI operations. The transport does not change their lifecycle.

## Storage host

Provide a dedicated XFS filesystem with project quota **accounting and
enforcement** enabled, sufficient real free blocks/inodes, and a project ID range
reserved exclusively for this allocator. The configured block device must back
the configured root. Protect the root and all ancestors from writer modification;
protect `.quota` (including its ledger and lock) from all task identities. Back up
the ledger together with the filesystem and preserve it across service restarts.
Never initialize over a lost ledger or share its project range with another
allocator. Use one serving authority for a store.

Example `/etc/artex-storage/allocator.json` (size to the actual storage budget):

```json
{
  "store_id": "artex-store-1",
  "root": "/srv/artex",
  "device": "/dev/mapper/artex-data",
  "workspace": {"bytes": 21474836480, "inodes": 1000000},
  "audit": {"bytes": 268435456, "inodes": 50000},
  "capacity": {"bytes": 1099511627776, "inodes": 50000000},
  "headroom": {"bytes": 107374182400, "inodes": 5000000},
  "first_project": 200000,
  "last_project": 1000000,
  "writer_gid": 10001,
  "retention_seconds": 604800
}
```

Create the protected root on that filesystem, then initialize once:

```sh
artex-storage /etc/artex-storage/allocator.json init
```

Configure `/etc/artex-storage/listener.json` separately; listener addresses and
credentials are not persisted in the quota ledger:

```json
{
  "address": "10.20.0.10:9443",
  "ca_file": "/etc/artex-storage/tls/runner-ca.pem",
  "cert_file": "/etc/artex-storage/tls/server-chain.pem",
  "key_file": "/etc/artex-storage/tls/server-key.pem"
}
```

```sh
artex-storage /etc/artex-storage/allocator.json serve-tls /etc/artex-storage/listener.json
```

The address requires an explicit host/IP and numeric port (1–65535). Missing,
unknown, trailing or malformed listener configuration and unusable credential
files stop startup before a port opens. TLS 1.3 is mandatory. Every connection
requires a valid client certificate chaining to `runner-ca.pem`, with client-auth
usage; plaintext TCP and TLS without a verified client are rejected before the
allocator handler runs. The HTTP server bounds header reads to 5 seconds and
request reads/writes to 30 seconds.

Use a service supervisor with `UMask=0022`: identity markers must be readable
regular mode-0444 files, while allocator state remains mode 0700/0600. The service
creates task directories as the storage administrator and publishes them to the
configured writer GID. Keep that GID consistent with runner, worker and proxy
access through the RWX export. Do not change ownership of allocator state to
make the export writable.

## Runner contract

Mount a protected contract file and client credential files into the **runner
only**. Set `ARTEX_STORAGE_CONTRACT` to the file's absolute path and
`ARTEX_RUNNER_BACKEND=kubernetes`. Example contract:

```json
{
  "endpoint": "https://storage.internal.example:9443",
  "tls": {
    "ca_file": "/etc/artex-storage-client/server-ca.pem",
    "cert_file": "/etc/artex-storage-client/client-chain.pem",
    "key_file": "/etc/artex-storage-client/client-key.pem",
    "server_name": "storage.internal.example"
  },
  "timeout": "10s",
  "store_id": "artex-store-1",
  "workspace": {"bytes": 21474836480, "inodes": 1000000},
  "audit": {"bytes": 268435456, "inodes": 50000}
}
```

The endpoint must be an HTTPS origin with an explicit host and port, without a
path, user information, query or fragment. All PEM file paths must be absolute
and clean. `server_name` explicitly pins the expected certificate DNS/IP SAN
identity; it can differ from the routing endpoint's host. Common Name alone is
insufficient. `timeout` is a required positive Go duration for TLS contracts and
bounds the entire admission exchange, including dialing, TLS and response reads.
The caller's context can shorten it. Align it with the service's 30-second HTTP
limits and expected allocation latency.

The client uses only the configured server CA pool, never ambient system roots
or HTTP proxies. Certificate validity, chain, server-auth usage and server name
are verified normally. There is no skip-verification switch, redirect following,
plaintext TCP mode or fallback transport. Configuration/connection/verification
failures refuse admission before engine mutation; allocator capacity failures
also refuse admission. Successful replies still undergo all store, limit,
allocation, mounted-inode and marker checks.

The runner still needs the **data** mounted through the RWX PVC. Configure
`ARTEX_WORKSPACE_ROOT` and `ARTEX_AUDIT_ROOT` to the mounted `tasks` and
`egress-audit` trees; keep `ARTEX_KUBE_TASKS_SUBPATH=tasks` and
`ARTEX_KUBE_AUDIT_SUBPATH=egress-audit`. The export/CSI driver must preserve the
storage-side directory inode numbers and marker contents/permissions as seen by
the runner. Validate this property before rollout; inode remapping fails closed.
The storage host's absolute root can differ from the runner's mount root.
Workers receive only their task workspace subPath; proxies receive only their
task audit subPath. Neither gets allocator credentials, state, sockets or devices.
Install the existing `artex/quota-v1.json` Localhost seccomp profile on task nodes
and retain the existing restricted admission and network controls.

## Secrets, authorization and rotation

| Location | Required material |
| --- | --- |
| Storage host | Server leaf certificate/chain with server-auth usage and matching private key; trusted runner CA bundle. |
| Runner | Client leaf certificate/chain with client-auth usage and matching private key; trusted server CA bundle; contract file. |
| Offline issuer | CA signing keys; never distribute these to either service or any pod. |

Use dedicated installation CAs, with separate server and runner issuing CAs where
possible. **Every client-auth certificate trusted by the listener CA can request
admission for any valid task in that store.** There is no per-task certificate
authorization. Do not trust a broad organization/public client CA or distribute
runner certificates to workers, proxies or unrelated services.

Keep private keys outside the repository, readable only by the relevant service
identity (for example mode 0600). Mount runner credentials as read-only Secrets;
CA bundles may be protected ConfigMaps. Protect the contract from task writes so
its endpoint, trust and hard limits cannot be replaced. Do not put PEM data or
private keys in environment variables, task volumes, logs or images.

Provide private DNS/routing from the runner to the storage host. Restrict the
listener with storage-host firewall rules to runner sources and permit only that
destination/port in runner egress policy. Keep task and proxy networks unable to
reach it. Use TLS pass-through for any intermediate routing so certificate
verification remains end to end.

Files are loaded when the listener/client is created, with no hot reload or
online revocation lookup. Rotate before expiry, restart both services to load
new certificates/trust bundles and discard existing TLS connections, and use
short-lived certificates plus restricted issuance. For CA rotation, distribute
overlapping old/new CA bundles, restart, replace leaves and restart, then remove
old trust and restart again. Keep clocks synchronized. Expired or untrusted peer
certificates fail new TLS handshakes; no retry weakens verification.

## Local Docker development

The previous command remains available for a local trusted runner:

```sh
artex-storage /etc/artex-storage/allocator.json serve /run/artex-storage/storage.sock
```

The socket path must be absolute and clean in a protected directory; every
ancestor must belong to the service UID and be unwritable by group/others. The
command creates a mode-0700 socket and never unlinks an existing socket. Limit
socket access to the trusted runner identity. Its restrictive creation umask is
restored before serving so markers retain their required mode.

Local contract (30-second default timeout, optionally overridden by `timeout`):

```json
{
  "socket": "/run/artex-storage/storage.sock",
  "store_id": "artex-store-1",
  "workspace": {"bytes": 21474836480, "inodes": 1000000},
  "audit": {"bytes": 268435456, "inodes": 50000}
}
```

Exactly one transport is allowed. Mixing `socket` with `endpoint`/`tls` is
rejected. A Kubernetes runner rejects a Unix contract at startup; Docker can use
either local Unix or mTLS. No Kubernetes hostPath or Unix-socket bridge is needed.

This source slice supplies the transport and local fixture tests. Operators
still provision XFS/RWX storage, PKI/Secrets, service supervision, networking and
node security profiles, and verify real quota enforcement and export identity.
It does not provision a chart, infrastructure or third-party resources.
