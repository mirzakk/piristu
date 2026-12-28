# Piristu (`SHADOW-Ω`) Self-Hosted Operator Deployment Guide

Piristu works zero-server over public anonymity planes, and also provides three hardened, zero-log Rust daemons for communities or privacy-conscious individuals operating their own 5-hop PQ-Sphinx mixnet cluster, blinded mailbox replicas, and 24/7 cover-traffic delegates.

> [!IMPORTANT]
> **License Notice (`PNPL-1.0`):** Self-hosting is permitted **strictly for personal, non-commercial use**. Operating commercial, paid SaaS, corporate, or government relay/mailbox infrastructure is prohibited without prior written authorization. See [../LICENSE](../LICENSE).

---

## Daemon Overview

| Daemon | Default Port | Role | Persistent State Volume |
|---|---:|---|---|
| `shadow-mixnode` | `9501/tcp` | Constant-size (`13,248 B`) 5-hop PQ-Sphinx relay with Poisson mixing delays & replay cache | `/var/lib/shadow-mixnode` |
| `shadow-box` | `9443/tcp` | Blinded sliding-window BACAP mailbox replica + adaptive PoW + `N = 2048` RLWE PIR/OMR | `/var/lib/shadow-box` |
| `shadow-delegate` | `9444/tcp` | 24/7 `(\epsilon, \delta)` DP-jittered Groove cover-traffic delegate | `/var/lib/shadow-delegate` |

All three containers run as non-root (`UID 65532:65532`) on `gcr.io/distroless/cc-debian12:nonroot`, disable core dumps (`LimitCORE=0`), request `CAP_IPC_LOCK` for `mlockall`, and disable container stdout/stderr logging (`logging.driver: "none"`).

---

## Option 1: Docker Compose (Quick Local or Single-Host Stack)

From the repository root:

```bash
# Build and start all three hardened daemons bound to 127.0.0.1 by default
docker compose -f deploy/docker-compose.yml up -d --build

# Check built-in TCP healthchecks
docker compose -f deploy/docker-compose.yml ps
```

To expose ports publicly behind a TLS 1.3 WebTunnel reverse proxy, keep `MIXNODE_BIND_HOST=127.0.0.1`, set `SHADOW_MIXNODE_DPI_MODE=webtunnel` (so the mixnode speaks WebTunnel framing behind the reverse proxy), and place **Caddy** (`deploy/caddy-webtunnel.Caddyfile`) or **Nginx** (`deploy/nginx-webtunnel.conf`) on port `443`.

### Multi-Node 5-Hop Cluster Topology

A single node cannot provide mixnet anonymity. For real 5-hop PQ-Sphinx mixing:
1. Deploy **at least 5 `shadow-mixnode` hosts** across independent autonomous systems (ASNs), hosting providers, and jurisdictions.
2. Deploy **at least 3 `shadow-box` replicas** so clients can verify multi-replica quorums and 2-server XOR-PIR.
3. Export each node's generated public key (`/var/lib/shadow-mixnode/identity.pub` and `/var/lib/shadow-box/identity.pub`) and configure `SHADOW_MIXNODE_PEERS`, `SHADOW_MIXNODE_BOX_PEERS`, and `SHADOW_BOX_REPLICA_PEERS`.
4. To enable real upstream cover-packet emission on `shadow-delegate`, configure `SHADOW_DELEGATE_UPSTREAM_ADDR` (and optional `SHADOW_DELEGATE_UPSTREAM_PUB_B64` for PQ-Noise authenticated forwarding to an entry mixnode or `shadow-box`).

---

## Option 2: Bare-Metal Linux (`systemd` + `nftables` + Port-443 WebTunnel)

1. Download and verify `piristu-<tag>-daemons-linux-x86_64.tar.gz` against `SHA256SUMS.txt` from GitHub Releases (or build with `cargo build --release --locked --bin shadow-mixnode --bin shadow-box --bin shadow-delegate`).
2. Install binaries to `/usr/local/bin/` (`chmod 0755`) and copy the systemd unit files:
   ```bash
   sudo cp deploy/shadow-mixnode.service deploy/shadow-box.service deploy/shadow-delegate.service /etc/systemd/system/
   sudo mkdir -p /etc/shadow-omega && sudo chmod 0700 /etc/shadow-omega
   sudo systemctl daemon-reload
   sudo systemctl enable --now shadow-mixnode shadow-box shadow-delegate
   ```
3. Apply the per-source-IP rate-limiting firewall:
   ```bash
   # Review SSH port (default 22) in deploy/nftables-shadow.conf before applying!
   sudo nft -c -f deploy/nftables-shadow.conf
   sudo nft -f deploy/nftables-shadow.conf
   ```
4. Configure Port-443 TLS 1.3 WebTunnel decoy fronting using either:
   - `deploy/caddy-webtunnel.Caddyfile` (replace `cdn.example.invalid` and `REPLACE_WITH_32HEX_SECRET_TOKEN` with `openssl rand -hex 16`), or
   - `deploy/nginx-webtunnel.conf` (same token replacement + valid TLS 1.3 certificate).

---

## Security Checklist for Operators

- **Disable swap (`swapoff -a`)** on the host and ensure `ulimit -l unlimited` so `shadow-memlock` succeeds with `mlockall_locked = true`.
- **Never enable reverse-proxy access logs** (both Caddy and Nginx templates discard logs by default).
- **Rotate WebTunnel secret paths** out-of-band if active DPI probing is suspected.
- **Monitor only liveness** via `--healthcheck-tcp 127.0.0.1:<port>` — never collect per-client IP telemetry or packet counts.
