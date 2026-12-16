# CLI

*For anyone who wants to run k3sec by hand: from a workstation with a
kubeconfig, on one node, or on a Docker or Podman host. No mlab account
needed.*

## Install

Release builds are for x86_64 Linux with glibc 2.35 or later (Debian 12,
Ubuntu 22.04, RHEL 9 and later). They include the eBPF probe and RPM support.

**Debian / Ubuntu (apt)**

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://apt.mlab.sh/mlab.asc -o /etc/apt/keyrings/mlab.asc
sudo tee /etc/apt/sources.list.d/mlab.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.mlab.sh
Suites: stable
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/mlab.asc
EOF
sudo apt update && sudo apt install k3sec
```

**Fedora, RHEL, Rocky, Alma, openSUSE (dnf / zypper)**

```bash
sudo curl -fsSL https://pkg.mlab.sh/rpm/mlab.repo -o /etc/yum.repos.d/mlab.repo
sudo dnf install k3sec
```

The signing key is the one every mlab package uses, fingerprint
`717894BC C0E057E4 F9BBF3CA C0E287DD 9609A065`.

The packages install `/usr/bin/k3sec`, the YARA rules in
`/usr/share/k3sec/rules`, and a `k3sec.service` unit (disabled) that runs
`watch --ebpf --rules` on the host.

**Prebuilt binary.** Tarballs are on the
[releases page](https://github.com/mlab-sh/k3sec/releases), with a
`SHA256SUMS` signed by the release workflow. Check it:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/mlab-sh/k3sec/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

**From source** (stable Rust 1.95 or later):

```bash
git clone https://github.com/mlab-sh/k3sec
cd k3sec
cargo build --release                   # binary at ./target/release/k3sec
cargo build --release --features rpm    # + RPM-based images
cargo build --release --features ebpf   # + the eBPF probe, see eBPF probe → Build
```

## First commands

k3sec uses your kubeconfig: `--kubeconfig`, else `$KUBECONFIG`, else
`~/.kube/config`.

From a workstation, these need only the kubeconfig:

```bash
k3sec watch                              # live Kubernetes events, all namespaces
k3sec watch -n demo --logs               # one namespace, with pod logs
k3sec watch -o json                      # the same, as JSON lines
```

These read the node's processes, so they run **on a node, as root**:

```bash
sudo k3sec watch --ebpf --rules /usr/share/k3sec/rules   # + kernel events and YARA
sudo k3sec inventory                     # what runs on this node, what is loaded
sudo k3sec vulns --only-loaded           # vulnerabilities in running code
sudo k3sec watch --vulns                 # vulnerability events for new pods
```

On a node, tell k3sec its node name so it only looks at its own pods. On a
k3s server node:

```bash
sudo NODE_NAME=$(hostname) k3sec vulns --kubeconfig /etc/rancher/k3s/k3s.yaml
```

(k0s controllers: `/var/lib/k0s/pki/admin.conf`.)

Each command has its own page: [`watch`](Watch), [`inventory`](Inventory),
[`vulns`](Vulns), [`watch --vulns`](Watch-Vulns).

## Docker or Podman host, no cluster

`--docker` reads the containers of the local Docker daemon. `--podman` reads
those of rootful Podman.

```bash
sudo k3sec vulns --docker                # vulnerabilities of the running containers
sudo k3sec watch --docker --ebpf         # exec, connect, file writes per container
sudo k3sec watch --docker --logs --vulns # container output + vulnerabilities of new containers
sudo k3sec inventory --podman            # what runs under Podman
```

Containers show up in namespace `docker` (or `podman`), with the container
name as the pod. There are no Kubernetes events.

## Good to know

- Output goes to **stdout**, diagnostics to **stderr**. `-o json | jq` stays
  clean. More logs: `RUST_LOG=k3sec=debug`.
- **Ctrl+C** stops cleanly.
- `vulns` calls [vuln.mlab.sh](https://vuln.mlab.sh). Without a key, it allows
  one scan every 10 seconds. Set `MLAB_API_KEY` for more (see
  [Vulnerability matching](Vuln-Matching#api-key)).
- Under `sudo`, the cache is in root's `~/.cache/k3sec`. Set `XDG_CACHE_HOME`
  to change it.
- What each mode needs: [Permissions and RBAC](Deployment).
