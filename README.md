# k3sec

![k3sec](.github/banner.png)

![development: active](https://img.shields.io/badge/development-active-brightgreen)

k3sec watches what runs in your **Kubernetes** cluster (or on a **Docker**
host): processes, network, file writes, attacks on the API, and the
vulnerabilities in code that is **actually running**. One Rust binary.

## Quick start

### 1. In a cluster, with mlab (recommended)

In [siem.mlab.sh](https://siem.mlab.sh), go to **Agents → Enrol an agent →
Kubernetes**. It gives you a `k3sec-values.yaml` file and an enrolment code.
Then run:

```bash
helm upgrade --install k3sec oci://ghcr.io/mlab-sh/charts/k3sec -n k3sec --create-namespace -f k3sec-values.yaml --set mlab.code=<code>
```

One pod per node. Your cluster shows up in siem.mlab.sh within a minute.
Details: [Install with Helm](https://github.com/mlab-sh/k3sec/wiki/Install-with-Helm).

### 2. Standalone CLI, on a workstation

Debian / Ubuntu:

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

Fedora / RHEL / openSUSE:

```bash
sudo curl -fsSL https://pkg.mlab.sh/rpm/mlab.repo -o /etc/yum.repos.d/mlab.repo
sudo dnf install k3sec
```

Then, with your kubeconfig:

```bash
k3sec watch
```

Details: [CLI](https://github.com/mlab-sh/k3sec/wiki/CLI).

### 3. Raw manifest, without Helm

```bash
curl -fsSLO https://raw.githubusercontent.com/mlab-sh/k3sec/main/deploy/kubernetes/k3sec.yaml
```

Fill in two values, then `kubectl apply`. Steps:
[Install without Helm](https://github.com/mlab-sh/k3sec/wiki/Install-without-Helm).

## Compatibility

k3sec is not tied to plain Kubernetes or to one distribution: it reads
containers through the node's `/proc` and cgroups, and talks to the standard
Kubernetes API.

| | |
|---|---|
| Tested | k3s, k0s, kubeadm / kind, Talos, OpenShift / OKD / MicroShift |
| Expected, not tested | EKS, GKE, AKS |
| Kubernetes versions tested | 1.33 (k3s, k0s, kind, Talos), 1.36 (MicroShift) |
| Container runtimes | containerd, CRI-O (runc or crun); Docker via cri-dockerd, not tested on a live node |
| Without a cluster | Docker host, rootful Podman host |
| Kernel | Linux 6.x with BTF, or RHEL 9's 5.14 |
| Architecture | amd64 (x86_64) only, for now |

Caveats: OpenShift needs k3sec's SCC; Talos needs the namespace's Pod
Security label (the chart sets it); EKS Fargate and virtual-kubelet nodes
are skipped; GKE Autopilot is not supported (it refuses `hostPID`).
Details: [What k3sec sees](https://github.com/mlab-sh/k3sec/wiki/What-k3sec-Sees#where-it-runs),
[Known limits](https://github.com/mlab-sh/k3sec/wiki/Known-Limits).

## Documentation

The **[wiki](https://github.com/mlab-sh/k3sec/wiki)** has everything else.

| Topic | Page |
|---|---|
| Install in a cluster | [Install with Helm](https://github.com/mlab-sh/k3sec/wiki/Install-with-Helm) · [Install without Helm](https://github.com/mlab-sh/k3sec/wiki/Install-without-Helm) |
| Use the CLI | [CLI](https://github.com/mlab-sh/k3sec/wiki/CLI) · [watch](https://github.com/mlab-sh/k3sec/wiki/Watch) · [inventory](https://github.com/mlab-sh/k3sec/wiki/Inventory) · [vulns](https://github.com/mlab-sh/k3sec/wiki/Vulns) |
| What k3sec sees | [What k3sec sees](https://github.com/mlab-sh/k3sec/wiki/What-k3sec-Sees) (supported clusters too) |
| Detections | [Detections and rules](https://github.com/mlab-sh/k3sec/wiki/Detections-and-Rules) |
| When it goes wrong | [Troubleshooting](https://github.com/mlab-sh/k3sec/wiki/Troubleshooting) · [Known limits](https://github.com/mlab-sh/k3sec/wiki/Known-Limits) |
| Reference | [Permissions](https://github.com/mlab-sh/k3sec/wiki/Deployment) · [SecEvent schema](https://github.com/mlab-sh/k3sec/wiki/SecEvent-Schema) · [Tool API](https://github.com/mlab-sh/k3sec/wiki/Tool-API) · [Package sources](https://github.com/mlab-sh/k3sec/wiki/Package-Sources) |
| Contribute | [Development](https://github.com/mlab-sh/k3sec/wiki/Development) · [Architecture](https://github.com/mlab-sh/k3sec/wiki/Architecture) |

Release notes: [CHANGELOG.md](CHANGELOG.md).

## License

Apache 2.0, see [LICENSE](LICENSE).
