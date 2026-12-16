# What k3sec sees

*For anyone deciding whether k3sec fits their cluster: what it watches, and
where it runs. Each section links to the page with the details.*

Everything k3sec sees becomes one kind of event, a
[`SecEvent`](SecEvent-Schema). The CLI prints it; with mlab, it goes to the
workspace.

## Runtime: what runs in your containers

An **eBPF probe** in the kernel reports, for each container, with its pod:

- every program started (`exec`), with its parent processes;
- writes to sensitive paths (`/etc`, `/usr/bin`, `/root`…);
- reads of secrets (service account tokens, `/etc/shadow`, cloud credentials);
- container escapes and privilege escalation.

It also flags suspicious programs: a binary not in the image, one run from
memory or from `/tmp`, a cryptominer. YARA rules scan what runs and what is
dropped.

Details: [eBPF probe](eBPF-Probe), [Detections and rules](Detections-and-Rules),
[YARA detection](YARA-Detection).

## Network

- Outbound TCP connections, and listening sockets.
- DNS queries, with the name looked up.
- Other UDP traffic, and inbound connections, on request (`--kind udp,accept`).

A container calling the same destination over and over is reported once per
5 minutes, with a repeat count. Details: [eBPF probe](eBPF-Probe).

## The Kubernetes API

- Kubernetes events, live (`watch`), and pod logs (`--logs`).
- Attacks on the cluster, from the API server's **audit log**: anonymous
  access, `cluster-admin` granted, privileged pods, `exec` into pods, secrets
  listed… Details: [Audit log detections](Audit-Log).

## Inventory

Every package of every running container: OS packages (dpkg, apk, rpm),
language dependencies (npm, PyPI, Go, Maven, Cargo, RubyGems…), read from the
live container, with no registry pull. Each package is marked **loaded** (its
code is in memory now) or **dormant** (on disk only). CycloneDX SBOMs on
request.

Details: [`inventory`](Inventory), [Reachability](Reachability),
[Package sources](Package-Sources).

## Vulnerabilities

The inventory is matched against CVEs (OSV, NVD, distro feeds, CISA and EU
known-exploited lists). Vulnerabilities in **loaded** code that is **known
exploited** come first. A typical nginx image has 800 CVEs; the one that
matters is on the first line. The node's own k3s, containerd and kernel are
matched too.

Details: [`vulns`](Vulns), [`watch --vulns`](Watch-Vulns),
[Vulnerability matching](Vuln-Matching), [Node stack](Node-Stack).

What k3sec does not see yet: [Known limits](Known-Limits).

## Where it runs

k3sec reads containers through the node's `/proc` and cgroups and talks to
the standard Kubernetes API. Nothing ties it to one distribution.

| Platform | Status |
| --- | --- |
| **k3s** | Tested, the reference lab. |
| **k0s** | Tested: `inventory`, `vulns`, `watch`. |
| **Vanilla Kubernetes** (kubeadm, kind) | Tested on kind: `inventory`, `vulns`, `watch`. |
| **Talos** | Tested: `inventory`, `vulns`, `watch`. Talos enforces Pod Security `baseline`: the chart labels k3sec's namespace `privileged`. |
| **OpenShift, OKD, MicroShift** | Tested on MicroShift (CRI-O, SELinux enforcing), audit log included. Needs k3sec's SCC: see [Install with Helm](Install-with-Helm#troubleshooting). |
| **EKS, GKE, AKS** | Expected to work, not tested. Fargate and virtual-kubelet nodes are skipped (no host). GKE Autopilot refuses `hostPID`. |
| **Docker host** (`--docker`) | Tested: `inventory`, `vulns`, `watch --ebpf`. See [CLI](CLI#docker-or-podman-host-no-cluster). |
| **Podman host, rootful** (`--podman`) | Tested: `inventory`, `vulns`, `watch --ebpf`. Rootless Podman and nerdctl are not read. |

Container runtimes: containerd, CRI-O (runc or crun), Docker. cri-dockerd is
not tested on a live node.

Kubernetes versions tested: k3s v1.33.5, k0s v1.33.4, kind v1.33.1, Talos
v1.10.6 (Kubernetes v1.33.3), MicroShift 5.0 (Kubernetes v1.36.5). The
chart's AppArmor setting (`appArmorProfile`) needs Kubernetes 1.30 or later.

The eBPF probe needs Linux 6.x with BTF, or RHEL 9's 5.14. On cgroup v1
nodes, DNS and UDP events are off ([Known limits](Known-Limits#live-stream)). The image is amd64
only for now.
