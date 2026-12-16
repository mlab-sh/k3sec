# k3sec

*Start here. This page tells you which page to read next.*

k3sec watches what runs in your Kubernetes cluster, or on a Docker or Podman
host: processes, network, file writes, attacks on the API, and the
vulnerabilities in code that is actually running. The *k3* stands for its
three targets, Kubernetes, Talos and Docker; it is not tied to k3s.

## I want to…

| … | Read |
| --- | --- |
| Install k3sec in a cluster, with mlab (recommended) | [Install with Helm](Install-with-Helm) |
| Install it in a cluster without Helm | [Install without Helm](Install-without-Helm) |
| Run it from my laptop or on one host | [CLI](CLI) |
| Know what it sees, and on which clusters it runs | [What k3sec sees](What-k3sec-Sees) |
| Know what it flags as an attack, or add my own rules | [Detections and rules](Detections-and-Rules) |
| Fix an error | [Troubleshooting](Troubleshooting) |
| Know what it does not see | [Known limits](Known-Limits) |

## All pages

**Install**
- [Install with Helm](Install-with-Helm): the chart, its values, updates, uninstall.
- [Install without Helm](Install-without-Helm): the raw manifest, OpenShift.
- [CLI](CLI): packages, first commands, Docker and Podman hosts.

**Use**
- [`watch`](Watch): the live event stream.
- [`inventory`](Inventory): what runs on a node, and SBOMs.
- [`vulns`](Vulns): vulnerabilities, running code first.
- [`watch --vulns`](Watch-Vulns): vulnerabilities as live events.

**Understand**
- [What k3sec sees](What-k3sec-Sees): the overview, and cluster compatibility.
- [Detections and rules](Detections-and-Rules): built-in detections, `--detect` rules.
- [eBPF probe](eBPF-Probe): the kernel events, in detail.
- [YARA detection](YARA-Detection): scanning binaries and dropped files.
- [Audit log detections](Audit-Log): attacks on the Kubernetes API.
- [Reachability](Reachability): how a package is marked loaded or dormant.
- [Vulnerability matching](Vuln-Matching): the API, the cache, retries.
- [Node stack](Node-Stack): k3s, containerd and kernel versions.
- [Known limits](Known-Limits).

**Reference**
- [Permissions and RBAC](Deployment): what k3sec needs, and why.
- [SecEvent schema](SecEvent-Schema): the JSON of every event.
- [Tool API](Tool-API): the contract between k3sec and mlab-agent.
- [Package sources](Package-Sources): package managers, lockfiles, distros.
- [Troubleshooting](Troubleshooting).

**Contribute**
- [Development](Development): build, tests, the test lab.
- [Architecture](Architecture): the crates and the pipelines.

> This wiki is generated from the [`wiki/`](https://github.com/mlab-sh/k3sec/tree/main/wiki)
> folder in the repo and synced automatically. Edit the markdown there, not here.
