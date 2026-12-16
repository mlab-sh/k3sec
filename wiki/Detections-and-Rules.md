# Detections and rules

*For security teams: what k3sec flags as suspicious on its own, and how to
add your own rules or silence noise.*

k3sec detects in three places:

| Where | What | Page |
| --- | --- | --- |
| The kernel (`--ebpf`) | suspicious programs, escapes, privilege escalation, secret reads, cryptominers | this page, and [eBPF probe](eBPF-Probe) |
| Files and memory (`--rules`) | YARA rules on what runs and what is dropped | [YARA detection](YARA-Detection) |
| The API server's audit log (`--audit-log`) | attacks on the cluster: anonymous access, `cluster-admin` granted, privileged pods… | [Audit log detections](Audit-Log) |

On top of all three, your own rules (`--detect`) can raise, tag or drop any
event. With mlab, the workspace chooses what is on, within the node's
[policy](Install-with-Helm#the-policy).

## Built-in detections

| Detection | Event | How |
|-----------|-------|-----|
| **Ancestry** | `exec`: "exec /bin/sh (sh) by nginx", `ppid`, `ancestry` = `nginx > sh` | the parents of the process in its container, read from `/proc/<pid>/stat` (8 at most, up to the container's first process) |
| **Fileless, deleted, hidden, temp dir** | `exec` with `exec_anomaly` = `fileless` / `deleted` (critical), `hidden` / `temp_dir` (warning) | the exe link: `/memfd:…` (runc's own `runc_cloned` memfd excepted), `(deleted)`, a dotted path component, `/tmp`, `/dev/shm`, `/var/tmp`. Drift, when it applies too, names the event |
| **Drift** | `exec`, critical, `drift=true`, "a binary not in the image" | the file run is in the container's writable layer: added or changed after the container started |
| **Cryptominer** | the event's kind, severity raised, `cryptominer` = the reason | a DNS query for a mining pool (supportxmr, nanopool, moneroocean, c3pool, 2miners, f2pool, unmineable…) or the exec of a miner (xmrig, cpuminer, t-rex, lolminer…): critical; a connect to a stratum port (3333, 4444, 5555, 7777, 14444…): warning. A renamed miner: `rules/cryptominer.yar` |
| **Container escape** | `escape`, critical | a write to a cgroup `release_agent`, `core_pattern` or `modprobe`; a connect to the runtime's socket (`docker.sock`, `containerd.sock`…); a new mount of the cgroup tree, `debugfs`, `securityfs`, `bpf` or a disk filesystem |
| **Privilege escalation** | `privesc`, critical | a non-root process that becomes root (setuid binary, setuid call) |
| **Secret read** | `secret_read`, warning | service account tokens, `/etc/shadow`, `/etc/kubernetes/`, kubelet PKI, `.ssh`, `.aws`, `.kube`, `.docker`, gcloud and Azure credentials |

Each event carries the MITRE ATT&CK techniques it is evidence of, in `mitre`:
drift `T1105`, fileless `T1620`, deleted binary `T1070.004`, hidden path
`T1564.001`, service account token read `T1528`, other credentials
`T1552.001`, escape `T1611`, privilege escalation `T1548.001`, cryptominer
`T1496`.

## Your own rules (`--detect`)

`watch --detect <file|dir>` runs your rules on every event (eBPF, logs,
Kubernetes events, audit, YARA, vulnerabilities). A rules file is JSON, with
one [CEL](https://cel.dev) condition per rule. A rule that matches can:

- raise the event's severity,
- add MITRE ids to `mitre` and its name to `rule`,
- or, with `"drop": true`, drop the event. Use it to keep a node quiet.

```json
{"rules": [
  {"name": "shell-reads-token",
   "when": "kind == 'secret_read' && meta.comm in ['cat', 'sh'] && payload.path.contains('serviceaccount')",
   "severity": "critical", "mitre": ["T1059.004"]},
  {"name": "shell-under-nginx",
   "when": "kind == 'exec' && meta.ancestry.contains('nginx') && meta.comm in ['sh', 'bash']",
   "severity": "critical", "mitre": ["T1059.004"]},
  {"name": "quiet-dns", "when": "kind == 'dns' && namespace == 'kube-system'", "drop": true}
]}
```

```bash
sudo k3sec watch --ebpf --detect ./my-rules/
```

In a condition you can use: `source` (`ebpf`, `yara`, `vuln`, `k8s-event`,
`k8s-log`, `k8s-audit`), `kind`, `severity`, `namespace`, `object`,
`message`, `meta` (the event's `metadata`) and `payload`. The fields are in
[SecEvent schema](SecEvent-Schema). A condition on a key the event does not
have is false.

Rules load at start: a broken file stops k3sec from starting. While running,
k3sec checks the files every 2 seconds and reloads them when one changes. A
broken edit is logged, and the rules in force stay.

To print only what matters: `--min-severity warning` (applied after
`--detect`).
