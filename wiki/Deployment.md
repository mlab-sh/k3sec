# Permissions and RBAC

*Reference for cluster and security admins: what k3sec needs, and why. To
install, go to [Install with Helm](Install-with-Helm) or
[Install without Helm](Install-without-Helm).*

## What each mode needs

| Mode | Privileges | Where |
|------|------------|-------|
| `watch`, `watch --logs` | a kubeconfig with the RBAC below | anywhere |
| `watch --ebpf`, `--rules` | root, or `CAP_BPF` + `CAP_PERFMON` | on each node |
| `inventory`, `vulns`, `watch --vulns` | root, host PID namespace (it reads `/proc/<pid>/root` of containers) | on each node |

The node modes only see containers with a process on their own host. Run one
k3sec per node (the chart does), with `--node` or `$NODE_NAME` set.

Without root, `inventory` and `vulns` stop before touching the cluster:

```text
$ k3sec inventory
error: inventory needs root to read containers' filesystems (/proc/<pid>/root): re-run with sudo, or as a privileged DaemonSet with hostPID
```

## RBAC

Read-only, cluster-wide:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: k3sec
rules:
  - apiGroups: [""]
    resources: ["events"]                 # watch
    verbs: ["list", "watch"]
  - apiGroups: [""]
    resources: ["pods"]                   # watch --logs/--ebpf/--vulns, inventory, vulns
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["pods/log"]               # watch --logs
    verbs: ["get"]
  - apiGroups: [""]
    resources: ["nodes"]                  # vulns: k3s / containerd / kernel versions
    verbs: ["get", "list"]
```

Without `nodes`, `vulns` warns and skips the [node stack](Node-Stack); the
rest works. The chart adds `get` on the `kube-system` namespace: its UID is
the cluster id.

## What the pod runs as

The chart and the manifest give the pod exactly this:

| | |
|---|---|
| RBAC | read-only: the ClusterRole above, plus the `kube-system` namespace |
| Host | `hostPID` (container processes, their `/proc/<pid>/root` and maps) and tracefs, read-only; `/var/lib/mlab-agent` for the node's agent keys (mode 0700) |
| Capabilities | `drop: ALL`, then `BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_PTRACE`, `DAC_READ_SEARCH`, `NET_ADMIN`; no privileged mode, `readOnlyRootFilesystem` |
| AppArmor | `Unconfined`: reading another process's `/proc/<pid>/root` is a ptrace read, which the runtime's default profile (Ubuntu, Debian, SUSE) denies. Ignored where AppArmor is off (Talos, OpenShift) |
| Pod Security | the namespace is labelled `privileged`, because of `hostPID`, `hostPath` and the capabilities. Clusters enforcing `baseline` (Talos, RKE2, some managed clusters) refuse the pod otherwise |
| Network | mlab-agent to mlab (WebSocket) and to the upload host in the policy; k3sec to the API server only |

With mlab, k3sec holds no mlab key and opens no connection of its own:
mlab-agent starts it and owns the only outbound link. mlab can only call what
the node's [policy](Install-with-Helm#the-policy) allows, and k3sec is pinned
to the SHA-256 of the binary in the image. Details: [Tool API](Tool-API).

## Network, standalone

`vulns` and `watch --vulns` call `https://vuln.mlab.sh` (or `--mlab-url`).
Air-gapped: point `--mlab-url` at an on-prem mlab. Inventory, `--sbom` and
everything else need nothing beyond the API server.
