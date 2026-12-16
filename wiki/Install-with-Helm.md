# Install with Helm

*For cluster admins who want k3sec on every node, connected to an mlab
workspace. This is the recommended way.*

## What you get

One pod per node, from the image `ghcr.io/mlab-sh/k3sec` (amd64). The pod
holds k3sec, mlab-agent 1.1.0 and the YARA rules. mlab-agent connects the node
to your workspace on [siem.mlab.sh](https://siem.mlab.sh). k3sec only talks to
the Kubernetes API. What it sees shows up in the workspace's **Cluster** tab.

You need Helm 3.8 or later (for `oci://` charts) and `kubectl` access as a
cluster admin.

## Install in two steps

**1. Get your values file and code.** In [siem.mlab.sh](https://siem.mlab.sh),
open your workspace, then **Agents → Enrol an agent → Kubernetes**. Save the
`k3sec-values.yaml` it gives you, and copy the enrolment code.

**2. Run the command siem shows.** It looks like this:

```bash
helm upgrade --install k3sec oci://ghcr.io/mlab-sh/charts/k3sec -n k3sec --create-namespace -f k3sec-values.yaml --set mlab.code=<code>
```

Check that every node has a running pod:

```bash
kubectl -n k3sec get pods -o wide
```

The nodes then show up in the workspace.

The code enrols up to the number of nodes it was made for, for 24 hours. Each
node enrols once and keeps its keys on the node (`/var/lib/mlab-agent`), never
in a Secret. A restarted pod reuses them.

## GitOps (Argo CD, Flux)

Keep the code out of your values file. Put it in a Secret with the key
`code`, and give the Secret's name to the chart:

```bash
kubectl create namespace k3sec
kubectl -n k3sec create secret generic k3sec-enroll --from-literal=code=<code>
helm upgrade --install k3sec oci://ghcr.io/mlab-sh/charts/k3sec -n k3sec -f k3sec-values.yaml --set mlab.existingSecret=k3sec-enroll
```

In Argo CD or Flux, set `mlab.existingSecret: k3sec-enroll` in the values.
You can delete the Secret once every node shows up in the workspace.

## Values

siem fills in `mlab.server`, `mlab.fingerprint` and `policy` for you. The
full list is in
[`deploy/helm/k3sec/values.yaml`](https://github.com/mlab-sh/k3sec/blob/main/deploy/helm/k3sec/values.yaml).

| Value | Default | What it is |
| --- | --- | --- |
| `mlab.server` | `https://siem.mlab.sh` | Where workspaces and enrolment live. |
| `mlab.fingerprint` | empty, **required** | The mlab key fingerprint siem shows with the code. The agent refuses to enrol with a server that does not hold this key. |
| `mlab.code` | empty | The enrolment code. The chart stores it in the Secret `k3sec-enroll`. |
| `mlab.existingSecret` | empty | Or: the name of your own Secret with the key `code`. Set `mlab.code` or this, not both. |
| `policy` | see the file | The node's local policy: what mlab may turn on, at most. Changing it restarts the pods. See [below](#the-policy). |
| `podSecurityLabel` | `true` | Labels the namespace Pod Security `privileged` before install (a short Job using `registry.k8s.io/kubectl`). Set `false` on OpenShift. |
| `image.repository` | `ghcr.io/mlab-sh/k3sec` | |
| `image.tag` | empty | Empty means the chart's version. |
| `resources` | requests 50m CPU, 128Mi; limit 512Mi | |
| `nodeSelector` | `{}` | |
| `tolerations` | every taint | Runs on every node, control plane included. |
| `affinity` | skips Fargate and virtual-kubelet nodes | Those nodes have no host to watch. |

### The policy

The `policy` value is the node's ceiling. mlab picks k3sec's settings from
the workspace and pushes them live, but never beyond this:

```toml
[tools.k3sec.settings]
allow_k8s_events = true
allow_logs = false        # pod logs stay in the cluster, whatever mlab asks
allow_ebpf = true
allow_rules = true
allow_vulns = true
namespaces = []           # empty: all; otherwise mlab can only narrow this list
rulesets = ["/usr/share/k3sec/rules"]
allow_remote_rules = false
```

`upload_hosts` is where inventories and SBOMs go, and nowhere else. siem sets
it in your values file.

## Update

Always update with `helm upgrade`. Never edit the DaemonSet or the pods in
place. Nodes keep their enrolment.

```bash
helm upgrade k3sec oci://ghcr.io/mlab-sh/charts/k3sec -n k3sec --reuse-values --set image.tag=<version>
```

Versions are on the [releases page](https://github.com/mlab-sh/k3sec/releases).

## Uninstall

```bash
helm uninstall k3sec -n k3sec
kubectl delete namespace k3sec
```

Each node keeps its agent keys in `/var/lib/mlab-agent`. Delete that folder
on the nodes if you will not enrol them again, and remove the nodes from the
workspace in siem.

## Troubleshooting

Read the logs first:

```bash
kubectl -n k3sec logs ds/k3sec
```

**`helm` fails with `mlab.fingerprint is required`.** Use the values file
siem gave you, or set `--set mlab.fingerprint=<fingerprint>`.

**A pod stays `Pending` on some nodes.** EKS Fargate and virtual-kubelet
nodes have no host for k3sec to watch. The chart skips them on purpose. GKE
Autopilot refuses `hostPID`: k3sec cannot run there.

**The DaemonSet has 0 pods, with a Pod Security error.** The namespace must
be labelled `privileged` (k3sec needs `hostPID` and a few capabilities).
Keep `podSecurityLabel=true`, or label it yourself:

```bash
kubectl label namespace k3sec pod-security.kubernetes.io/enforce=privileged pod-security.kubernetes.io/warn=privileged --overwrite
```

**`inventory needs root` in the logs, on Ubuntu, Debian or SUSE nodes.**
AppArmor blocks the read. The chart already sets
`appArmorProfile: Unconfined`, which needs Kubernetes 1.30 or later. On older
clusters, see [Troubleshooting](Troubleshooting#inventory-needs-root).

**OpenShift, OKD, MicroShift: 0 pods, `unable to validate against any
security context constraint`.** Apply k3sec's SCC first, and let OpenShift
manage the namespace labels:

```bash
oc apply -f https://raw.githubusercontent.com/mlab-sh/k3sec/main/deploy/openshift/scc.yaml
helm upgrade --install k3sec oci://ghcr.io/mlab-sh/charts/k3sec -n k3sec --create-namespace -f k3sec-values.yaml --set mlab.code=<code> --set podSecurityLabel=false
```

The SCC is for the `k3sec` service account only. It grants the DaemonSet's
host access and capabilities, not the `privileged` SCC.

More errors: [Troubleshooting](Troubleshooting). What the pod is allowed to
do: [Permissions and RBAC](Deployment).
