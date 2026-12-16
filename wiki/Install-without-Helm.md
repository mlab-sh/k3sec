# Install without Helm

*For cluster admins who cannot use Helm. Same result as
[Install with Helm](Install-with-Helm), with a plain manifest.*

[`deploy/kubernetes/k3sec.yaml`](https://github.com/mlab-sh/k3sec/blob/main/deploy/kubernetes/k3sec.yaml)
is rendered from the Helm chart. It holds the namespace, RBAC, the policy
ConfigMap and the DaemonSet.

## Install

**1. Get your code and fingerprint.** In [siem.mlab.sh](https://siem.mlab.sh),
go to **Agents → Enrol an agent → Kubernetes**. Note the enrolment code and the
mlab key fingerprint shown with it.

**2. Download the manifest.**

```bash
curl -fsSLO https://raw.githubusercontent.com/mlab-sh/k3sec/main/deploy/kubernetes/k3sec.yaml
```

**3. Edit two things in `k3sec.yaml`:**

- `MLAB_FINGERPRINT`: replace `<fingerprint shown with the code>` with your
  fingerprint.
- In the `k3sec-policy` ConfigMap, `upload_hosts`: replace the placeholder
  with the upload host shown in mlab's policy editor. The rest of the policy
  is explained in [Install with Helm](Install-with-Helm#the-policy).

**4. Create the namespace, the code's Secret, and apply.**

```bash
kubectl create namespace k3sec
kubectl -n k3sec create secret generic k3sec-enroll --from-literal=code=<code>
kubectl apply -f k3sec.yaml
```

Check:

```bash
kubectl -n k3sec get pods -o wide
```

You can delete the Secret once every node shows up in the workspace.

## Update

Download the manifest of the new version, make the same two edits, and
`kubectl apply -f k3sec.yaml` again. Never edit the pods in place. Nodes keep
their enrolment.

## Uninstall

```bash
kubectl delete -f k3sec.yaml
```

Each node keeps its agent keys in `/var/lib/mlab-agent`. Delete that folder
on the nodes if you will not enrol them again.

## OpenShift, OKD, MicroShift

OpenShift's default SCC refuses the pod. Apply k3sec's SCC with the manifest:

```bash
oc create namespace k3sec
oc -n k3sec create secret generic k3sec-enroll --from-literal=code=<code>
oc apply -f k3sec.yaml -f https://raw.githubusercontent.com/mlab-sh/k3sec/main/deploy/openshift/scc.yaml
```

Check which SCC the pods got:

```bash
oc -n k3sec get pods -o custom-columns=POD:.metadata.name,SCC:.metadata.annotations.openshift\.io/scc
```

The SCC (`k3sec`) is for the `k3sec:k3sec` service account only. It grants
the DaemonSet's host access and capabilities, not the `privileged` SCC: no
privileged container, no host network or IPC. SELinux needs nothing extra.

## Without mlab

The same image runs k3sec on its own. Use a privileged DaemonSet
(`hostPID: true`, `privileged: true`) with the RBAC from
[Permissions and RBAC](Deployment#rbac), and these arguments:

```yaml
command: ["/usr/bin/k3sec"]
args: ["watch", "--vulns", "--ebpf", "--rules", "/usr/share/k3sec/rules", "-o", "json"]
env:
  - name: NODE_NAME
    valueFrom: { fieldRef: { fieldPath: spec.nodeName } }
```

Events come out as JSON lines on stdout, for your log collector.

Problems: see [Install with Helm → Troubleshooting](Install-with-Helm#troubleshooting).
