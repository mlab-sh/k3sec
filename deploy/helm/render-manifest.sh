#!/bin/sh
# Writes deploy/kubernetes/k3sec.yaml (the manifest for non-Helm users) from the
# chart, so the two never drift, after setting the chart's version to
# [workspace.package] version. Run it after a version bump or a chart change;
# CI fails when the committed files differ from its output.
set -eu
cd "$(dirname "$0")/../.."

v=$(awk -F '"' '/^\[workspace.package\]/{w=1} w && /^version[[:space:]]*=/{print $2; exit}' Cargo.toml)
sed -i.bak -e "s/^version: .*/version: $v/" -e "s/^appVersion: .*/appVersion: \"$v\"/" deploy/helm/k3sec/Chart.yaml
rm deploy/helm/k3sec/Chart.yaml.bak

{
    cat <<'EOF'
# k3sec with mlab-agent, one pod per node. Generated from the Helm chart
# (deploy/helm/render-manifest.sh): edit deploy/helm/k3sec, not this file.
# With Helm, prefer the chart: see the README, "In a cluster, with mlab".
#
# Before applying:
#   kubectl create namespace k3sec
#   kubectl -n k3sec create secret generic k3sec-enroll --from-literal=code=<enrolment code>
# Then set MLAB_FINGERPRINT (the mlab key fingerprint siem shows with the
# code) and the ConfigMap (upload host, policy ceiling), and apply this file.
# See the wiki's Deployment page.
apiVersion: v1
kind: Namespace
metadata:
  name: k3sec
  labels:
    # hostPID, hostPath and BPF caps: refused where Pod Security enforces
    # `baseline` by default (Talos, RKE2, some managed clusters).
    pod-security.kubernetes.io/enforce: privileged
    pod-security.kubernetes.io/warn: privileged
EOF
    # The Namespace above replaces the chart's labelling hook.
    helm template k3sec deploy/helm/k3sec --namespace k3sec \
        --set podSecurityLabel=false \
        --set mlab.existingSecret=k3sec-enroll \
        --set-string 'mlab.fingerprint=<fingerprint shown with the code>' |
        grep -v "^# Source: " | sed "s/[[:space:]]*$//"
} > deploy/kubernetes/k3sec.yaml
