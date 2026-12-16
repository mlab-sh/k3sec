# Known limits

*For everyone: what k3sec does not see yet, and how it shows up. Read this before trusting a "0 vulns".*

## Reachability

- **A snapshot.** `/proc/<pid>/maps` is read once per inventory (plus exec
  events since k3sec started, with `watch --vulns --ebpf`). A library
  `dlopen()`ed later is missed until the next run. A dedicated eBPF `mmap` hook
  is planned.
- **Package granularity.** A loaded `libssl3` makes all of its CVEs "loaded",
  including ones in functions the app never calls.
- **Language deps are `unknown`.** Interpreted code isn't visible in maps.
  Go modules are the exception: those of a running binary are `loaded`.

## Inventory

- **Binaries no package owns.** Runtimes built from source are recognized by
  their version string (Python, Node.js, PHP, Ruby, Perl, httpd, Redis), the
  JDK by its `release` file and the Go toolchain by its `VERSION`, at the paths
  the official images use (`/usr/local`, `/opt/java/openjdk`). Elsewhere, or
  for other software built from source, only the libraries it loads are seen.
  Go binaries are the exception, through their build info.
- **Java archives without Maven metadata.** A jar with no `pom.properties` is
  named from its file and manifest; its CVEs are matched only when its group
  is known (a short built-in list), never guessed. Tomcat's `catalina.jar`
  and the Elastic APM agent's internal plugins stay unmatched.
- **Python outside the walked roots.** Distributions are read from their
  `dist-info` / `egg-info` under the usual roots (`/usr/local/lib`, `/opt`,
  `/home`…); a virtualenv elsewhere is missed. Pure-Python code is never
  "loaded" (imports are not mapped): only distributions with a mapped C
  extension are.
- **Bounded lockfile search.** Usual app dirs and the processes' working directories, depth 6, 200 000 entries,
  32 MiB per lockfile, 2 048 binaries (Go, Rust) and Java archives. `node_modules` is read through its
  hidden lockfile, else module by module (20 000 at most).
- **rpm**: `rpmdb.sqlite` (EL9+, Fedora, Hummingbird) and the Berkeley DB
  `Packages` (EL7 / EL8) and NDB `Packages.db` (openSUSE / SLES), only with `--features rpm`. Go build info: Go ≥ 1.18.
- **One root per image.** An image is inventoried from one of its containers;
  runtime changes in the other containers of the same digest are not seen.
- **Node-local.** Only containers with a process on this host: one k3sec per
  node.

## Matching

- **Distros**: Debian, Ubuntu, Alpine, Rocky, Alma, RHEL / UBI, Hummingbird
  Wolfi (Chainguard's public images), openSUSE Leap and Tumbleweed are matched
  (SLES has no feed) (Red Hat streams from the image's `CPE_NAME`; RHEL
  8/9 ask both `baseos` and `appstream`). Oracle Linux has no feed of its own
  and is matched against RHEL advisories, with a warning. Others are
  inventoried with a warning and their OS packages not matched. CentOS
  Stream has no advisory feed: OKD's own images (SCOS) are inventoried, their
  OS packages not matched (OpenShift's, on RHEL / UBI, are).
- **Red Hat: fixed CVEs only.** The Red Hat feed holds errata (RHSA/RHBA), so
  a CVE Red Hat has not fixed yet (`not-fixed`, `wont-fix` in its VEX) is not
  reported: a patched `ubi9-minimal` shows 0 where grype lists 212 unfixed.
- **Kernel headers are not matched.** `linux-libc-dev`, `linux-headers` and
  `kernel-headers` describe the kernel an image was built against, not the
  one running (the node's, `--match-kernel`); matched, they carried every
  kernel CVE (golang:1.23: 7 126 findings, 1 075 without them). They stay in
  the inventory and the SBOM, counted as unmatched.
- **Source-package noise.** Distro advisories are filed per source package:
  one dormant source can still bring many CVEs. `--only-loaded` cuts it.
- **Enrichment budget.** A CVSS v3 vector in the advisory is scored locally
  (most Debian, Red Hat and GHSA records carry one). Per-CVE lookups (CVSS for
  the rest, EU KEV) are capped at 800 per run, loaded code first; beyond, the
  advisory's severity stays (often `unknown` for Debian). httpd 2.4.57: 8 723
  unscored CVEs out of 9 698 before local scoring, 2 069 after. KEV (CISA)
  covers every CVE through the bulk catalogue; EU KEV only enriched CVEs.
- **Kernel** only with `--match-kernel`, by upstream version: NVD's CPE data
  ignores distro backports (9826 hits for `6.8.0`).
- **Anonymous API tier**: 512 packages per request, one scan every 10 s, per
  client IP: every node of a DaemonSet spends it on its own, even for an image
  another node already matched. `vulns` batches all images into as few
  requests as possible and waits out cooldowns; `watch --vulns` matches each
  new image as it appears and, when the quota still refuses it, says the image
  is not checked (a warning) and matches every such image again in one batch
  every 5 minutes. Set `MLAB_API_KEY` on clusters of more than a few nodes.
- **Loose version ordering** to pick a fixed version among ranges: the API has
  already decided what is affected, but a `fixed` hint may be off for exotic
  version schemes.

## Live stream

- `watch --vulns` reports pods, not the [node stack](Node-Stack).
- **YARA on exec scans the executable** (`/proc/<pid>/exe`): a script is
  scanned as its interpreter (`/bin/busybox`), not as the script's text.
- **Nodes inside containers (k3d, kind, k3s in Docker).** The node's PID
  namespace is not the kernel's, so the PIDs eBPF reports don't exist in the
  node's `/proc`. Events reach their pod through the cgroup id, and k3sec
  renumbers the process as the newest of its container with the same name: a
  best guess when two such processes run at once. On a real node (or VM),
  `hostPID` is the kernel's namespace and the PIDs are exact.
- **cgroup v1 nodes** (OpenShift before 4.14 kept v1 by default): eBPF
  events reach their pod through `/proc/<pid>/cgroup` only, and the DNS / UDP
  program, attached to the cgroup v2 root, is off.
- **tracefs** is mounted on the node at `/sys/kernel/tracing` by systemd and
  Talos (not by Talos in Docker, `talosctl cluster create`); the DaemonSet
  mounts it from there. Without it, exec events come from a raw tracepoint
  (attached by name) and the path is read from `/proc/<pid>/exe`: a process
  gone before that reads `exec <name> (path unknown: process gone)`.
