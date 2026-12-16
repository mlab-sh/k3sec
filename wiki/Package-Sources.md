# Package sources

*Reference: which package managers, lockfiles and distros k3sec reads.*

Everything is read from the **live** container filesystem, through
`/proc/<pid>/root` of one of the container's processes: no registry pull, no
access to containerd snapshots, nothing to configure. Files added at runtime in
that container are seen too.

## Distro detection

`/etc/os-release`, falling back to `/usr/lib/os-release`. It decides the
vulnerability ecosystem and the purl `distro` qualifier:

| `ID` | Ecosystem (matching) | purl | Lab image |
|------|----------------------|------|-----------|
| `debian` | `Debian:<major>` | `pkg:deb/debian/...&distro=debian-12` | nginx, redis, httpd (12), python:3.12-slim (13) |
| `ubuntu` | `Ubuntu:<ver>:LTS` (even year `.04`), else `Ubuntu:<ver>` | `pkg:deb/ubuntu/...` | |
| `alpine` | `Alpine:v<major.minor>` | `pkg:apk/alpine/...&distro=alpine-3.19.9` | alpine:3.19, local-path-provisioner (3.21) |
| `rocky` | `Rocky Linux:<major>` | `pkg:rpm/rocky/...` | rockylinux:9-minimal |
| `almalinux` | `AlmaLinux:<major>` | `pkg:rpm/almalinux/...` | |
| anything else | not matched (warning) | inventoried | |

Distroless images report `PRETTY_NAME="Distroless"` with `ID=debian`.

## OS packages

| Manager | Read from | Files per package | Notes |
|---------|-----------|-------------------|-------|
| **dpkg** | `/var/lib/dpkg/status` | `info/<pkg>.list`, `info/<pkg>:<arch>.list` | only `Status: … installed`; `Source:` kept (`bash (5.2.15-2)` gives source name **and** version) |
| **dpkg, distroless** | `/var/lib/dpkg/status.d/<pkg>` | `status.d/<pkg>.md5sums` | coredns on the lab |
| **apk** | `/lib/apk/db/installed` | `F:` directory + `R:` files | `o:` origin = source package |
| **alpm** (pacman, Arch) | `/var/lib/pacman/local/*/desc` | `files` (`%FILES%`) | `%BASE%` = source package; inventoried and in the SBOM, not matched (no Arch advisory feed) |
| **rpm** | `/var/lib/rpm/rpmdb.sqlite`, `/usr/lib/sysimage/rpm/rpmdb.sqlite`, Berkeley DB `/var/lib/rpm/Packages`, NDB `Packages.db` (openSUSE / SLES) | header `DIRNAMES` / `BASENAMES` / `DIRINDEXES` | build with `--features rpm`; source package from `SOURCERPM`; epoch kept; `gpg-pubkey` skipped |
| **BusyBox, no package db** | `/bin/busybox` | the binary itself | version from its `BusyBox vX.Y.Z` banner, matched by CPE; only when the image has no package database (official Prometheus images) |
| **Runtimes built from source** | `/usr/local/lib/libpython3.*`, `/usr/local/bin/{node,php,perl,redis-server}`, `libphp`, `libruby`, `/usr/local/apache2/bin/httpd`, `/opt/java/openjdk/release`, `/usr/local/go/VERSION` | the files found | version from the binary's own string (`node.js/v22.23.4`, `X-Powered-By: PHP/8.3.36`…), matched by CPE (Go as `stdlib`); a file a package owns is left to it. 18 of 45 audit images |

Distro advisories are filed against the **source** package: Debian tracks
`openssh`, not `openssh-server`; `libssl3` is matched as `openssl`, `libc6` as
`glibc`. k3sec matches on the source name and version, and keeps the binary
name in the purl with an `upstream=` qualifier:

```text
pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl
```

**rpm and the magic link.** SQLite canonicalizes the path of the database it
opens, and `/proc/<pid>/root` is a magic link whose target reads as `/`: opened
in place, it would open the *host's* rpmdb. k3sec copies the database (bounded
to 64 MiB) to a temp file and opens the copy read-only (`immutable=1`). The
Berkeley DB hash rpmdb (EL7 / EL8) is parsed directly: its values are the same
header blobs, read from their overflow pages. So is the NDB rpmdb of openSUSE
and SLES (`Packages.db`: slots pointing at blobs).

Without `--features rpm`, an rpm image is listed with a warning (real output,
default build):

```text
docker.io/library/rockylinux:9-minimal (sha256:305de618a568)  Rocky Linux 9.3 (Blue Onyx)
  pods: demo/rocky/rocky
  packages: 0 OS (0 loaded, 0 dormant), 0 language deps · 8 mapped files
  ! rpm-based image: OS packages not inventoried (build k3sec with `--features rpm`)
```

With it: `118 OS (7 loaded, 111 dormant)`.

Package databases over 64 MiB are refused (corrupt or hostile).

## Language dependencies (best effort)

A bounded walk of the usual app directories: `/app`, `/usr/src/app`, `/srv`,
`/opt`, `/home`, `/root`, `/var/www`, `/workspace`, `/code`, `/usr/local/bin`,
`/usr/local/lib`, the PATH directories and `/usr/local/go` (for Go and Rust
binaries, read by their build info section only), plus the working directory of each container process (`/var/lib/ghost`, `/usr/src/redmine`). Depth 6, 200 000 directory entries in total, symlinks not
followed, `.git` / `__pycache__` / `.cache` / `testdata` skipped, and the Go
toolchain's own sources (`/usr/local/go/src`): their `go.sum` lists what the
toolchain was built with, covered by its `stdlib` version. `node_modules` is read
through its hidden `node_modules/.package-lock.json` (npm ≥ 7) when there is
one; otherwise (Yarn, npm's global tree) through each module's `package.json`,
scoped and nested ones included, 20 000 modules at most (Ghost: 2 301).

| File | Ecosystem | What is read |
|------|-----------|--------------|
| `package-lock.json`, `npm-shrinkwrap.json`, `node_modules/.package-lock.json` | npm | v2/v3 `packages` (links skipped), v1 nested `dependencies` |
| `yarn.lock` | npm | v1 and berry |
| `Cargo.lock` | crates.io | `[[package]]` with a `source` (workspace members skipped) |
| `go.sum` | Go | `module version`, deduplicated |
| `requirements.txt` | PyPI | `==` pins only (extras, markers, comments stripped) |
| `poetry.lock` | PyPI | `[[package]]` |
| `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` | PyPI | `Name` / `Version`; `RECORD` lists the files, a mapped `.so` makes the distribution **loaded**. Inside `site-packages` only these are read (Home Assistant: 1 627 distributions) |
| `composer.lock` | Packagist | `packages` + `packages-dev` |
| `Gemfile.lock` | RubyGems | top-level `GEM` specs, the platform suffix dropped (`2.3.2-x86_64-linux` is `2.3.2`); when installed gems are found, only the entries installed (a lockfile also names its `development` / `test` groups). An installed gem's own `Gemfile.lock` is ignored |
| `*.deps.json` (apps, `/usr/share/dotnet/shared/*`) | NuGet | `libraries` of type `package` and `runtimepack`: the .NET and ASP.NET Core runtimes themselves |
| PEAR `.registry/*.reg` | Packagist | as `pear/<name>`, the name advisories use (`pear/archive_tar`) |
| WordPress `wp-includes/version.php` | CPE | the core (`wordpress:wordpress`); plugins from `wp-content/plugins/<slug>/<slug>.php` headers are listed, not matched |
| Bitnami `/opt/bitnami/*/.spdx-*.spdx` | Bitnami | the components Bitnami compiled (PostgreSQL, PostGIS, GEOS…), build revision dropped |
| `specifications/*.gemspec` | RubyGems | installed gems, `default/` included (Ruby's own): the `# stub:` line. `ruby:3.3`: 86, as syft |
| **Go binaries** | Go | build info (Go ≥ 1.18): every module **and** the Go `stdlib` version |
| **Rust binaries** (`cargo auditable`) | crates.io | the `.dep-v0` section (zlib JSON): every registry crate (`uv`: 481, a conda extension: 514). Rust libraries a distro package ships (`librav1e`) are left to the package |
| **Java archives** (`.jar`, `.war`, `.ear`, `.hpi`, `.jpi`) | Maven | `META-INF/maven/<group>/<artifact>/pom.properties`, in the archive and in the archives it nests, two levels deep (`BOOT-INF/lib/`, `WEB-INF/lib/`). Jenkins plugins: `Group-Id` / `Short-Name` / `Plugin-Version` of the manifest. Without either, the file name and `Implementation-Version` / `Bundle-Version`; the group from a short list of projects that publish no `pom.properties` (Spring, Ant, Groovy, Guice, JNA, dom4j, Lucene, Elasticsearch, Kotlin), else listed without a group and not matched. Spring Boot app: Spring4Shell (`CVE-2022-22965`) found this way |

Lockfiles over 32 MiB are skipped. Go build info and Java archives are read
from what runs first (`/proc/<pid>/exe`, and the jars a JVM holds open in
`/proc/<pid>/fd`, which are therefore **loaded**), then from executables and
archives met in the walk, 2 048 at most. Of an ELF only its `.go.buildinfo`
or `.dep-v0` section is read, whatever the binary's size (Vault: 550 MiB, 496 modules);
other files are read whole, 256 MiB at most. A jar without
`pom.properties` is not identified: Tomcat's own `catalina.jar` and the like.

On the lab:

| Image | Language deps | From |
|-------|---------------|------|
| alpine-app | `lodash 4.17.20`, `express 4.17.1` | `/app/package-lock.json` |
| redis | `stdlib 1.18.2`, `github.com/moby/sys/user v0.1.0`, `golang.org/x/sys v0.13.0` | `/usr/local/bin/gosu` |
| coredns | 162 | the `coredns` binary |
| local-path-provisioner | 55 | its binary |

Language deps are [`unknown`](Reachability#why-language-deps-are-unknown), except the Go modules of a running binary, which are `loaded`.

## purls

| Ecosystem | purl |
|-----------|------|
| npm | `pkg:npm/%40babel/core@7.24.0`, `pkg:npm/lodash@4.17.20` |
| crates.io | `pkg:cargo/serde@1.0.197` |
| Go | `pkg:golang/github.com/gin-gonic/gin@v1.9.1`, `pkg:golang/stdlib@1.18.2` |
| PyPI | `pkg:pypi/django-rest-framework@3.15.1` (PEP 503 normalized) |
| Packagist | `pkg:composer/symfony/http-kernel@6.4.3` |
| RubyGems | `pkg:gem/rails@7.1.3` |
| dpkg | `pkg:deb/debian/<name>@<ver>?arch=…&distro=…[&upstream=<src>]` |
| apk | `pkg:apk/alpine/<name>@<ver>?arch=…&distro=…[&upstream=<origin>]` |
| rpm | `pkg:rpm/rocky/<name>@<ver>-<rel>?arch=…&distro=…[&epoch=…][&upstream=<src>]` |

Qualifiers are sorted, values percent-encoded (`+` → `%2B`; `:` kept, as in
Debian epochs).

## Deduplication

Containers are grouped by image **digest** (from `containerStatus.imageID`):
10 pods of one image are one inventory. The [cache](Vuln-Matching#cache) is
keyed by digest as well.
