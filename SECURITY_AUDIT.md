# Wendy release security review

## Public commit preparation — 2026-12-09

The Wendy Compose data volume was deleted and recreated. This removed saved
reports, response artifacts, scan indexes, configured API keys, caches, and the
previous account record. The new volume contains only a fresh setup-required
account record and the public Tranco database. It has no scan database,
artifact files, or API key settings file. The temporary NemesIIS and IIS2BLEED
example reports, local preview containers, and the IIS2BLEED lab certificate
key were also removed.

The tracked working tree and all reachable Git blobs were checked for private
key blocks, common live API token formats, credential-bearing URLs, previous
scan domains, and local user paths. No live credential or private path was
found. The credential-bearing URLs are synthetic test cases, the literal
password in the UI is the documented `infected` archive password, and email
addresses in the SBOM are upstream package supplier metadata. Local report
archives, capture files, settings, and account records are now excluded by
both Git and Docker ignore rules.

The current IIS2BLEED branch passed 218 container tests (one skipped), including
offline report evidence checks. A separate isolated HTTP/2 fixture scan also
succeeded. The fixture was synthetic and was not included in the source tree
or image.

The dated review below records the earlier 0.0.2 image audit; its dependency
findings have not been reclassified by this privacy reset.

Checked 2026-12-03 UTC against the local Linux/amd64 image and source tree.
The container SBOM and exact image SHA-256 are in
[CONTAINER-SBOM.cdx.json](CONTAINER-SBOM.cdx.json) and
[CONTAINER-HASHES.md](CONTAINER-HASHES.md).

## Checks

| Check | Result |
| --- | --- |
| Full container test suite | 207 passed |
| `pip-audit` on `requirements.txt` | 18 resolved Python dependencies; no known vulnerabilities |
| Bandit on `wendy/` | No high-severity findings; medium findings reviewed below |
| Gitleaks on the working tree and Git history | 11 pattern matches: 5 synthetic test tokens, 6 strings in bundled malware detection rules; no live credential found |
| Trivy secret scan on the source tree | No findings |
| Trivy configuration scan | The missing Dockerfile health check was fixed; Compose also defines one |
| Trivy vulnerability scan on the container SBOM | 119 high or critical package matches, down from 241 before image hardening |

## Changes made

- Removed the previous Docker data volume containing all scan reports, saved
  files, API settings, and the private account state. The newly created volume
  has no scan database or artifact directory. Wendy generated a fresh default
  account record on startup.
- Pinned the current Python base image digest. Replaced the Zeek development
  bundle with `zeek-8.0-core`, installed Suricata 8.0.8 from official Debian
  backports, applied available Debian package upgrades, and removed build tools
  and Xvfb from the runtime image. The SBOM now has 263 components instead of
  346. The traffic tools and all 207 tests run in the reduced image.
- Disabled Suricata's disk rule cache for offline analysis in the read-only
  container. Replaced two assertions used in service code with explicit checks.
- Fixed a delayed hash navigation event that could clear offline report search
  results. The offline report test now covers the event.

## Remaining findings

The 119 Trivy matches comprise 115 high and 4 critical. Trivy still assigns 22
matches to Suricata because its Debian stable advisory status describes the
older 7.0.10 package, even though Wendy installs the 8.0.8 backport. Debian
identifies the three critical Suricata matches as fixed by 8.0.7 or earlier:
[CVE-2026-57228](https://security-tracker.debian.org/tracker/CVE-2026-57228),
[CVE-2026-94083](https://security-tracker.debian.org/tracker/CVE-2026-94083), and
[CVE-2026-94084](https://security-tracker.debian.org/tracker/CVE-2026-94084).
The other Suricata matches should be assessed by affected version before
being treated as open vulnerabilities. The
[Suricata 8.0.8 release](https://suricata.io/2026/10/29/suricata-8-0-8-released/)
includes further security fixes.

The other 97 matches are in Debian runtime packages. One critical match,
[CVE-2026-6653 in libxml2](https://security-tracker.debian.org/tracker/CVE-2026-6653),
remains open in Debian 13's `libxml2` package. Chromium's graphics library
depends on that ABI. Debian backports provides the newer `libxml2-16` ABI,
which does not replace this package. The newer Mesa backport still depends on
`libllvm19`, which requires the old `libxml2` ABI, so it does not remove the
affected library. Trivy lists no fixed Debian 13 version
for the remaining matches in this image. We did not substitute incompatible
packages or suppress scanner results. Continue to refresh the base image and
recheck Debian security updates before release.

Bandit's medium findings concern `tempfile` calls using the container's
private `/dev/shm` tmpfs, the server listening on all container interfaces
while Compose publishes only `127.0.0.1:3737`, and SQL statements assembled
from fixed clauses or generated `?` placeholders with bound values. The
default `wendy` / `admin123` setup credential is intentional; Wendy requires
changing it before reports and scanning unlock. These findings remain visible
to automated scanners.

The SBOM scan covers packages represented in the generated inventory. It does
not prove that every bundled binary or code path is free of vulnerabilities.
