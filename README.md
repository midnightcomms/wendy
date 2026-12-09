<img src="static/brand.png" alt="Wendy logo" width="160">

# Wendy — Web Evidence Scanner

Wendy visits a public website once, keeps the evidence it observes, and turns
that evidence into searchable reports. It captures the page and loaded files,
DNS and TLS details, browser activity, network traffic, technology clues, and
an evidence-led CycloneDX site SBOM. Wendy also checks saved evidence against
security rules and versioned advisories. The site SBOM describes what Wendy
could observe; it is not a complete inventory of the site's dependencies.

Wendy runs locally with Docker Compose and serves the UI at
<http://127.0.0.1:3737>. It uses one password-protected account and keeps scan
data in a Docker volume. Some enrichment features contact public services;
see [External lookups](#external-lookups).

## Quick start

1. Install Docker Engine with Compose or Docker Desktop, and start Docker.
2. In this repository, run:

   ```sh
   docker compose up --build -d
   ```

3. Open <http://127.0.0.1:3737>. Sign in with **wendy** / **admin123** and
   choose a private password of at least 12 characters when prompted. Reports
   and scanning stay locked until this first-run step is complete.
4. Paste domains, URLs, or text containing them into **New scan**, or upload a
   `.txt` or `.csv` list. Choose a browser profile, Direct or Tor routing, and
   optional open-directory mode. Wendy accepts up to 100 targets per batch and
   runs up to five scan sessions at once.
5. Open a completed scan from **Scan History**. The report links its summary
   to the captured page, files, technologies, security observations, DNS,
   registration, and traffic records. Search across reports from the top bar.
   To keep a portable copy, download **Report archive**, extract the ZIP, and
   open `report.html`.

The first build installs Chromium, Zeek, Suricata from official Debian
backports, Tor, YARA-X, and the pinned Nextron rule snapshot, so it requires
network access and can take time.
Subsequent starts use the built image.

### Release 0.0.2

- **Offline reports:** The Report archive includes a searchable, interactive
  `report.html` with screenshots, HTTP transactions, saved file links, and the
  report's captured findings. It uses cached evidence and makes no live
  requests. `manifest.json` records SHA-256 hashes for exported files.
- **More reliable capture:** Wendy reads the main page from its retained HTTP
  response, bounds browser capture time, and avoids waiting on third-party
  frames while inspecting the page surface.
- **Smaller runtime image:** Wendy uses Zeek's runtime package and a current
  Suricata 8 package, removes build-only tools, and includes an image health
  check. The offline replay worker remains network-isolated.

### Useful commands

```sh
docker compose ps                 # Check both services
docker compose logs -f wendy      # Follow scanner logs
docker compose logs -f replay     # Follow offline replay logs
docker compose stop               # Stop while preserving reports
docker compose start              # Resume the existing containers
docker compose up --build -d      # Rebuild after changing source
docker compose down               # Remove containers, preserve the data volume
```

To check the HTTP service, run `curl -fsS http://127.0.0.1:3737/api/health`.
Deleting the named Docker volume permanently removes the local reports,
artifacts, saved keys, and account state; a regular rebuild does not.

### Verify the container image

[CONTAINER-HASHES.md](CONTAINER-HASHES.md) records the SHA-256 image ID,
available repository digest, layer DiffIDs, and the SHA-256 of the
[CycloneDX container SBOM](CONTAINER-SBOM.cdx.json). With Wendy running,
verify them against the local image and SBOM:

```sh
python3 scripts/write_container_hashes.py --check
```

After rebuilding, regenerate the SBOM first, then its hash record:

```sh
python3 scripts/write_container_sbom.py
python3 scripts/write_container_hashes.py
python3 scripts/write_container_hashes.py --check
```

These commands need Python 3 and Docker access. The SBOM script exports the
image to temporary storage, scans it with a digest-pinned Trivy image, and
removes the export. The artifacts describe one local image and platform;
rebuilds on another platform have different hashes. They do not cover the
mutable `/data` volume or prove who produced an image.

### Public source releases

The repository excludes reports, captured bodies, screenshots, databases,
API keys, and private rule uploads. Runtime data lives in the ignored
`wendy-data` Docker volume; a direct local run may use the ignored `data/`
directory. Check staged paths before a public commit:

```sh
git diff --cached --check
git diff --cached --name-only
git ls-files --cached -- data
python3 scripts/write_container_hashes.py --check
```

The `git ls-files` command should print nothing. Review new files for local
paths, credentials, and captured site content. Do not force-add runtime data.
The container SBOM describes detected image packages plus the bundled
Chromium runtime and Nextron rule snapshot, not scanned sites or saved API
keys.

### Security scan status

The 0.0.2 release passed its 207-test suite; this branch passes 218 tests
(one skipped). `pip-audit` found no known vulnerabilities
in the pinned Python requirements; Bandit reported no high-severity code
findings. Secret scans found only synthetic test tokens and bundled detection
rule strings. The container vulnerability scan still reports Debian package
findings. [SECURITY_AUDIT.md](SECURITY_AUDIT.md) records the checks, image
changes, and remaining issues. These checks do not establish that Wendy or
every included package is free of flaws.

## Workflow

Wendy makes one Chromium visit to the submitted page and stores its original
HTML, rendered DOM, screenshots, response headers and bodies, cookies, DNS
answers, certificates, IPs, and navigation chain. It indexes those values for
cross-report pivots. A per-scan traffic capture feeds Zeek and Suricata; an
isolated replay service checks saved browser traffic and files without network
access. Open-directory mode separately downloads linked files inside the
selected directory and scans their saved bytes with YARA-X.

The report links each observation back to its response or saved file. Wendy
identifies disclosed technologies and versions, checks applicable advisories,
and produces a site SBOM with evidence and confidence. Security findings and
the attention score are triage aids, not proof of exploitation or a safety
certificate. [FEATURES.md](FEATURES.md) documents the report fields, search
pivots, limits, and interpretation details.

Wendy flags a potential [NemesIIS (CVE-2026-142748)](https://www.slcyber.io/research/nemesiis)
exposure when captured first-party responses identify Microsoft IIS and
classic ASP.NET on the same host. It inspects response headers, saved Web Forms
markup, and classic ASP.NET resource paths. Each signal links to its captured
response. The finding adds 10 attention points and shows an **unknown** patch
status. It makes no exploit request and does not confirm
that the server is vulnerable. A default IIS page can expose none of these
ASP.NET clues even when the affected feature is enabled. Search for a finding
with `cve:CVE-2026-142748`.

Wendy also flags potential [IIS2BLEED (CVE-2026-145705)](https://www.cert.europa.eu/publications/security-advisories/2026-024/)
exposure when the same origin shows an IIS or HTTP.sys server header and
captured HTTP/2 or HTTP/3 traffic. A negotiated TLS ALPN value can provide a
lower-confidence signal when the HAR protocol is unavailable. The finding
links to the server header and protocol evidence, adds 10 attention points,
and leaves patch status **unknown**. Wendy makes no exploit request and cannot
verify the Windows update level, internal proxy route, or `web.config` 8.3
short-name prerequisite. Search with `cve:CVE-2026-145705`.

The **Report archive** ZIP includes `report.html` at its root. Extract the ZIP
and open that file to browse the saved report offline, including screenshots,
response headers, files, technologies, security findings, and cached lookups.
Saved response files remain alongside the page for individual downloads. The
offline page makes no network requests and renders captured text inertly.
`manifest.json` lists SHA-256 hashes for the report and exported evidence.

### External lookups

Wendy queries public DNS resolvers, registration services, Tranco rankings,
Shodan InternetDB, and IP geolocation services for relevant observed domains
or public IPs. Optional NVD, urlscan, and Google Safe Browsing lookups use keys
configured in **Settings**. These services receive the domain, URL, IP, or
package identifier needed for a lookup. Saved API keys are encrypted in the
container data volume and are not read from environment variables. The browser
visit itself contacts the submitted site and its page resources.

## Safety and limits

Wendy is intended for public, unauthenticated websites. It captures a page
visit rather than crawling an entire site. The Direct route accepts HTTP(S)
targets on public IP addresses; Tor uses the bundled SOCKS service. Open-
directory mode makes additional requests and has download limits. QR URLs are
listed without visiting them; a secondary scan needs a separate action.

Reports can contain sensitive page text, request data, cookies, and files.
SQLCipher protects the report database and AES-256-GCM protects saved files;
the account password unlocks their data key after every restart. Keep the
password and backups safe: Wendy cannot recover a lost password. The Compose
port binds to localhost. Use a TLS reverse proxy and a network boundary if
you expose Wendy to other machines.

The bundled open-directory ZIP downloads use the fixed password `infected`
for handling convenience, not for confidentiality.
[RULE_PROVENANCE.md](RULE_PROVENANCE.md) explains Wendy's security rules and the separately
licensed Nextron signatures.

## Development and licensing

Run the Python tests with `python3 -m unittest discover -s tests -v` in an
environment with `requirements.txt` installed. Docker Compose runs the app
with a read-only root filesystem, dropped capabilities, and a network-isolated
replay container.

Wendy application source is under [Apache License 2.0](LICENSE), matching
Packet Atlas. Bundled rules and artwork retain their own terms; see
[NOTICE](NOTICE) and [RULE_PROVENANCE.md](RULE_PROVENANCE.md).
