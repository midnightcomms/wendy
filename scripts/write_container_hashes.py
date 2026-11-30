"""Record and verify the running Wendy image and container SBOM hashes."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "CONTAINER-HASHES.md"
SBOM = ROOT / "CONTAINER-SBOM.cdx.json"
IMAGE = "wendy-wendy:latest"
SERVICE = "wendy"


def docker(*args: str) -> str:
    result = subprocess.run(["docker", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or f"docker {' '.join(args)} failed")
    return result.stdout.strip()


def render() -> tuple[str, str]:
    container_id = docker("compose", "ps", "-q", SERVICE)
    if not container_id:
        raise SystemExit("Start Wendy with 'docker compose up -d' first.")
    container = json.loads(docker("inspect", container_id))[0]
    image_id = container["Image"]
    image = json.loads(docker("image", "inspect", IMAGE))[0]
    if image["Id"] != image_id:
        raise SystemExit("The running Wendy container does not use the tagged image. Recreate it first.")
    if not SBOM.exists():
        raise SystemExit("Generate CONTAINER-SBOM.cdx.json first.")
    sbom_bytes = SBOM.read_bytes()
    sbom = json.loads(sbom_bytes)
    properties = sbom.get("metadata", {}).get("properties", [])
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components") or not any(
        item.get("name") == "wendy:source-image-id" and item.get("value") == image_id
        for item in properties
    ):
        raise SystemExit("The SBOM does not match the running Wendy image. Regenerate it first.")
    platform = f"{image['Os']}/{image['Architecture']}"
    if image.get("Variant"):
        platform += f"/{image['Variant']}"
    diff_ids = image.get("RootFS", {}).get("Layers") or []
    if not diff_ids:
        raise SystemExit("Docker did not return any root filesystem layer hashes.")
    lines = [
        "# Wendy container image hashes",
        "",
        "Hashes for the image used by the running Wendy `wendy` service.",
        "Run `python3 scripts/write_container_sbom.py` and then",
        "`python3 scripts/write_container_hashes.py` after rebuilding the image.",
        "These values describe one local platform, not the mutable `/data` volume.",
        "",
        f"- Image reference: `{IMAGE}`",
        f"- Platform: `{platform}`",
        f"- Running image ID (SHA-256): `{image_id}`",
        f"- Container SBOM SHA-256: `{hashlib.sha256(sbom_bytes).hexdigest()}`",
    ]
    digests = image.get("RepoDigests") or []
    lines.extend(f"- Repository digest: `{digest}`" for digest in digests)
    if not digests:
        lines.append("- Repository digest: unavailable for this local build")
    lines.extend([
        "",
        "## Root filesystem layer DiffIDs (SHA-256)",
        "",
        "These are the uncompressed image-layer hashes in order. They are not",
        "checksums of scans, reports, or the running container's writable data.",
        "",
        *[f"{index}. `{digest}`" for index, digest in enumerate(diff_ids, start=1)],
        "",
    ])
    return "\n".join(lines), platform


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the recorded hashes without changing the file")
    args = parser.parse_args()
    content, platform = render()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != content:
            raise SystemExit("Container hashes differ. Regenerate the SBOM and hash record after rebuilding.")
        print(f"Verified {OUTPUT} against the running {platform} image and container SBOM.")
    else:
        OUTPUT.write_text(content, encoding="utf-8")
        print(f"Wrote {OUTPUT} for the running {platform} image.")


if __name__ == "__main__":
    main()
