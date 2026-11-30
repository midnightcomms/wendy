"""Generate a CycloneDX inventory from the running Wendy image."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "CONTAINER-SBOM.cdx.json"
IMAGE = "wendy-wendy:latest"
SERVICE = "wendy"
TRIVY = "aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"


def run(*args: str) -> str:
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or result.stdout.strip() or f"{' '.join(args)} failed")
    return result.stdout.strip()


def source_image() -> tuple[str, dict]:
    container_id = run("docker", "compose", "ps", "-q", SERVICE)
    if not container_id:
        raise SystemExit("Start Wendy with 'docker compose up -d' first.")
    container = json.loads(run("docker", "inspect", container_id))[0]
    image = json.loads(run("docker", "image", "inspect", IMAGE))[0]
    if container["Image"] != image["Id"]:
        raise SystemExit("The running Wendy container does not use the tagged image. Recreate it before generating the SBOM.")
    return image["Id"], image


def bundled_assets() -> list[dict]:
    chrome_version = run(
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--entrypoint", "python", IMAGE, "-c",
        "import glob, subprocess; p=glob.glob('/ms-playwright/chromium-*/chrome-linux64/chrome'); "
        "assert len(p)==1, p; print(subprocess.check_output([p[0], '--version'], text=True).strip())",
    )
    match = re.search(r"\b\d+\.\d+\.\d+\.\d+\b", chrome_version)
    if not match:
        raise SystemExit(f"Could not identify bundled Chromium version: {chrome_version}")
    revision = run(
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--entrypoint", "cat", IMAGE, "/app/rules/nextron/REVISION",
    )
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SystemExit("Could not identify bundled Nextron rule revision.")
    return [
        {
            "type": "application", "name": "Google Chrome for Testing (Playwright Chromium)",
            "version": match.group(),
            "bom-ref": f"wendy:playwright-chromium@{match.group()}",
            "properties": [{"name": "wendy:bundled-as", "value": "Playwright browser runtime"}],
        },
        {
            "type": "data", "name": "Nextron Signature-Base YARA rules",
            "version": revision, "bom-ref": f"wendy:nextron-signature-base@{revision}",
            "licenses": [{"license": {
                "name": "Detection Rule License 1.1",
                "url": f"https://github.com/Neo23x0/signature-base/blob/{revision}/LICENSE",
            }}],
            "externalReferences": [{"type": "website", "url": "https://github.com/Neo23x0/signature-base"}],
            "properties": [{"name": "wendy:bundled-as", "value": "Pinned YARA rule selection"}],
        },
    ]


def main() -> None:
    image_id, image = source_image()
    with tempfile.TemporaryDirectory(prefix="wendy-sbom-") as temporary:
        work = Path(temporary)
        run("docker", "save", "--output", str(work / "image.tar"), IMAGE)
        run(
            "docker", "run", "--rm", "--network", "none", "--security-opt", "no-new-privileges:true",
            "--volume", f"{work}:/scan:rw", TRIVY,
            "image", "--input", "/scan/image.tar", "--format", "cyclonedx",
            "--scanners", "license", "--offline-scan", "--disable-telemetry",
            "--skip-version-check", "--no-progress", "--timeout", "10m",
            "--output", "/scan/sbom.json",
        )
        sbom = json.loads((work / "sbom.json").read_text(encoding="utf-8"))
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise SystemExit("Trivy did not produce a populated CycloneDX SBOM.")
        assets = bundled_assets()
        sbom["components"].extend(assets)
        metadata = sbom.setdefault("metadata", {})
        metadata.setdefault("component", {})["name"] = IMAGE
        root_ref = metadata["component"].get("bom-ref")
        root_dependencies = next((entry for entry in sbom.get("dependencies", []) if entry.get("ref") == root_ref), None)
        if not root_ref or root_dependencies is None:
            raise SystemExit("Trivy did not link the image to its detected components.")
        root_dependencies.setdefault("dependsOn", []).extend(asset["bom-ref"] for asset in assets)
        sbom["dependencies"].extend({"ref": asset["bom-ref"], "dependsOn": []} for asset in assets)
        platform = f"{image['Os']}/{image['Architecture']}"
        if image.get("Variant"):
            platform += f"/{image['Variant']}"
        metadata.setdefault("properties", []).extend([
            {"name": "wendy:source-image-id", "value": image_id},
            {"name": "wendy:platform", "value": platform},
            {"name": "wendy:scanner-image", "value": TRIVY},
        ])
        OUTPUT.write_text(json.dumps(sbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUTPUT} ({len(sbom['components'])} components, {platform}, {image_id}).")


if __name__ == "__main__":
    main()
