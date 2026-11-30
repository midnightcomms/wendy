"""Process saved-browser replays in a Docker container with no network."""

from __future__ import annotations

import logging
import threading
import time

from . import auth_store, dast, key_channel, storage, yara_scan


LOG = logging.getLogger("wendy.replay")


def yara_loop(key: bytes) -> None:
    """Scan retained directory files in this network-isolated container."""
    while True:
        if not key_channel.current_key_available(key):
            time.sleep(2)
            continue
        try:
            bundle = yara_scan.load_bundle()
            break
        except Exception:
            LOG.exception("Could not load the compiled Nextron YARA-X rules")
            time.sleep(60)
    while True:
        if not key_channel.current_key_available(key):
            time.sleep(2)
            continue
        job = storage.take_next_bulk_yara()
        if job is None:
            time.sleep(2)
            continue
        scan_id, report = job
        try:
            result = yara_scan.scan_saved_files(
                scan_id, report, bundle=bundle,
                progress=lambda current: storage.update_bulk_yara_progress(scan_id, current))
        except Exception as exc:
            LOG.exception("YARA-X analysis failed for %s", scan_id)
            report["yara"].update(status="failed", error=str(exc).splitlines()[0][:300])
            result = report
        storage.finish_bulk_yara(scan_id, result)
        LOG.info("YARA-X analysis %s for %s", result["yara"]["status"], scan_id)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    key = key_channel.wait_for_key()
    auth_store.set_worker_key(key)
    storage.set_worker_key(key)
    storage.reset_dast_replays()
    storage.reset_bulk_yara()
    threading.Thread(target=yara_loop, args=(key,), daemon=True, name="yara-x-worker").start()
    while True:
        if not key_channel.current_key_available(key):
            time.sleep(2)
            continue
        job = storage.take_next_dast_replay()
        if job is None:
            time.sleep(2)
            continue
        scan_id = job["scan_id"]
        har_path = storage.DATA_DIR / "artifacts" / scan_id / "traffic.har.zip"
        main_response = {"url": job["final_url"], "response_index": job["response_index"]}
        try:
            replay = dast.offline_replay(har_path, job["final_url"], main_response,
                                         user_agent=job["user_agent"])
        except Exception as exc:
            LOG.exception("Offline replay failed for %s", scan_id)
            replay = {"status": "error", "reason": str(exc).splitlines()[0][:300], "findings": []}
        storage.finish_dast_replay(scan_id, replay)
        LOG.info("Offline replay %s for %s", replay["status"], scan_id)


if __name__ == "__main__":
    main()
