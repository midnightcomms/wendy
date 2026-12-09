# Wendy container image hashes

Hashes for the image used by the running Wendy `wendy` service.
Run `python3 scripts/write_container_sbom.py` and then
`python3 scripts/write_container_hashes.py` after rebuilding the image.
These values describe one local platform, not the mutable `/data` volume.

- Image reference: `wendy-wendy:latest`
- Platform: `linux/amd64`
- Running image ID (SHA-256): `sha256:4aa8f99530acdf2d21008ee46530182f499ec425470046db0297b719c2288cb9`
- Container SBOM SHA-256: `daabfa07d13e5a5b03661537ed3a458ee7e5bc221f231115782e56409983cb06`
- Repository digest: `wendy-wendy@sha256:4aa8f99530acdf2d21008ee46530182f499ec425470046db0297b719c2288cb9`

## Root filesystem layer DiffIDs (SHA-256)

These are the uncompressed image-layer hashes in order. They are not
checksums of scans, reports, or the running container's writable data.

1. `sha256:54ae9782e24f4abba5eebc5cc388f983b590abb011b69f20e0e592240bb7a698`
2. `sha256:dc8af65e94dc68431087c659ec8fe872bd0554ddbfd8c82fdab7ce035d778857`
3. `sha256:e1beed03d15a898c7106b87ab2c37ddd392bd1f69b08600b6c886b5b80bc1ae6`
4. `sha256:7283aa26293991a17d79b1cdb1da7786e3242b5caa67439cec6964ee545ff2b8`
5. `sha256:a4e1d9228579e88ef75290aa7557281ce53e9e8af8f099f8bc4be517c3f167ad`
6. `sha256:c4c1166b5fee7bd7c9036183d925080c81342913916f4e6bce695901b0742023`
7. `sha256:c2d8403d8549287c3d7ed7c224982471a0d033eb52efe69dc1c7dadd2ecabf25`
8. `sha256:5ea7384d19e6e34c6f023055ed9a349c4d890de67a98214b0989bc7112781d32`
9. `sha256:2cb8aec20af639ec32c910ac874a8dc9057fc09bdd0a1f05b9a68869cb17af9e`
