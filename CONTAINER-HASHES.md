# Wendy container image hashes

Hashes for the image used by the running Wendy `wendy` service.
Run `python3 scripts/write_container_sbom.py` and then
`python3 scripts/write_container_hashes.py` after rebuilding the image.
These values describe one local platform, not the mutable `/data` volume.

- Image reference: `wendy-wendy:latest`
- Platform: `linux/amd64`
- Running image ID (SHA-256): `sha256:9412fd222eefc85c3e94c9a11060aa9398091622ce09beecf3085bf15abd58bf`
- Container SBOM SHA-256: `ee59a747b52a5f7859124de424d2b103867e4cd527f3514e1b6d70d8ff49e3f4`
- Repository digest: `wendy-wendy@sha256:9412fd222eefc85c3e94c9a11060aa9398091622ce09beecf3085bf15abd58bf`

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
8. `sha256:9341c56ec8d8a4f7a1239470f2049a9fe6be5db03b401206684928a4e7211b64`
9. `sha256:19259ede655efb40b6477a64ed5d9fd059df3c8f7beed2c1165ecee1fa133d1f`
