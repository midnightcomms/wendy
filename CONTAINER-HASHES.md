# Wendy container image hashes

Hashes for the image used by the running Wendy `wendy` service.
Run `python3 scripts/write_container_sbom.py` and then
`python3 scripts/write_container_hashes.py` after rebuilding the image.
These values describe one local platform, not the mutable `/data` volume.

- Image reference: `wendy-wendy:latest`
- Platform: `linux/amd64`
- Running image ID (SHA-256): `sha256:3469819d2186ee6a9affe93953a8f0b013107e982af6d5c0c102109881064e1f`
- Container SBOM SHA-256: `7b999a66ea75955b75a6dfd651eccdbad05fe3f828355db82af4f4fece0e4dcd`
- Repository digest: `wendy-wendy@sha256:3469819d2186ee6a9affe93953a8f0b013107e982af6d5c0c102109881064e1f`

## Root filesystem layer DiffIDs (SHA-256)

These are the uncompressed image-layer hashes in order. They are not
checksums of scans, reports, or the running container's writable data.

1. `sha256:dd57f90311a2567b55ff22eeacff1602fd04ad7566e315957731359eab173b90`
2. `sha256:3dc3efdf011007403514ffd3b699da9deef847535ae30a3639ef3fee93c1375e`
3. `sha256:96a69f98ae076bdff5264720ee922820291d658c6a2df97f7c4899864ceb7ea8`
4. `sha256:340931a1d98607a7f1319082179f82ba477f1a1de6e3ecf2ea11f4cc0fe454c3`
5. `sha256:a6eea0dc9f017d1a881f392665c701ce83fef09646b6fa457fbf17ae470b861c`
6. `sha256:458b809c9498682c687a86083a6e42d83a31120bd341fee83a24098798b902f9`
7. `sha256:d2e6c7cd1678d36bb3e288117067fbf0b1435774e17b409de8ae089540da2d63`
8. `sha256:b24bef921429a3569106dc4bf4cb70179354ab21ea8d2a0ea8cc10ed3ddab070`
9. `sha256:3ff24df024de0c74774a309b57d2fa294516901e9fd4ad58a74ea051e3af2a25`
