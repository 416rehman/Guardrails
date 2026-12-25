# docker

Build files for the container images.

## Files

- `Containerfile.server` builds the web apps and statically linked server and CLI binaries. The container runs as user `65532` on an empty base image, stores data in `/var/lib/grdr`, and advertises ports `8443` (Console and API) and `44444` (Operator Plane). See [Compose setup](../compose/README.md) to configure HTTPS and initialise the data volume.
- `Containerfile.node-sensor`: the image for the Kubernetes node sensor. It builds the endpoint programs (daemon, engine, hook, uplink, updater, proxy, run and Model Context Protocol (MCP) broker) as static binaries on a minimal base image, and carries the signed Linux kernel object at `/usr/lib/grdr/grdr-kernel-object.o`. Build it with the release's kernel objects in `kernel-object-out/` (or another directory named by `--build-arg KERNEL_OBJECT_DIR=`): one `grdr-kernel-object-<version>-<arch>.o` with its `.manifest.json` and `.manifest.sig` for each architecture you build. The build stops if they are missing.
- `Containerfile.keys-pkcs11`: an optional image of the [`grdr-keys-pkcs11`](../../programs/grdr-keys-pkcs11/) helper, built against a standard C library so your hardware security module (HSM) vendor's PKCS#11 module loads. Mount the module under `/usr/lib/grdr/pkcs11` and the token PIN file, run the image once with `init` to create the root key, and share `/run/grdr/keys` with the server.

## Use it

Build from the repository root:

```sh
docker build -f deploy/docker/Containerfile.server -t grdr-server:local .
```

Set `GRDR_PUBLIC_URL` to the Console origin when running the image directly.

The build reads only the files named in the repository's `.dockerignore`, which lists every folder the web apps and crates need. If a crate starts embedding a file from a new folder, add that folder to `.dockerignore` and to the path filters in `.github/workflows/images.yml`; `scripts/verify-deploy-artifacts.mjs` fails until both match. The `images` workflow builds the server, FIPS server and node sensor images and starts the embedded Compose stack on every change that feeds them, so a missing folder fails the pull request.

The Compose files in [`../compose`](../compose/) build this image for you.

Each release also publishes the server and node sensor images, signed and pinned by digest, to the registry named in [`../release/dist.toml`](../release/dist.toml). See [Images and charts](../release/README.md#images-and-charts).

## Related

- [`../helm`](../helm/): runs these images on Kubernetes.
