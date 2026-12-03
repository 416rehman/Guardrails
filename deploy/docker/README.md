# docker

Build files for the container images.

## Files

- `Containerfile.server`: the server image. It builds the web apps and the server as a static binary and ships only that, as user `65532` on an empty base image. It exposes ports `8787` (Console and API) and `44444` (Operator plane) and stores data in `/var/lib/grdr`.
- `Containerfile.node-sensor`: the image for the Kubernetes node sensor. It builds the endpoint programs (daemon, engine, hook, uplink, updater, proxy, run and Model Context Protocol (MCP) broker) as static binaries on a minimal base image.
- `Containerfile.keys-pkcs11`: an optional image that builds the `grdr-keys-pkcs11` package against a standard C library so you can mount your own hardware-key module. That package does not exist in this repository yet, so the file cannot build today.

## Use it

Build from the repository root:

```sh
docker build -f deploy/docker/Containerfile.server -t grdr-server:local .
```

Set `GRDR_PUBLIC_URL` to the Console origin when running the image directly.

The Compose files in [`../compose`](../compose/) build this image for you.

## Related

- [`../helm`](../helm/): runs these images on Kubernetes.
