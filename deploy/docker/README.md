# docker

Build files for the container images.

## Files

- `Containerfile.server` builds the web apps and statically linked server and CLI binaries. The container runs as user `65532` on an empty base image, stores data in `/var/lib/grdr`, and advertises ports `8443` (Console and API) and `44444` (Operator Plane). See [Compose setup](../compose/README.md) to configure HTTPS and initialise the data volume.
- `Containerfile.node-sensor`: the image for the Kubernetes node sensor. It builds the endpoint programs (daemon, engine, hook, uplink, updater, proxy, run and Model Context Protocol (MCP) broker) as static binaries on a minimal base image.

## Use it

Build from the repository root:

```sh
docker build -f deploy/docker/Containerfile.server -t grdr-server:local .
```

Set `GRDR_PUBLIC_URL` to the Console origin when running the image directly.

The Compose files in [`../compose`](../compose/) build this image for you.

## Related

- [`../helm`](../helm/): runs these images on Kubernetes.
