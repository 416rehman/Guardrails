# ci

Settings for the automated web security scan that CI runs against a running server.

## What is here

`dast.toml` tells the scan how to start the server (`deploy/qa/dast_start.py`), what URL means it is ready (the health call on `127.0.0.1:8787`, up to 900 seconds) and which three targets to scan: the Console page, the health call and the overview call.

## Use it

CI runs it through the `dast.yml` workflow. To start the same server by hand, run:

```sh
python3 -I -B deploy/qa/dast_start.py
```

It builds the web apps and the server first.

## Related

- [`../qa`](../qa/): the start script.
