# grdr-comply

Turns what Guardrails recorded into evidence for audits, privacy requests and regulatory deadlines.

## Who uses it

The `grdr comply` command, the server's Compliance screens, and compliance and privacy officers through them.

## What it does

- **Evidence**: runs the evidence queries of the compliance pack, signs each result and verifies it later (`sign_evidence_item`, `verify_evidence_item`). Output as CSV, Markdown, an evidence bundle or OSCAL 1.2.3 (component and assessment results).
- **Compliance pack loader**: reads and verifies [`packs/compliance`](../../packs/compliance/) (frameworks, controls, crosswalks) against the trust roots in `packs/trust-roots.toml`.
- **Retention and legal holds**: retention defaults, holds with their lifecycle, and a check before anything is erased.
- **Privacy documents**: records of processing (RoPA), employee notices, DSAR (data subject access request) handling and a works-council profile.
- **Incident timelines**: computes regulatory deadlines (for example the EU Cyber Resilience Act) from a start time.
- **Other artefacts**: RFP answers, a CRA (the EU Cyber Resilience Act) Annex I document, VPAT (accessibility report) reports, a monitoring catalogue and a DPIA (data protection impact assessment).

## Use it

```sh
cargo run -p grdr -- comply evidence
cargo run -p grdr -- comply export --format markdown
cargo test -p grdr-comply --locked
```

Run `grdr comply --help` for every subcommand: `evidence`, `export`, `verify`, `rfp`, `catalogue`, `ropa`, `notice`, `incident-timeline`, `audit-crypto`.

## Limits

The outputs support your own compliance work; they are not legal advice or a certification.

## Related

- [`packs/compliance`](../../packs/compliance/): the control data it reads.
- [`grdr`](../../programs/grdr/): the command line.
