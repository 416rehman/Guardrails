# grdr-strings

Every sentence a person reads in Guardrails, in each supported language, plus the registry of icons and labels for Modes and Verdicts.

## Who uses it

The tray, the approval helper, the desktop app and the server whenever they show text. Contributors add or change wording in the source files, not here.

## What it offers

- Message lookup by key (`lookup`, `lookup_with_count`) and formatting for a locale (`format_for_locale`), with plural handling.
- Message lookup by token id (`lookup_by_id`), for text whose id is built at run time, such as `health.<code>.fix`.
- The product name (`BRAND_NAME`, `BRAND_SHORT_NAME`).
- The icon and presentation registries that map a Mode or Verdict to its words and icon (`ICONS`, `PRESENTATIONS`).
- `sanitize_untrusted_text`, which strips direction-changing and control characters from text written by an agent before it is shown.

## Where the text comes from

`src/generated.rs` is generated from the files in [`contracts/interface/strings/`](../../contracts/interface/strings/) by [`grdr-interface-gen`](../grdr-interface-gen/). Do not edit it by hand; edit the source files and regenerate.

Languages with shipped translations: English (US), German, French, Spanish, Japanese and Arabic. Three pseudo-locales exist for layout testing.

## Use it

```sh
cargo test -p grdr-strings --locked
```

## Related

- [`grdr-messages`](../grdr-messages/): builds agent-facing and block messages from these strings.
- [`grdr-ui-model`](../grdr-ui-model/): the screens' data, which refers to strings by key.
