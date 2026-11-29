# grdr-os-clock

One place to ask "what time is it, and did the clock just jump?".

## Who uses it

The endpoint programs that check deadlines, expiry times or signed timestamps.

## What it offers

- A `Clock` trait with a real `SystemClock` and a settable `ManualClock` for tests.
- Monotonic time that does not move when someone changes the system date (`MonotonicInstant`), and a boot-time reading (`BootClockReading`).
- Clock jump detection: compares wall time with monotonic time and reports a jump larger than `DEFAULT_JUMP_THRESHOLD_MS` (`assess_clock_jump`).
- `GRDR-CLOCK-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-os-clock --locked
```

## Related

- [`grdr-ports`](../grdr-ports/): defines the `Clock` trait.
- [`grdr-wire`](../grdr-wire/): rejects expired frames; its callers pass in the time.
