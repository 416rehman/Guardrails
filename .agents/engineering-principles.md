# Engineering principles

The full text behind the one-line summaries in the root `AGENTS.md`. Every agent reads it before designing a change.

1. **(Pre-release / Beta dev lifecycle only; drop this rule at GA release):** Do not maintain backward compatibility with previous unreleased dev versions of this platform. Delete outdated code outright with no compatibility layers, migration scripts, or fallback shims (still model data schemas and versioned contracts cleanly for future post-GA compatibility).
2. Choose the simplest implementation that meets current needs. No speculative abstractions or configuration layers added "just in case".
3. Grow the system in layers: get a minimal end-to-end slice working first, then extend it. Never tear down working code because of hypothetical future complexity.
4. Keep components modular with clear separation of concerns.
5. Prefer mature, maintained third-party libraries; do not rewrite them yourself without a compelling reason.
6. Inspect existing project dependencies first before adding a new package or writing custom code.
7. Make architectural decisions for the long term. No "make it work for now and deal with it later" stopgaps.
8. Research how mature products in our space solve the problem and adopt proven patterns rather than inventing from scratch.
9. Push back on harmful changes: if a requested task or change would hurt the end product more than it helps (for example, hard-coding compile-time types in a way that breaks data-driven extensibility or destroys modularity), push back directly, explain the concrete harm, and propose a better alternative before implementing it.
10. Performance, network and storage cost are part of every design, not a later optimisation: state the hot path and its budget (latency, memory, bytes on the wire, bytes at rest, round trips), cache by default at every layer where data is reused (HTTP caching and ETags, in-process memoisation, query results, build artefacts), batch and stream instead of chatty calls, paginate and virtualise anything unbounded, compress and deduplicate stored data, and measure before and after. Every cache names its key, invalidation rule, size bound and tenancy scope, and never serves one organisation's data to another.
