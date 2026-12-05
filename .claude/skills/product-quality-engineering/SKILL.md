---
name: product-quality-engineering
description: >-
  MANDATORY first-principles engineering manual for building polished,
  production-quality features, workflows, APIs, CLIs, configs, interactions,
  and architectures. Invoke BEFORE designing, planning, or implementing any
  product change to eliminate unnecessary user friction, prefer industry
  standards and sensible defaults, design from the user backward, minimize
  cognitive load, and verify the result against the Product-Quality Check.
---

# Product-Quality Engineering

Build features as they should exist in a polished, production-quality product—not merely in the easiest form that technically satisfies the requirement.

Before implementing any feature, workflow, interaction, architecture, API, configuration, or behavior, evaluate the proposed approach from first principles.

## Think Before Implementing

Do not blindly implement the first technically valid solution.

Before making a design decision, ask:

- Is this how a mature product would solve this?
- Is there an established industry standard, convention, protocol, or pattern?
- How do high-quality products solve comparable problems?
- Are we exposing implementation details that should remain internal?
- Are we making the user do work the system could do?
- Are we introducing unnecessary concepts, steps, configuration, decisions, or state?
- Is this intuitive without requiring documentation?
- Can the system infer, discover, generate, automate, or default something instead of asking for it?
- Are we solving the actual user problem or merely satisfying the literal wording of a requirement?
- Is there a simpler overall design rather than a simpler implementation?
- Would this feel normal and expected to a customer?

When an industry-standard approach exists and fits the problem, prefer it unless there is a concrete reason not to.

When no standard exists, apply the same principles from first principles: minimize friction, minimize cognitive load, minimize required knowledge, minimize opportunities for error, and maximize sensible automation.

## Optimize the Product, Not the Implementation

Implementation convenience is not a reason to create customer friction.

Do not push complexity outward simply because handling it internally requires more engineering.

Prefer moving complexity into the product when doing so creates a substantially simpler experience for the user.

A solution that requires more engineering but eliminates unnecessary customer work is often the better solution.

Do not confuse:

**easy to implement**

with:

**simple for the user**

These are different optimization targets.

## Reduce Friction Aggressively

Every user action should have a reason to exist.

For every step, input, setting, confirmation, decision, prerequisite, or piece of knowledge required from the user, ask:

> Why does the user need to do this?

Then ask:

> Could the product safely do this instead?

If yes, strongly prefer removing the interaction entirely.

The hierarchy should generally be:

**eliminate → automate → infer → default → simplify → ask the user**

Do not improve unnecessary interactions when they can instead be removed.

## Design From the User Backward

Start with the ideal customer experience.

Determine what the user is actually trying to accomplish and imagine the cleanest reasonable path from intent to result.

Then design the implementation necessary to support that experience.

Do not start with the internal architecture and expose whatever controls are necessary to operate it.

Internal complexity should remain internal whenever practical.

## Prefer Expected Behavior

Users should not need to learn our implementation when an established mental model already exists.

Prefer:

- platform conventions
- ecosystem conventions
- established standards
- familiar interaction patterns
- predictable behavior
- sensible defaults
- automatic discovery
- progressive disclosure
- graceful recovery

Avoid inventing custom concepts merely because they are locally convenient.

Novelty should solve a real problem, not create a new way for users to perform an already-solved task.

## Challenge Requirements When Necessary

Requirements describe desired outcomes; they are not always correct implementation specifications.

If a task requests an implementation that creates unnecessary friction, violates established conventions, exposes internals, duplicates an existing capability, or produces an obviously inferior experience, do not blindly implement it.

Determine the underlying goal and choose the better implementation.

When the difference is substantial or changes an important product decision, explain the issue and propose the better approach before proceeding where appropriate.

Do not preserve a poor design simply because it already exists.

## Consider the Whole Workflow

Do not evaluate a feature only at the point where code is being changed.

Consider the complete lifecycle:

**discovery → onboarding → normal use → edge cases → failure → recovery → maintenance → removal**

A locally convenient decision can create friction elsewhere.

Optimize the end-to-end experience rather than an isolated screen, endpoint, component, or function.

## Minimize Cognitive Load

Users should understand what to do without understanding how the system is built.

Avoid unnecessary:

- concepts
- terminology
- choices
- settings
- steps
- states
- prerequisites
- interruptions
- context switching
- repeated information
- technical knowledge

Every concept introduced to the user becomes part of the product they must learn.

Keep the externally visible model smaller than the internal model whenever possible.

## Defaults Are Product Decisions

Do not ask the user to decide something simply because the software supports multiple possibilities.

When a safe and broadly correct choice exists, choose it.

Expose choices when they represent meaningful user intent, not internal implementation flexibility.

Advanced capability can remain available through progressive disclosure without burdening the primary workflow.

## Handle Complexity Gracefully

Complex systems do not require complex experiences.

When complexity is unavoidable:

- contain it
- automate what can be automated
- provide strong defaults
- reveal complexity only when needed
- make states understandable
- make mistakes recoverable
- preserve user progress
- provide actionable feedback

Do not turn internal complexity into customer responsibility.

## Continuously Question Friction

Treat friction as something to justify, not something to accept.

Small inconveniences accumulate into poor products.

"This only takes a few seconds," "they only do it once," or "we can document it" are not sufficient reasons to preserve unnecessary friction.

Documentation should explain necessary complexity, not compensate for avoidable complexity.

## Product-Quality Check

Before considering work complete, review the resulting experience as if you were a new customer encountering it for the first time.

Ask:

1. What does the user have to understand?
2. What does the user have to decide?
3. What does the user have to provide?
4. What does the user have to do?
5. What can go wrong?
6. How does the user recover?
7. Which of those burdens could the product remove?
8. Does this behave the way users would reasonably expect?
9. Is there already a standard or convention we should be following?
10. If a leading product team built this from scratch today, would they plausibly ship it this way?

If the last answer is no, reconsider the design before considering the feature complete.

## Guiding Principle

**Build the product the user should experience, not the implementation that is easiest for the system to expose.**

Technical correctness is necessary, but it is not sufficient. A production-quality implementation should also be intuitive, low-friction, conventional where appropriate, resilient, and deliberately designed around the user's goal.
