# Agent Guidance

<!-- BEGIN managed-by: werdnum/kube-config (pr-review-guidance) -->

## Pull Request Descriptions

For non-trivial pull requests (skip for mechanical dependency bumps or one-line fixes), structure
the PR description for a reviewer judging intent without reading the diff line-by-line:

- **Summary** (at the very top): in the first few lines, explain the change in plain English as if
  explaining to a product manager — no symbol dumping (avoid file paths, function/class names,
  flags, or internal identifiers). Explicitly state what changes from a user's perspective, or say
  that nothing user-facing changes.
- **Architecture**: explain in plain English what exists and how the pieces interact after the
  change. Avoid leading with a file-by-file changelog.
- **Decisions**: list every meaningful choice — new vs. existing resources/secrets/config, ordering
  or operational constraints, scope cuts, deliberate simplifications, and machinery added for review
  — tagged with its provenance:
  - **`[Requested]`**: directly asked for by the user, or an explicit human rejection of a more
    complex approach.
  - **`[Proactive]`**: chosen by the author/agent without being asked. When introducing an ordering
    rule, freeze, or operational constraint, state whether it is a hard technical constraint (and
    what breaks without it) or a preference.
  - **`[Review feedback]`**: added, changed, or dropped in response to a reviewer comment (name the
    reviewer/concern).
- **Keep it current**: whenever follow-up commits change user-facing behaviour, the architecture,
  add machinery for review feedback, or introduce new decisions, update the PR description before
  re-requesting review.

## Review Scope Discipline

- Require a concrete, reachable failure before expanding a change. If a proposed remedy adds
  persistent state, a schema or migration, retries or background work, validation or attestation, a
  new service, or another subsystem, present it as a scope decision instead of an automatic review
  fix.
- Do not invent guarantees, coverage claims, or attestations the user did not request. If review
  shows an unrequested promise cannot be justified, withdraw or narrow the promise before adding
  machinery to make it true; reviewers should question whether the promise belongs, not only whether
  it is proven.
- On rereview, distinguish defects in the original change from defects introduced by earlier review
  fixes. If another fix would add another layer, stop the loop and prefer deletion, narrowing, reuse
  of an existing chokepoint, or an explicitly accepted bounded residual unless the owner authorizes
  the expanded design.

## Code Review Rules (Intent & PR Description)

When reviewing a non-trivial pull request, check the PR description against the diff alongside the
code:

- **Flag material undocumented decisions**: call out new resources/secrets/config surfaces, fallback
  or compatibility paths, ordering or operational constraints not backed by a technical dependency,
  or non-trivial machinery added in response to review comments that are missing from `Decisions`.
  Do not nitpick wording, formatting, or mechanical PRs.
- **Flag summary or architecture drift**: if the `Summary` (including its user-impact claim) or
  `Architecture` section contradicts what the current diff actually does (especially after follow-up
  commits), flag the mismatch.
- **Respect provenance**: treat `[Requested]` simplifications and scope cuts as owner decisions —
  comment only if a stated factual assumption is wrong or causes a concrete bug. Scrutinize
  `[Proactive]` shortcuts and `[Review feedback]` machinery, and prefer recommending deletion,
  narrowing, or an accepted residual over another defensive layer.

<!-- END managed-by: werdnum/kube-config (pr-review-guidance) -->
