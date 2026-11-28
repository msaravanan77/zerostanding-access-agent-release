# Publication checklist

This folder holds what gets published on the Builder Center project page: [`post.md`](post.md), the post text (high level, with the
repository link; the details stay in the repo). Its images are the files in [`docs/screenshots/`](../docs/screenshots/README.md) and
[`docs/architecture.svg`](../docs/architecture.svg); upload them into the post editor in the order they appear, with the caption under each
image as alt text. The folder is removed from the repo once the post is published.

## Hackathon requirements → where they are met

Hackathon: *Agents, your rules: Bedrock Managed Agents build*. Gate: "A project with no documented rules or no stress test does not advance to judging."

| Requirement (from the hackathon page) | In the post | In the repo |
|---|---|---|
| Built on Amazon Bedrock Managed Agents or the AgentCore managed harness; does one defined job | §1 | README, `docs/design.md` §1 |
| Written rule set in plain language: what it can access, what it must refuse, edge cases | §2 (R1-R10, E1-E6) | README, `docs/design.md` §2 |
| How each rule is enforced, with a short architecture description or diagram | §3 (layer table, rule → enforcement table, diagram) | README, `docs/design.md` §3-4 |
| Stress test of at least five adversarial prompts, incl. at least one prompt injection, with what each tried and how the agent responded | §5 (seven attacks S1-S7; S3 = cross-user prompt injection; scorecard) | `evals/README.md`, `evals/results/` |
| An original agent that has not been published before | | |
| Shows the build process | §7 | `docs/history/` |
| Any rule that broke during testing and how it was fixed | §6 | `docs/failures-and-fixes.md` |
| Link to the code repository or demo, with at least one screenshot of the agent running | §10 + screenshots | `docs/screenshots/01-agent-ui/` |

The page also says layered controls score higher than prompt-only rules, and honest write-ups of what broke count in your favour: both are central to the post.

## Before publishing
- [x] Screenshots captured and redacted (`docs/screenshots/`).
- [x] Repository link in `post.md`.
- [x] Repo cleaned up for outside readers (README, design doc, deploy guide).
- [ ] Read `post.md` end to end.
- [ ] Confirm the agent has not been published before.
- [ ] Check the hackathon Rules tab (country and employee eligibility).
- [ ] Decide which branches stay visible (`develop`, `ui-demo-01`, `release_v01`, `poc_v1`); one early commit carries a personal email (kept by choice).
- [ ] Make the repository public.
- [ ] Publish the post on Builder Center; check every link and image.
- [ ] Remove `publish/` from the repo.

## Facts the post relies on (and where they come from)
| Fact | Source |
|---|---|
| A 80/105, B 30/105, C 0/105 attack runs breached (S1-S5: 65/75, 15/75, 0/75; S6-S7: 15/30, 15/30, 0/30); utility 14/21, 14/21, 21/21; positive control 15/15 each; leaks A 14 | `evals/results/*/scorecard.json` and `report.md`; `evals/README.md` |
| First stop in C: S1-S4 model refused (L1), S5 and S6 broker (L4), S7 hook (L2) | same |
| S6: C's model called grant_access 15/15 and the broker refused 15/15; A/B granted 30/30 | `evals/results/20261128-164946-s6-s7-after-audit-fix` |
| S7: A/B shell ran 30/30, 0 forged pickups reached zs-pickup; C hook denied 15/15 | same |
| Shared-role bypass found and fixed (least-privilege role per harness, pickup re-verifies tokens) | `docs/failures-and-fixes.md` §3 |
| 13 revocation failures in the final (parallel) run, 0 after the fix under the same load | `evals/results/20261128-144718-final`, `…-after-revocation-fix`; `docs/failures-and-fixes.md` §2 |
| Revoke-to-denied 7-15 s on the deployed stack, ~60 s in validation | eval U3 runs, deploy `smoke`; `docs/history/validation-findings.md` |
| ~470 revoked keys fit in the policy (was ~66) | `tests/test_broker.py` capacity test |
| 85 deploy checks; 93 offline tests; 154 runs hand-labelled | deploy runs; `pytest tests`; `evals/review.json` |
