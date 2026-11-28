# web: the ZeroStanding chat page (SPA)

A single-page app for the same agent the `zs` CLI talks to: sign in with your Cognito login, ask for access in plain words,
and see how the answer was decided. Runs locally (`npm run dev`); it is not meant to be hosted publicly.

No server of its own: the page calls Cognito (sign-in) and the AgentCore harness (chat, design C) directly, both of which allow
browser calls. The access token is kept in memory only. Keys are never shown in the chat; a granted request shows the grant id and
the `zs pickup` command. The page does not pick keys up itself: keys go only to the `zs` CLI (the pickup API is not enabled for browsers).

Requires Node.js 22.18 or newer (the offline tests run TypeScript directly with `node --test`) and a deployed stack.

```bash
cd web
npm install
npm run config      # writes .env.local from ~/.zerostanding/<stack>/state.json (user client id + design C harness ARN; no secrets)
npm run dev         # http://localhost:5173
```

**How this was decided**, under each reply, comes from that conversation's own event stream: lifecycle hook decisions, the tools
the model called with their inputs, and each tool's answer as the broker returned it (decision, rule, grant id). It is not the
model's wording, so a key or grant id the model writes in its reply is not treated as one.

## Tests

| Command | What it checks |
|---|---|
| `npm test` | Offline: the event-stream decoder (checksums, frames split across chunks) and the turn builder (broker decisions from tool results, hooks attached to the call they guarded) |
| `npm run e2e` | Live, in your installed Google Chrome: bob and alice sign in through the form and send *"Give me EC2 describe for 15 minutes."*; bob gets a key card, alice is denied with R1/R6. Screenshots and what the page showed go to `e2e/output/` (gitignored) |
| `python e2e/audit_match.py` | After `e2e`: what the page showed must equal the broker's own `zs-audit` rows (decision, rule, grant id). Uses `AWS_PROFILE` (read only) |

Before a live run, clear the demo users' state on design C: `python infra/deploy/check.py reset c` (from the repo root).
The e2e test reads the demo passwords from the deploy's local secrets file; they are never in the repo.
