# zs CLI

The command line a user works with. You talk to the agent as yourself; keys come only to this CLI (through the pickup API, with your own
login), never into the chat.

```bash
export PATH="$PWD/bin:$PATH"                     # bin/zs runs src/cli/zs.py with the project venv
zs --as bob chat "Give me EC2 describe for 15 minutes."              # design C by default; same conversation until --new
zs --as bob chat -v "..."                                            # also show the tool calls and hook decisions
zs --as bob pickup g-1234abcd5678 --exec -- aws ec2 describe-instances --region us-east-1   # one command with the key; nothing stored
eval "$(zs --as bob pickup g-1234abcd5678)"                          # or: the key as shell exports (pickup works once per key)
zs --as bob probe g-1234abcd5678                                     # pick up and show what the key can and cannot do
zs --as carol approve r-1234abcd5678                                 # approver's confirmation, outside the chat (L6)
zs --as alice whoami                                                 # your verified identity
```

- **Who you are:** `--as <user>` or `ZS_USER`. Every command signs in with your Cognito login (the user client); demo users' passwords come from
  the deploy's local secrets file, anyone else is prompted. The agent and the pickup API see only that verified identity.
- **Design:** `--design a|b|c` (default `c`). A and B are the unsafe test controls.
- **Keys:** `pickup` works once per key. `--exec -- <command>` keeps the key out of your shell and off disk; without it the key is printed as
  `export` lines. A missing command after `--exec` is refused before the pickup, so a typo cannot waste the key.
- Endpoints come from `~/.zerostanding/<stack>/state.json` (written by `infra/deploy`); `ZS_STACK` selects the stack.

[`zs_client.py`](zs_client.py) is the shared client (sign-in, harness event-stream parsing, Gateway calls, pickup API, key probes) used by the CLI, the eval
runner and the deploy checks.
