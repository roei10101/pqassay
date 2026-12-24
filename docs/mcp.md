# MCP server: checks before the pull request

The GitHub Action checks a migration after the pull request is open. The MCP
server lets an AI coding agent (Claude Code, Cursor, any client that speaks
the [Model Context Protocol](https://modelcontextprotocol.io/)) run the same
check matrix on the developer's machine while it is still changing the code,
read what failed, fix it and run again. The pull request then arrives with
the checks already passing, and the Action stays the gate that decides.

The server is `mcp-server/pqassay_mcp.py` in this repository. It runs
`checks/pqassay.py` as a subprocess, so the builds, peers and pass rules are
exactly those of the Action at the same commit.

## Tools

| Tool | What it does |
| --- | --- |
| `pqassay_check(config="pqassay.yml", timeout_minutes=15, suggest_fixes=true)` | Builds the application described by the pqassay.yml and runs every configured check against it. Returns the overall result, each failed or warned check with what happened, the configuration lines to look at, the path of the full Markdown report and, when checks failed, a `fix` (see below). |
| `pqassay_explain(check_id)` | From the last run: what one check tested, the peer, the negotiated group, the errors and a link to the check's documentation. |
| `pqassay_check_endpoint(endpoint, timeout_minutes=15)` | The TLS server checks against a live endpoint (`host[:port]`), as in [monitor mode](monitoring.md). |

Every answer ends with a `next_step` that tells the agent to change the
application's TLS or SSH configuration, not pqassay.yml, to make a check
pass.

### Verified fixes

When checks fail, `pqassay_check` also runs pqassay's
[verified fixes](usage.md#verified-fixes): it rewrites the key exchange configuration lines
it knows (nginx, Apache, HAProxy, Caddy, Envoy, Go, Node, Python, Java,
Erlang, OpenSSL, OpenSSH), applies the change to a copy of the workspace,
rebuilds the application and runs every check again. `fix.status` is
`verified` only if the run then passed and no check got worse; only then does
the answer carry `fix.patch` and `fix.patch_path`, a file for `git apply`
from the workspace root, and `next_step` tells the agent to review and apply
it and run `pqassay_check` again. Any other status (`not-verified`,
`skipped`, `none`) comes without a patch, and the agent fixes the failures
itself. Nothing is written to the workspace by the server.

Verifying a fix builds and checks the application a second time, so a
failing run takes about twice as long. Pass `suggest_fixes=false` to skip it.

## Setup

Requirements: Docker running on the machine, Python 3.10 or later, and a
checkout of this repository (use a release tag, for example `v0.4.0`).

```sh
git clone --branch v0.4.0 https://github.com/roei10101/pqassay ~/pqassay
python3 -m venv ~/pqassay/.venv
~/pqassay/.venv/bin/pip install -r ~/pqassay/mcp-server/requirements.txt
```

The only dependency is the MCP Python SDK (`mcp`); pqassay itself uses the
standard library.

### Claude Code

From the root of the project to check:

```sh
claude mcp add pqassay -- ~/pqassay/.venv/bin/python \
  ~/pqassay/mcp-server/pqassay_mcp.py --root .
```

Or share it with the team in `.mcp.json` at the project root:

```json
{
  "mcpServers": {
    "pqassay": {
      "command": "/home/me/pqassay/.venv/bin/python",
      "args": ["/home/me/pqassay/mcp-server/pqassay_mcp.py", "--root", "."],
      "timeout": 1200000
    }
  }
}
```

A full run takes 2 to 6 minutes, and the first one also pulls the peer
images. Claude Code accepts a per-server `timeout` in milliseconds (above:
20 minutes), or `MCP_TOOL_TIMEOUT` for all servers. Other clients have their
own tool timeout; set it above `timeout_minutes`.

### Other clients

Any client that starts a stdio server works the same way: the command is the
venv's Python, the arguments are the path of `pqassay_mcp.py` and
`--root <project>`.

## Telling the agent to use it

Add a line to the project's agent instructions (CLAUDE.md, AGENTS.md or the
like):

> Before opening a pull request that changes TLS or SSH key exchange, run the
> `pqassay_check` tool and fix every failure in the application's
> configuration. Never edit pqassay.yml to make a check pass.

[docs/ai-agents.md](ai-agents.md) explains why the Action must stay a
required check even when the agent ran the tool: the agent's run is advice,
the Action's run is the gate.

## Security

- The server runs the project's build and application in the same
  containers as the Action: no environment variables or secrets are passed
  into them, and the running application is on an internal network with only
  the peers. Build steps do have network access, as in the Action
  ([threat model](threat-model.md)). It is still the project's own code,
  built with the developer's Docker daemon.
- `config` must be a file inside `--root`; paths that leave it are refused.
  `endpoint` must be a host name or address with an optional port.
- Apart from the builds and pulling the peer images, the server connects to
  nothing except, for `pqassay_check_endpoint`, the endpoint the agent
  names.
- Results are written to a temporary directory, not into the project.

## Limits

- The server checks one workspace per process: start one per project.
