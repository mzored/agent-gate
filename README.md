# agent-gate

Several coding agents on one Mac can start test suites, type checks, installs and builds at the same time. Each session limits only itself, so together they can run the Mac out of memory and swap; on a 16 GB Mac, about fifty of them made it reboot. `agent-gate` is one admission for the whole machine. It runs as a hook before every shell command of Claude Code and Codex, holds a heavy command until the Mac has room for it, and then lets it run exactly as written. It needs no daemon, no PATH shims and no Python packages.

It needs macOS and Python 3.9 or newer.

## What it holds

A heavy command is a test runner, type check, dependency install, build, image build, local stand or simulator boot; `HEAVY_COMMAND` in [`bin/agent-gate`](bin/agent-gate) lists them. It waits until both hold:

- Fewer heavy jobs run on the Mac than it has slots: one per 5 GiB of RAM, and no more than one per 5 GiB of free disk beyond a 5 GiB reserve, because macOS swaps to the disk. A job counts once however many workers it starts, and every booted simulator counts as a job for as long as it runs. A command the gate let through counts until it ends, or for 30 seconds if the gate is not told that it ended, because its processes may not show at once.
- Memory is calm: macOS memory pressure is normal and the Mac swaps out no more than 10 MiB/s. When no heavy job runs, only critical pressure holds a command, so work always progresses.

Only heavy commands wait; the agents themselves and every other command run at once. Waiting commands go in the order they came and share one reading of the Mac a second, so a long queue costs the Mac almost nothing. After nine minutes of waiting, a command is refused with a list of what holds the machine, and the agent can run it again later. If the hook itself fails, it lets the command run and logs why.

## Install

Add the hooks to `~/.claude/settings.json` for Claude Code and to Codex's `hooks.json`. `pre` holds a heavy command; `post` tells the gate that a command ended, so its slot is free at once.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/agent-gate/bin/agent-gate pre",
            "timeout": 600,
            "statusMessage": "Waiting for room on this Mac"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "/path/to/agent-gate/bin/agent-gate post", "timeout": 5 }]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "/path/to/agent-gate/bin/agent-gate post", "timeout": 5 }]
      }
    ]
  }
}
```

Claude Code runs `PostToolUseFailure`, not `PostToolUse`, after a command that exits non-zero, so it needs both. Codex runs `PostToolUse` after every command and has no `PostToolUseFailure`: leave that entry out of its `hooks.json`.

## Use

```sh
bin/agent-gate status   # heavy jobs, slots and memory as the gate sees them
bin/agent-gate off      # let every command through, in every session
bin/agent-gate on       # hold heavy commands again
```

Waits of 10 seconds or more, refusals and errors go to `~/Library/Logs/agent-gate.log`.

## Develop

```sh
python3 -B -m unittest discover -s tests
```

MIT licensed. See [LICENSE](LICENSE).
