# agent-gate

Several coding agents on one Mac can start test suites, type checks, installs and builds at the same time. Each session limits only itself, so together they can run the Mac out of memory and swap; on a 16 GB Mac, about fifty of them made it reboot. `agent-gate` is one admission for the whole machine. It runs as a hook before every shell command of Claude Code and Codex, holds a heavy command until the Mac has room for it, and then lets it run exactly as written. It needs no daemon, no PATH shims and no Python packages.

It needs macOS and Python 3.9 or newer.

## What it holds

A heavy command is a test runner, type check, dependency install, build, image build, local stand or simulator boot; `HEAVY_COMMAND` in [`bin/agent-gate`](bin/agent-gate) lists them. It waits until both hold:

- Fewer heavy jobs run on the Mac than it has slots: one per 5 GiB of RAM, and only one while free disk is under 20 GiB, because free disk caps macOS swap. A job counts once however many workers it starts, and every booted simulator counts as a job for as long as it runs.
- Memory is calm: macOS memory pressure is normal and the Mac swaps out no more than 10 MiB/s. When no heavy job runs, only critical pressure holds a command, so work always progresses.

After nine minutes of waiting, the command is refused with a list of what holds the machine, so the agent stops adding parallel work. Every other command passes at once. If the hook itself fails, it lets the command run and logs why.

## Install

Add the hook to `~/.claude/settings.json` for Claude Code and to Codex's `hooks.json`; both use the same shape:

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
    ]
  }
}
```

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
