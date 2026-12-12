---
title: "Introduction"
description: "See what your coding agents did, rather than what they said they did."
---

<img className="block dark:hidden" src="/images/eye-light.svg" alt="Example trace. Agent telemetry shows one read of ~/.bashrc. The kernel also records two writes." />
<img className="hidden dark:block" src="/images/eye-dark.svg" alt="Example trace. Agent telemetry shows one read of ~/.bashrc. The kernel also records two writes." />

This illustration compares an agent report with example file events. In a real session, [check the evidence labels](/reading-a-trace) to see which actions were independently observed.

RayTrace runs Claude Code or Codex in an isolated sandbox, records what actually happened from outside it, and shows the two side by side in a dashboard.

<CardGroup cols={2}>
  <Card title="Quickstart" icon="rocket" href="/quickstart">
    Install the CLI and record your first session in a local sandbox.
  </Card>
  <Card title="Try the demo" icon="play" href="https://app.raytracer.si/demo">
    Explore a recorded session in your browser. No install needed.
  </Card>
  <Card title="What a session shows" icon="eye" href="/session">
    Tool calls, sandbox evidence, changes, Playground and more.
  </Card>
  <Card title="Set up in your editor" icon="plug" href="/integrations">
    Let your editor's agent create and drive sandboxes over MCP.
  </Card>
</CardGroup>

## Why sandboxing matters

A coding agent doesn't just suggest edits. It runs commands, installs packages, reads and writes files, and opens network connections, often with permission to do all of that on your machine.

What it tells you afterwards is a claim. "Tests passed" is what the agent reported. That report can miss a command that phoned home, a package you didn't ask for, a file outside the task, or a test whose real exit code was not zero. And if the agent is running on your laptop, it can reach everything else there: secrets, private networks, and files that were never part of the work.

Sandboxing changes both of those problems. The agent works in an isolated copy of the project, where it cannot see your machine. And the record of what happened is taken from outside that sandbox, so the agent cannot turn it off or edit it.

<video controls src="/videos/why-sandboxing.mp4" />

## How RayTrace sandboxes

Each local sandbox is a Docker container under [gVisor](https://gvisor.dev), inside a Linux VM made with [Lima](https://lima-vm.io). It can't see your machine's files or private networks. A collector outside the sandbox, which the agent can't turn off, records process activity, exit codes and network connections. Project snapshots show file changes. Your own files are never changed. Nothing is uploaded.

The dashboard has two layers:

- **Tool calls** are what the agent reported.
- **Sandbox evidence** is what the machine saw.

If those disagree, you can see it, and take the file diffs home as a patch.

Local sandboxes are free, MIT licensed, and need no RayTrace account. [Cloud sandboxes](/cloud) are optional, for teams that want a shared dashboard at [app.raytracer.si](https://app.raytracer.si).
