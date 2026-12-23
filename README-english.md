[Français](README.md) | **English** | [Deutsch](README-deutsch.md)

# rust-vex-agent

> Is your Rust project really affected by that advisory?

**Status: just started. Nothing usable yet.**

`cargo audit` tells you that a dependency has a known vulnerability. It does not tell you whether
your project actually uses the vulnerable code. Someone has to check by hand.

`rust-vex-agent` aims to do the first pass. For a [RustSec](https://rustsec.org) advisory, it will
read the advisory, search the project's source code, and propose a verdict (*affected*,
*not affected* or *needs review*) with the file and line that support it. A human approves it, and
the result is exported as [OpenVEX](https://github.com/openvex/spec).

## Principles

- **Evidence or nothing.** Every cited line is checked by ordinary code, not by the model.
- **Doubt is an answer.** When unsure, the agent asks for a review instead of clearing the project.
- **Measured against simple baselines.** A plain search and a single model call are evaluated on the
  same hand-labeled cases. If the agent is not worth its cost, the results will say so.
- **Open-weight models**, so that code does not have to leave your infrastructure.
- **Read-only.** Analyzed projects are never built or executed.

## Roadmap

| Phase | Content | Status |
|---|---|---|
| 0 | Labeling rules and first cases | in progress |
| 1 | Code reading tools, plain search baseline and evaluation code | to do |
| 2a | Single model call | to do |
| 2b | LangGraph agent, human review on the command line | to do |
| 3 | 30 cases, comparison of methods and models | to do |
| 4 | Results write-up | to do |
| 5 | Human review interface and demo | to do |

## License

[MIT](LICENSE)
