# Relevant security works: elevated LLM on a conventional Linux workstation

Sources for the question "is there a nearly foolproof way to run an elevated LLM securely on a Linux development workstation?" Every URL below was fetched and confirmed to resolve on 2026-12-19.

## Verdict

No foolproof approach exists. Prompt injection is unsolved, so the realistic goal is blast-radius containment: every source removes ambient privilege rather than trusting the model. "Elevated LLM" with ambient host or root credentials has no safe form — give the agent its own unprivileged identity and keep root outside the boundary entirely.

## Ranked sources

| # | Source | What it gives you |
|---|---|---|
| 1 | [Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837) (arXiv:2506.08837, 2025-06-10) | Principled design patterns with provable injection resistance, their utility/security trade-offs, and case studies |
| 2 | [CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (arXiv:2503.18813, 2025-03-24) | Control/data-flow separation derived from the trusted query, plus capability policies on tool calls; 77% vs 84% utility in AgentDojo with provable security; [google-research/camel-prompt-injection](https://github.com/google-research/camel-prompt-injection) |
| 3 | [Beyond permission prompts: making Claude Code more secure and autonomous](https://www.anthropic.com/research/claude-code-sandboxing) (2025-10-20), [How we contain Claude across products](https://www.anthropic.com/research/how-we-contain-claude) (2026-05-25), and [anthropics/sandbox-runtime](https://github.com/anthropics/sandbox-runtime) | Production containment report: bubblewrap/seatbelt filesystem + network isolation, proxy-mediated egress on a Unix socket, credentials kept out of the sandbox, 84% fewer permission prompts; and the failures they hit — exfiltration through an allowlisted domain, config hooks executing before the trust prompt, direct injection through the user (24/25 exfiltrations), 93% prompt approval rate |
| 4 | [OpenAI Codex Linux sandbox implementation notes](https://github.com/openai/codex/blob/main/codex-rs/linux-sandbox/README.md) | A reference implementation: bubblewrap by default with a read-only root, writable roots re-bound, protected subpaths (`.git`, resolved `gitdir:`, `.codex`) re-applied read-only, `--unshare-user` / `--unshare-pid` / `--unshare-net`, `PR_SET_NO_NEW_PRIVS` + seccomp filter (blocks `io_uring` and `AF_VSOCK`), managed-proxy TCP→UDS→TCP bridge. The legacy Landlock option is rejected for filesystem-restricted policies because it cannot isolate app-server Unix sockets |
| 5 | [Sandlock: Confining AI Agent Code with Unprivileged Linux Primitives](https://arxiv.org/abs/2605.26298) (arXiv:2605.26298, 2026-05-25; [multikernel/sandlock](https://github.com/multikernel/sandlock)) | Newest unprivileged approach: static, input-independent policy compiled into kernel-enforced rules with a narrow supervisor for runtime decisions; filesystem, network, IPC, and syscall policies without root, cgroups, images, or mandatory namespaces; ~5 ms startup overhead; per-stage confinement for pipelines |

## Convergent containment stack

The sources converge on the same stack for a conventional Linux workstation:

- **Dedicated unprivileged user** — never run the agent as the operator.
- **User namespace + filesystem rules + seccomp + `no_new_privs`** — bubblewrap is the default backend in both Claude Code and Codex; Landlock is no longer relied on for filesystem isolation in Codex.
- **Network namespace removed; egress only through an allowlisting proxy** on a bind-mounted Unix socket. The allowlist is a capability grant, not just a destination filter: allowing `api.anthropic.com` also allows its file-upload endpoint, which is how Anthropic's third-party disclosure exfiltrated workspace data.
- **Credentials outside the sandbox** — injected by the proxy, or replaced with per-session, revocable tokens. Secrets never enter the sandbox, so they cannot be read out regardless of intent.
- **Human approval for irreversible or destructive actions**, as a secondary control. Measured approval rates (~93%) and direct-injection tests show it is fallible; containment is what holds.
- **Rootless microVM (gVisor or Firecracker), or a full local VM**, when genuinely elevated or untrusted code must run. Isolation should keep host-side symlink resolution before path validation, and account for the loss of EDR visibility inside the guest.

## Relation to omp-sbx

omp-sbx already implements most of this stack (see [SECURITY.md](SECURITY.md), [ARCHITECTURE.md](ARCHITECTURE.md)): gVisor `runsc` in place of a VM, a proxy that forwards only exact method + path pairs, the real provider key kept host-side with a per-run token in its place, `--cap-drop ALL` and `no-new-privileges` on both containers running as the operator's uid, and scope-only egress by default. Its remaining gaps ([SECURITY-HYPOTHESES.md](SECURITY-HYPOTHESES.md), W7 and W9 in SECURITY.md) sit in the same class of control the sources call weakest: the custom proxy and log paths around the kernel-enforced boundary.
