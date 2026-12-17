# Security Policy

Galinette is a bug-hunting factory harness (queue, claims, findings, reports). It is a tool, not a
service: it does not run any network listener and does not submit reports by itself. Reports are
always submitted manually by the operator.

## Reporting a vulnerability in galinette itself

If you find a vulnerability in this harness (e.g. a script executing untrusted content from
data/*.json or a report file), please open a private security advisory on GitHub
(Security tab -> Report a vulnerability) or contact the maintainer.

## Safe use

**Running an autonomous agentic bug-hunting factory is dangerous by design.** Galinette runs LLM
agents with shell/tool access over untrusted code and private findings. The built-in safeguards are
best-effort, not a security boundary. Run it on a dedicated, disposable VM with isolated egress,
never with production credentials; read [docs/SAFEGUARDS.md](docs/SAFEGUARDS.md) for the implemented
safeguards, their limits and the residual risks.

- Never commit secrets (API keys, tokens, kubeconfigs). See .gitignore.
- Tasks in data/queue.json are prompts executed by your ACP runtime: only enqueue prompts you trust.
  Threat model: the queue is remote code execution *by design*. Never expose write access to
  data/queue.json (or the ACP control channel) to anyone you would not let run code on your machine.
  Workers run with auto-approve by default; treat the harness host as sensitive.
- The real untrusted input is the audited code itself (and watcher feeds): an injection there
  acts with the worker's rights. Run the factory on a dedicated VM and enable the worker sandbox
  (`sandbox: {kind: bwrap}`, harness/SPEC.md "Worker sandbox") with `post_hooks: [git-push.py]`.
- Reports under private-reports/ may contain real vulnerability details: keep them private until
  disclosure is approved. Run your instance from a private repo and set the clone role
  (`git config galinette.role instance|engine`): the pre-push hook, `git-push.py` and CI then refuse
  pushes that would disclose them (harness/SPEC.md "Disclosure guards").
- Keep the list of what to hide (program names, target ids) out of the repo: `.scrub-patterns`
  (gitignored) and the `SCRUB_PATTERNS` CI secret. A tracked deny-list discloses exactly that.
