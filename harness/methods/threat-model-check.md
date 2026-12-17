# Threat-model & documentation check (pre-repro gate)

> Applicability: for a public OSS program, check the program scope, public
> docs and tracker. In closed-source, replace program scope with business
> scope, public tracker with the internal tracker, and docs/threat model with
> the internal spec/design docs.

This check is **mandatory before any repro** and is **re-verified by the
CE** on the exact mechanism. Its purpose is to kill findings whose only
boundary is not recognized by the program (documented as intended, hardening
expectation, dominated by a documented path) **before** spending tokens on a
repro. It is cheap: documentation and code reading, no reproduction.

## When to run

1. **At admission (A1)**, for every claim that would otherwise be admitted
   to repro (after the ceiling estimate and profile `wontfix_classes` match,
   before enqueueing `repro-*`). If the check fails:
   - boundary not recognized / documented as intended ->
     `claims.py kill <id> --reason wrong-boundary`;
   - a documented path already gives the same capability ->
     `claims.py kill <id> --reason dominated`.
   Trace the check in the claim's `attempts` log:
   `claims.py attempt <id> --actor <you> --action threat-model-check --outcome "<sources checked; boundary recognized|excluded; equivalence result>"`.
2. **Before any revive -> repro** (cf. `spec-claims-db.md` §Revive gate):
   a revived claim gets the same check; a "mechanism alive at HEAD" without
   it does not justify a repro.
3. **Re-verified in CE** (adversarial check before any ✅/⚠️ verdict): if
   the pre-repro trace is missing, run the check; then re-check on the
   **exact mechanism, not just the class**, and enumerate all sink consumers
   (`capability equivalence test` below).

## Sources to check

1. **`SECURITY.md`** of the repository (scope, policy, expectations).
2. **Agent files of the target repo**: `AGENTS.md`, `.agents/**`,
   `CLAUDE.md`, `.cursor/rules`, `CONTRIBUTING.md` - projects increasingly
   write their Security Model / Threat Model there.
3. **`docs/`**: search for `security`, `threat model`, `best practices`,
   `hardening`, `multi-tenant`, `rbac`, `cluster admin`.
4. **`README.md` / `values.yaml` / Helm chart**: are default values marked as
   not hardened (permissive RBAC aggregation, scopes disabled, global watch)?
5. **Existing issues / PRs / discussions**: search for `working as intended`,
   `misconfiguration`, `hardening`, `as designed` - and the **exact
   mechanism, not just the class**: a staff comment ruling on intended
   behavior is a stronger kill-shot than a wontfix label. Also look for the
   implementation MR and internal design docs (ADRs): the design statement
   often lives there without a security issue.
6. **Program scope docs**: servicing criteria, bug bar, bounty policy,
   advisory scope - the recognized boundary varies per program.
7. **Prior vendor verdicts on the same class**: `findings.py list --submitted
   1` (or the kanban submissions view) + maintainer replies/archives -
   recurring wontfix/Lows on a class means the program has ruled; a new
   report of the class starts out a loser.
8. **Expected behavior**: distinguish:
   - **code bug**: missing validation, path traversal, command injection,
     secret leaks in logs, unrestricted SSRF where there should not be one;
   - **unhardened deployment**: the code does what it is told, but the doc
     warns that an admission policy / custom chart / namespace isolation is
     needed.

## Documented tradeoff / *working as intended* signals

- README, SECURITY.md, security docs or official blog call the feature *not
  safe by default*, *requires admission policy*, *multi-tenant needs
  hardening*, *do not expose to untrusted users*.
- A parameter exists to restrict the request; the default leaves it open.
- A maintainer already replied *working as intended*, *as designed*,
  *hardening issue*, *wontfix* on a ticket/PR/advisory of the same type.
- The impact rests entirely on a role/resource the administrator controls,
  not on a basic right of a standard namespace role.
- **A documented path already gives the same capability**: an endpoint, API
  or primary mechanism lets the same actor, with the same permission (or one
  current adoption grants alongside), obtain the same result - the "bypassed"
  input adds **no capability** = *no boundary crossed*.

If several signals are present, the finding is probably a **hardening** case:
demonstrate a **default bypass** or a **lowering of prerequisites** to stay
submittable; otherwise kill or archive before repro.

## Capability equivalence test (the analyst's kill-shot)

Before any verdict on a mechanism "input X steers the system towards action
Y", explicitly answer: *does a supported/documented path already let the
actor obtain Y without X, with the same effective prerequisites?*

Enumerate **all** consumers of the sink (grep callers, not just the obvious
route), check each one's permission gate, compare with the primary documented
path (proxy, direct API, equivalent role). If all paths are gated by the
**same** non-bypassable permission - or a documented path gives more - the
finding is **Informative by construction**: syntactic sugar for an
already-granted capability.

**Load-bearing variant**: the repro proves a path *works*, not that the
**bug was necessary**. Remove the vulnerable code mentally: if the impact
survives via documented objects/links/configs (a link created by normal
workflow, an already-granted permission, a default flag), the finding is
dominated even with a green live repro.

For plugins/extensions/frameworks, the documented boundary is generally
*documented behavior + permissions granted to the identity*. A finding that
only uses inputs documented within the granted permissions has not crossed a
boundary: identify **which documented control it bypasses**. If none ->
archive before repro.

## Decision rule: "by-design / known tradeoff" is a hard gate

- **Pre-repro**: if the docs clearly state hardening is delegated (or a
  documented path already gives the same capability) and no default bypass
  or lowered prerequisite is demonstrated -> kill `wrong-boundary` /
  `dominated` instead of reproducing.
- **CE**: as soon as the CE identifies that the vendor *could* consider the
  behavior documented or intended, `pret` is **forbidden** until one output
  is produced and documented in `CONTRE-EXPERTISE.md`:
  1. **Equivalence test passed**: enumeration of all sink consumers with
     their permission gates, showing at least one path imposes a control the
     finding's mechanism bypasses (not the same non-scopable permission
     everywhere).
  2. **Bypassed documented control named**: the finding identifies which
     documented mechanism (scoped permission, policy rule, feature flag,
     validation) *should* stop the capability and does not, with proof that
     the mechanism exists and is supported.
- A mere reservation "the vendor may say by-design" in `reserve` is **not
  enough**: an Informative costs signal and locks the folder. Better a
  `candidat` with the equivalence question open than a `pret` that starts
  out losing.
- A Low honest severity is archived regardless of this check (see
  `contre-expertise.md` criterion 9).

## Lessons from past cases (anonymized)

- **Bad default configuration is not a 0-day**: a permissive default object
  or over-broad role documented as such, requiring admin-level access to
  create it, is hardening material, not a privilege escalation from a
  standard role.
- **Documented deployment choice = wontfix**: an operator shipping a
  permissive RBAC aggregation and sending its own token to a backend,
  documented, with an opt-in mitigation - a maintainer will invoke the
  threat model and point to the doc.
- **Equivalence test missing**: a mocked repro proved a code path but not a
  boundary; all consuming routes were gated by the same non-scopable
  permission and a documented proxy gave the same read -> Informative.
- **Staff adjudication beats absence of wontfix**: a live repro with green
  tests was killed by a public design statement (staff comment + design doc)
  plus the load-bearing test showing the live paths never needed the
  widening, and an honest residual below Low.
- **All killers visible before repro**: the revive wave (10 re-audits, 5
  deep revives, 0 submittable) showed that upstream spec, policy exclusion,
  already-triaged class and default-off flag were all detectable by this
  check before spending a repro+CE cycle.
