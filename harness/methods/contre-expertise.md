# Method: severe counter-expertise of an existing report

> Applicability: criteria 3bis/4/5/7 are universal; criterion 1 (scope), 6 (public dedup) and the threat-model/docs check assume a public OSS program: in closed-source, replace with business scope / internal tracker / internal spec.

Protocol of critical review of the findings produced by the first audit pass
(typically a cheaper model). Progress and priority queue:
**[kanban](../../data/export/kanban.html)**.

## Guiding premise

Trivial bugs have very likely already been found by someone else, **even when
the code is not yet fixed and no public CVE exists** (some bugs are more than
a year old). Focus **first on bugs that are complex to find**, while exploring
and eventually submitting *all* findings.

## Entry gate and repro rule

Only pass a finding to `contre_expertise` if its **repro at the level required
by the program is finished** (cf. `spec-findings-db.md` §PoC:
managed-infra/reward -> live on the real service; bug bounty -> real cluster;
GHSA -> code exercising the real path). A unit test on a fake is only a hint
of validation. Promoting too early = external review on sand.

A finding stays validated (past `contre_expertise`) only if a **committed
repro exercises the genuinely reachable production path**. The CE verifies it
on the evidence, never on the status, the title or the CVSS. Disqualifying:

- **missing repro**: static analysis alone (empty `repro/`, or a documented
  but uncommitted repro); a lost repro (`e2e without artifacts`) counts the
  same;
- **sink-only repro**: the test directly calls the function that panics or
  fails without showing that the production path reaches it;
- **opt-in option repro**: the test manually activates a flag or option that
  is **never set** in the repo;
- **unresolved reachability**: the report itself admits "leg X remains to be
  verified";
- **mocked repro for a boundary claim**: the test proves the *code path* on
  fake/msw/in-memory but not that the *security boundary is crossed*, which
  is what makes the finding. It must be doubled with the **equivalence test**
  (§ Capability equivalence test). Without one of the two, the claim is not
  proven.

In these cases, the finding **drops back to `candidat`**:

```bash
python3 harness/scripts/findings.py set <id> status=candidat reserve="<exact reason + what it would take to prove the path>"
```

We do not leave an unproven finding at `pret` "while waiting": that is how
batches of unproven findings got dropped after external review.

## The 9 criteria

For each **not yet submitted** report, produce a critical and severe review of
the previous LLM's analysis, answering:

1. **Reality & scope**: is the bug real and *in-scope* for the target program?
   Check the program's scope/rules: some boundaries are in scope but out of
   bounty (e.g. privilege boundaries that do not cross a secured boundary).
2. **Severity**: is the announced severity realistic, neither over- nor
   under-rated? If a mitigation exists (quota, admission policy, rate limit),
   is it **enabled by default** or **opt-in**? An opt-in mitigation does not
   make the bug latent if the default config is vulnerable.
3. **Exploitation prerequisites**: would a prerequisite be found in a real
   production deployment, or is it completely theoretical?
3bis. **Domination test (residual power)**: does the minimal required
   grant *already* give the attacker power >= the announced impact? If yes,
   the finding is dominated, or its residual value must be precisely named
   (stealth, blurred attribution, restricted grant without the equivalent
   verb). Check in the upstream source what the grant *really* contains (e.g.
   a role including pod deletion dominates a "delete a pod" finding; an
   update right on a resource may already cover the claimed effect). Watch
   for partial dominations and survivals: a grant may *not* cover the added
   capability (e.g. a basic token without an extra claim may gain capability
   from a forgery that activates a grant). Test domination **by alternative
   mechanism**, not only by verb: e.g. "create pods" already gives reading of
   the namespace's secrets via a volume mount, so a controller resolving a
   secret reference with its own identity may add nothing in the same
   namespace. Verify defaults on a recent cluster.
3ter. **Reachability = API test, not chain reading**: before validation,
   any claim "such user input reaches such sink via the API" is validated by a
   throwable request (`kubectl apply`/`create` or equivalent) on a throwaway
   cluster. API validation kills paths that code reading declares reachable
   (e.g. a key format or label charset rejected by the API server). Check the
   input format constraints BEFORE promoting.
4. **Missed repro**: if the bug could not be reproduced, did we *overlook*
   things to test? E.g. for a race condition: did we consider **slowing down
   a too-fast component** (CPU throttling, big payloads, injected latency) to
   **widen the race window**?
5. **Source vs sink duplicate**: a bug that looks like a known CVE is only a
   duplicate if the **source** and the **sink** are identical. A guard added
   at the sink does not fix the same bug if it still exists at the source.
   Check the full path.
6. **Not yet public duplicates**:
   - CVE assigned but not yet published in the official CVE feed (possible
     delay of several months between assignment and publication);
   - fix in a *release* or security branch but not yet in `master`;
   - mentions in security-announce lists, vendor changelogs or maintainers'
     comments;
   - recent design docs / blog / feature gate dealing with the **same root
     cause**;
   - **residual of a known fix**: the mechanism is "what fix X did not
     cover". A public fix admits its bug class -> the residual is an obvious
     target for all hunters of the niche; check whether the advisory already
     describes the residual as known/not covered.
   - **dedup by mechanism family, not by root cause**: some programs
     deduplicate by *class* - a sibling report with a different root cause
     but the same class mechanism is closed Duplicate of the class's
     informative owner. Search reports by the **class** keyword, not only by
     exact mechanism: a "new" variant in an already-refused family =
     probable duplicate.
   An opt-in mitigation at one layer does not fix a bypass at another layer,
   but it is a sign that the root cause is already known to security teams.
7. **Objectivity**: when the user disagrees with the LLM, **evaluate the
   user's position with the same severity**. No complacency: argue, be as
   objective as possible.
8. **Documentation & project threat model (re-check)**: the pre-repro gate
   ([`threat-model-check.md`](threat-model-check.md)) must have been run and
   traced in the claim; re-verify adversarially on the exact mechanism (not
   just the class) and enumerate all sink consumers before any ✅/⚠️ verdict.
9. **Severity threshold: every Low is archived, but a validated primitive
   never dies** (amended, a past miss): if the **honest** severity retained
    after the CE is **Low** (CVSS 3.1 < 4.0), the finding is **archived**
    (`status=ferme`, `final_status=informative`, folder moved to
    `archive/private/wontfix/`), **without submission draft**, even if the
    mechanism is real and the fix trivial.
    **Confirmed primitive exception**: if the finding rests on a genuinely
    verified primitive (reachable sink + attacker control demonstrated in
    code/repro), the claim-side `kill` is **`dormant`, not `dead`** - typical
    `revive_on`: `upstream-cve`, `new-primitive`, `chain-partner`. A
    validated primitive with a low ceiling today can become critical tomorrow
    at zero compute cost.
    Reasons for archiving Lows: no time to waste, maintainers neither, and
    post-threshold a submitted Low still comes back quasi-informative =
    signal cost without gain. The CE documents the requalification and the
    archiving decision (dedicated section in `CONTRE-EXPERTISE.md` + README
    banner). Do not *hack* a score down: the honest severity decides (if the
    CE discovers a genuinely higher impact, it is not a Low). A Medium
    (>= 4.0) stays eligible for `pret` per criteria 1-8.

## Mandatory checks at every pass

Beyond the criteria (which judge the finding), every CE pass runs these
operational controls - a `pret` without them is invalid:

1. **Re-read the code at the cited refs** - every file:line claim is
   re-verified in the upstream clone.
2. **Deployment reality** (for any finding on a recent/opt-in feature): is
   the component **actually enabled** on the target infrastructure (prod,
   self-managed GA, managed by default)? An early-access/experimental/
   undocumented feature whose presence is not demonstrated is signed as a
   reservation or downgraded - *the code exists* is not enough.
3. **Upstream duplicate post-`target_commit`**: check the security-fixes,
   releases and CVEs published **after** the audited commit. A bug already
   reported+patched = duplicate, do not polish.
4. **Repro level required by the program**: for vendor-managed programs,
   `pret` requires live evidence committed on the real service, in the
   finding's folder (cf. `spec-findings-db.md` §PoC 3). A unit/in-package
   repro alone = blocking reservation (verdict ⚠️ -> `status=candidat` +
   live-repro task), NEVER `pret`.
5. **Verify negatives like positives**: if the verdict is negative (repro
   KO, absent surface, duplicate), test the negative - did R1 test the right
   path, version, **all** routes? A false negative throws away a real
   finding. Solid KO -> `status=ferme`; untested route -> document it and
   `status=candidat`.
6. **Re-run the repro** if it is playable - a repro that does not replay at
   CE pass is a fact, not a detail.
7. **Never a ceiling verdict by reasoning alone on a validated primitive**
   (adversarial-probe rule): if a kill/downgrade is justified by "impact
   impossible", "linear hence safe", "too constrained to exploit", the cheap
   probe is **mandatory before** the verdict. Ask not "is the payload
   constrained?" but "does the exploit *require* what is constrained?".
   Five-minute probes: regex injection -> stress the engine against its
   documented limits; format-string injection -> real canonical payload;
   parser -> recursion/size allocation limits. A past kill invoked an
   impossibility true for one attack form while the fatal primitive only
   required a count of repeats reachable by a linear chain.

## Threat-model re-check (CE)

The full checklist lives in [`threat-model-check.md`](threat-model-check.md).
It is a **pre-repro gate** (admission and revive) that the CE re-verifies,
not discovers. Before any ✅/⚠️ verdict:

- Confirm the pre-repro trace exists in the claim (`attempts` log) or the
  README; if missing, run the check (`threat-model-check.md`) first.
- Re-check on the **exact mechanism, not just the class**: README,
  `SECURITY.md`, agent files, docs, Helm defaults, issues/PRs/discussions,
  design docs (ADRs), program scope, prior vendor verdicts.
- Enumerate **all** consumers of the sink and apply the capability
  equivalence test (`threat-model-check.md`).
- If a signal says the behavior may be documented/intended, the "by-design"
  hard gate applies (`threat-model-check.md` §Decision rule): `pret` is
  forbidden until the equivalence test passes or the bypassed documented
  control is named, documented in `CONTRE-EXPERTISE.md`. A mere reservation
  "the vendor may say by-design" in `reserve` is not enough.

### Lessons from past cases (anonymized)

- **Engine-limit error**: a CE killed as bounded page-DoS an input that
  reached an unescaped regexp sink; the reasoning answered nesting-ReDoS, not
  the actual primitive (a repeat count beyond a 16-bit limit). Probe the
  engine; evaluate constraints against what the exploit *requires*.
- **Residual of a fix = dup-prone**: a bypass of ambient credential
  strategies left open by an advisory fix on a class already known to the
  vendor -> Duplicate. Check the component's advisories before repro.
- **Family dedup**: sibling reports with different root causes but the same
  mechanism class were closed as duplicates of the class's informative owner.
  Search by mechanism class before investing.

## Posture towards maintainers

Maintainers often take a security report badly. Until we know the project's
maintainers, give them nothing to bite on:

1. **CVSS: when in doubt, weaken rather than exaggerate.** An impact
   presented too high gives triage an easy "overstated" rejection and
   discredits the report. Under-rating lets the maintainer raise the score
   himself.
2. **"namespaced edit = unprivileged tenant": a contested stance.** Some
   maintainers refuse this equivalence and consider any finding starting
   from `edit` as outside the threat model. Assert it only if the project's
   own literature grounds it; otherwise present the prerequisite factually
   (the required RBAC verb) and let the maintainer qualify its multi-tenant
   reality.

## Work order

1. **First** the `private-reports/` **not yet submitted** (priority queue in
   [kanban](../../data/export/kanban.html) -> *Counter-expertise*):

   ```bash
   python3 harness/scripts/findings.py rank --status contre_expertise --limit 3
   python3 harness/scripts/findings.py rank --status contre_expertise,candidat --limit 10
   ```

   (calculation details: `findings.py score <id>`; see
   [backlog-triage.md](backlog-triage.md) §Selection within a lane.)
2. **Then** the `public-reports/`, with the angle: can we **dig deeper to
   make them exploitable** (move from correctness to security)?

## Technical scope

Dig into **all** the leads, or **note them** if solo exploration is impossible
(e.g. a repro requiring a prod cluster under realistic CPU load). Beyond
classic bugs: **invariant search**, **SSRF**, **race conditions**,
**overflow**, **type-casting problems**, etc.

## Adversarial gate: 5 axes before any verdict

Before any verdict (finding, closure, kill, promotion), argue the case AGAINST
on 5 axes, each backed by concrete evidence at the same level as the
confirmation (request, response, control, file:line citation):

1. **reachability**: can a real attacker get there?
2. **preconditions**: is the starting position realistic?
3. **downstream controls**: what blocks between trigger and impact?
4. **scope**: is the touched asset in the program's authorized scope?
5. **simpler explanation**: does a benign explanation exist?

An elimination without evidence at the same level as a confirmation does not
count. The written verdict summarizes the 5 axes in one line each; an empty
line = the axis was not judged, the verdict is not admissible.

## Independent adversarial gate

The `pret` pass requires an **external** counter-expertise: the package
(README + draft + repro) is re-read by an **other model** than the one that
wrote it, with access to the clone. Mechanism: the `ce` lane (model configured
in `harness.yaml`), task `ce-<fid>` posed automatically at the
`status=contre_expertise` transition - the `ce_author != author` invariant is
checked by `findings.py validate` (`usine.md` §6). What makes the gate
valuable is the falsification instruction and the absence of anchoring in the
writing context, not the model provider.

Measured justification: the author's anchoring bias lets impact oversells
survive; in past external reviews, most produced material corrections (CVSS
decreases, anti-wontfix reframing, new candidates).

Rules for applying the external review:

1. **Verify before applying**: every factual claim is re-verified in the code
   before correcting the draft. An external review can also be wrong; apply
   only what survives re-reading.
2. **Promote**: corrections applied (draft + `cvss`/`cvss_vector` in
   findings.json) -> `status=pret`. Note the explicit CVSS consequences in
   the draft to pre-empt maintainer pushback.

## Related discipline

Two near-zero-cost conventions:

- **validated finding = "needs_validation" verdict**: a validated finding
  whose full repro requires an external fact (cloud, live infra) must carry
  in `reserve` the exact missing fact + the plan to settle it. No parking of
  vague hypotheses: the blocker is written down or the finding returns to
  `candidat`.
- **Dead-end memory**: before passing a `candidat` to validation, grep the
  component against the closed findings of the same repo (`ferme`/
  `risque_doublon=3` in `data/export/findings.json`). A future sweep
  re-proposes the same hypotheses; closed findings are the anti-repetition
  memory.

## Deliverable: `CONTRE-EXPERTISE.md`

File in the folder of the finding (`private-reports/<finding>/` or
`public-reports/<finding>/`), whose verdict is reported in the
[kanban](../../data/export/kanban.html) priority queue.

Mandatory sections:

1. **Verdict**: ✅ / ⚠️ / ℹ️ with justification.
2. **Confirmation points**: source code, repro, upstream branches,
   mitigations.
3. **Threat model / exploitation realism**: at minimum:
   - **Actor**: which RBAC role / privilege is required?
   - **Realistic attack path**: how does the attacker reach the vulnerable
     function in a real deployment?
   - **Existing barriers**: admission, quotas, feature gate, default RBAC...
   - **Trust bias**: does the root cause rest on an action normally reserved
     for the control plane (writing `status`, forged `ownerReference`...)?
   - **Domination**: does the required grant already cover the impact
     (dominated/low) or is the added capability new? Check the exact role
     content in the upstream source, never from memory.
   - **Realism verdict**: exploitable in default configuration, or only with
     a misconfiguration / excessive rights?
4. **Reservations / limitations**: high prerequisites, duplicates,
   mitigations.
5. **Conclusion**: recommended action (report, PR, hardening, wontfix,
   archive).

> The threat model must answer: *can a realistic attacker with the announced
> prerequisites reach the sink reliably, without first compromising a trusted
> component?*

## Lifecycle of the `reserve` field (anti-accumulation)

`reserve` = **only still-open reservations**, not a log:

- The CE **rewrites `reserve` entirely at every review** (`findings.py set
  <id> reserve="..."`): resolved items are removed. History lives in
  `CONTRE-EXPERTISE.md` and git.
- Every reservation is **itemized** (one line per point, short prefix) so R1
  can address and re-close item by item.
- When R1 addresses reservations and poses `status=pret`, it **reconciles
  `reserve`** with only what remains open (typically `reserve=""`; resolutions
  documented in `repro/`/`README.md`). A reservation emptied by R1 is
  re-verified by the CE, which puts back what is genuinely open.
- An **inherent limitation** (not fixable, documented in the report) is not
  a reservation: it goes into the draft/README, not `reserve`.
- Symmetrically, `verdict` carries the last full CE verdict - rewritten every
  pass, never concatenated.

## Load-bearing reservation: no `pret` without a verified link

Mandatory distinction at every ⚠️/✅ verdict:

- **Cosmetic reservation** (wording, line ref, CVSS nuance) -> fixable by R1,
  `pret` allowed after handling.
- **Load-bearing reservation** = a link of the impact chain **not verified**
  on which the whole impact depends (e.g. "the viewer evaluates a
  space-prefixed formula", "the browser executes this sink", "the client
  renders this HTML"). -> `pret` **forbidden** until the link is proven by:
  (a) a real/live test, (b) an advisory/precedent covering **exactly** the
  case (not an extrapolation), or (c) explicit removal of the claim from the
  chain.

Extrapolating a precedent to an uncovered case = the reservation stays open.
A `pret` resting on an unproven load-bearing link will be killed at submission
after costing signal. Past case: a CE extrapolated tab-prefixed advisories to
single space; the real test showed no prefixed variant is evaluated ->
`ferme`/`informative`.

## Note: automatic CE/report tasks on `findings.py set status=contre_expertise`

`findings.py add <id> --program P` (default status `candidat`) records only the finding/package entry: it does NOT enqueue CE or report tasks while the dossier is still incomplete. When the repro, README and submission draft are ready, run `findings.py set <id> status=contre_expertise` (or `add --status contre_expertise` for an already-complete package). That transition automatically enqueues `ce-<id>` and `report-<id>` at the head of the queue (see `_maybe_ce_add`); the hook is idempotent and reports an existing active CE task without error. The `ce` lane is expected to be active whenever you transition candidates; to attach CE work without creating tasks, use `queue.py ce-add <id>` manually.
