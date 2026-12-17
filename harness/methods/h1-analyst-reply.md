# Method: replying to an H1 analyst's request for details

When an analyst asks for details on a
report (`envoye` + question), produce a reply draft before sending.
The file lives in `private-reports/<finding>/H1-REPLY-DRAFT.md`, with
the `author:`/`llm-policy:` comments at the top. **The agent never
sends**: the user re-reads and pastes on H1.

## Validated format (user feedback, #<report-id>)

- **English**, always - the channel is anglophone whatever the internal
  working language.
- **One section per analyst question**, the verbatim question as the
  section title (`## "..."`). Find the verbatim in the session history
  or the H1 notification - do not paraphrase.
- **Per section**: `Short answer:` in one sentence (the direct answer),
  then the argument, then the proof. All of it in a few lines.
- **No tables, no scenario multiplicity** in the reply - it makes it
  unreadable. Synthesize the measurements in 1-2 sentences
  ("~8% idle, ~22% under load") and **offer the details**:
  "Happy to share the full measurement tables / logs / scripts if
  useful". The data exists in `repro/`, it does not need to be pasted.
- **Numbers first**: the measured figure opens the reply, the mechanism
  follows. Honest limitations fit in one line max per section
  (test topology, synthetic load, unmeasured mode).
- **Every factual claim must be measured or traced to code** - the
  post-mortem CE showed that "anticipated" without measurement is exactly
  what the analyst sanctions ("observed or anticipate" -> answer
  observed when it is measured). **Qualify every bullet**:
  `(measured)` / `(analysis)` / `(code)` - the analyst distinguishes
  observed from anticipated, do not mix them.
- **Cited figures must reconcile with the offered logs**: if we offer
  "the full measurements", an aggregate percentage over campaigns with
  different setups (narrowed range vs default, different triggers)
  becomes a visible divergence as soon as the analyst opens the files.
  Cite the campaign and its rates, mention the variants in one line.
- **Disclose the caveats that affect realism**: a degraded measurement
  setup (narrowed range making the race deterministic, synthetic load,
  mono-apiserver topology) must appear, especially when the question
  is precisely about representativeness in prod. The honest
  version is often stronger (the attacker can compensate).
- **Vocabulary = measured fact**: if the curl got a response from
  both backends, it is misrouting/split-brain, not a "blackhole".
  Describe what was observed, not what could have been.
- Characters: safe ASCII (no em-dash, arrow, multiplication sign,
  ellipsis, curly quotes), no hard-wrap (one paragraph = one line). The
  The AGENTS.md characters/markdown rules apply.

## Anti-patterns

- Answering the questions we think we understood without the verbatim.
- Rewriting the whole report instead of answering the questions asked.
- CSV-like tables, A/B/C/D/E scene lists, footnotes: the analyst
  wants signal, not a dump.
- Inventing a plausible answer: if the data does not exist, say what
  is measured and what is not.

## Verification before sending

For high-stakes replies (report `pret`, contestable impact):
have a third-party model re-read the draft - the mechanics are encoded in
`harness/scripts/h1-reply-review.sh` (not shipped):

1. write the verbatim of the questions in `<finding>/QUESTIONS.md`;
2. write `H1-REPLY-DRAFT.md`;
3. `h1-reply-review.sh <finding-dir>` (not shipped) - one LLM pass, archived in
   `<finding>/reviews/pass-N-*/` (verdict + corrections + reviewed draft);
4. **apply or reject each correction after verification** -
   never blindly: the reviewer can hallucinate (a first pass :
   correction rejected, line verified at the audited commit); note the
   justified rejections in the draft's author header;
5. **iterate until SEND_AS_IS** (cap 4 passes, then escalate).
   Typical run: corrections decrease in number and severity
   (: 6 then 5 of which 4 retained then all-clear); the first pass
   finds factual divergences and mechanism errors,
   sometimes **in the original report** (a past case:
   attribution - the correction strengthened the finding).

A pre-fix pass: SEND_WITH_CHANGES -> 5 corrections ->
re-pass. A validated procedure: 3 passes -> SEND_AS_IS.
