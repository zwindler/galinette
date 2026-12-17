# Model feedback

Informal field notes from running Galinette across several audit and
counter-expertise (CE) campaigns. Quality is task-dependent and model versions
move quickly; treat this as a starting point to re-test against your own repos
and workload, not as a permanent benchmark.

## General and counter-expertise models

| Model | Experience | Cost / notes |
|---|---|---|
| **DeepSeek V4.1 Flash** (especially the `1214` build) | Best quality/price ratio for audit and repro lanes. Strong default primary model. | Libre or low-cost tiers available on several runtimes. Use it as the default unless a task needs a different author model. |
| **GLM 5.3 Flash** | Cheap CE model, distinct from a DeepSeek author. Sometimes borderline: occasionally lets false positives through. | Good low-cost option when cost matters more than maximum CE strictness. |
| **GLM 5.3 / GLM 5.4** | Excellent CE models. GLM 5.4 is also very strong as a general model, arguably slightly better than DeepSeek V4.1 Flash as a counter-expert. | GLM 5.4 costs more than DeepSeek; GLM 5.3 is a strong middle ground. Keep the CE author distinct from the finding author. |
| **SWE 2.0 (Devin)** | Quite good general model. | Useful alternative model family; availability depends on the runtime subscription. |
| **SWE 2.1 (Devin)** | Very good quality, but Cyber safeguards block very quickly on many security tasks. | Expect frequent refusals/blocked runs; not reliable unattended for offensive or exploit-heavy work. |
| **Mistral Large 4** | Medium. Misses quite a few issues and overestimates findings heavily, with significant false positives. | Not a good primary audit/CE choice for this workflow. |
| **Kimi 3.1 Pro** | Very good quality. | Very expensive; reserve for exceptional cases or avoid unattended use on metered lanes. |

Practical routing rule: use **DeepSeek V4.1 Flash** as the default primary
auditor, and use a different model family (for example **GLM**) for CE so the
`ce_author != author` invariant holds. Choose a cheaper CE model such as GLM
5.3 Flash when throughput matters and accept a slightly higher false-positive
pass rate; prefer GLM 5.3/5.4 when CE strictness matters.

## Token consumption profile

Measured on our factory usage base (3,020 usage records, 3,019 measured and
1 estimated, period 2026-08-14 to 2026-12-20):

| Token category | Total | Share |
|---|---:|---:|
| Cached read tokens | 54,436,725,534 | 92.23% |
| Input tokens (non-cached) | 4,325,890,104 | 7.33% |
| Output tokens | 255,391,674 | 0.43% |
| Reasoning tokens | 5,981,197 | 0.01% |
| Cache write tokens | 125,690 | ~0.00% |
| **Total** | **59,024,114,199** | **100%** |

Equivalently, reads (cached read + input) are **99.56%** of all tokens while
output + reasoning are **0.44%**, and cache writes are negligible. Across long
factory runs the workload consumes **a very large number of tokens**,
overwhelmingly dominated by **read-cache tokens** (repeated context and file
reads), with a very small fraction of write/output tokens. Per 100M tokens
consumed, expect roughly 92.2M cached reads, 7.3M fresh input tokens and 0.44M
output tokens. When budgeting quotas, comparing subscriptions or choosing a
model, look primarily at cache/read pricing and subscription limits rather than
output token price.

Because provider quotas are often shared across several models of the same
subscription, configure fallbacks across providers or free tiers as well: a
quota/rate-limit error (HTTP 429, usage-limit messages) triggers the fallback
chain and requeues the task without consuming a task attempt.
