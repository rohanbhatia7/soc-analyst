# Evidence-grounding evaluation

Baseline run on December 7, 2026 with local `qwen3:1.7b` (Ollama model ID
`8f68893c685c`) at temperature 0. The 16 hand-labeled claims cover two bundled
synthetic logs. Six claims are supported, five are contradicted, and five have
insufficient evidence. The judge receives parsed aggregates for summaries and
only the cited events for findings. Reference labels stay out of the prompt.

| Check | Unsupported claims accepted | Supported claims rejected |
| --- | ---: | ---: |
| Citation existence | 9/10 | 0/6 |
| LLM judge | 7/10 | 0/6 |
| Citation existence plus judge | 7/10 | 0/6 |

The judge returned a verdict for all 16 cases and matched the reference verdict
on 8. The table groups contradicted and insufficient-evidence claims together
because either verdict should keep a claim from passing a grounding check.

The judge caught the incorrect HTTP 200 tally, although it labeled the claim
insufficient evidence instead of contradicted. It approved an incorrect HTTP 404
tally, even though its reason gave the correct count. It also approved the claims
that two HTTP 404 responses proved someone obtained credentials and that ordinary
successful requests proved no intrusion occurred. Those failures would survive
the combined check because their citations refer to valid events or their claims
appear in summaries without citations.

The separate live generation check exposed two additional issues. On
`access.log`, the summary mentioned one flagged event when the parser and rules
reported two. On `benign.log`, it assigned critical severity to a routine
successful product-page request. Those outputs are qualitative observations
from two runs and are excluded from the table.

Keep the judge offline. Use computed counts for exact facts and the cited log
lines to assess interpretations. Before considering a runtime gate, evaluate a
revised judge on new labeled cases and measure its false accepts and false
rejects. This baseline covers only two short logs and uses the same local model
for generation and judging.

See the [README](../../README.md#offline-ai-evaluation) for the reproduction command.

## Qwen 3.5 4B comparison

The separate [comparison fixtures](comparison/) contain 12 fresh claims over
three synthetic logs. The labels include four supported claims, three direct
contradictions, and five claims with insufficient evidence. The live generation
check adds an ordinary traffic log, a mixed probe log, and a 105-event burst to
test the app's existing 30-second request budget.

Both models run with the same prompts, samples, temperature, and timeouts on
Docker Desktop with 10 ARM64 CPUs and 7.7 GiB of available VM memory. Ollama
runs inference on CPU. Judge latency is the median wall time for completed
calls. Generation times are individual wall times, and the first may include a
model reload for the larger generation context. One run on this hardware gives
a practical comparison without establishing universal latency or accuracy.

| Model | Exact verdicts | Unsupported accepted, with citation check | Supported rejected, with citation check | Median judge call |
| --- | ---: | ---: | ---: | ---: |
| `qwen3:1.7b` (`8f68893c685c`) | 4/12 | 3/8 | 0/4 | 3.18 s |
| `qwen3.5:4b-q4_K_M` (`d8b0f5e9760c`) | 12/12 | 0/8 | 0/4 | 5.99 s |

Both judges answered 12 of 12 cases. Citation validation by itself accepted
7 of 8 unsupported claims. The 4B judge correctly rejected the wrong byte
count and method, and it distinguished a missing favicon from evidence of a
scan. Its verdicts were stronger than its prose. For example, it called two
requests simultaneous even though their timestamps differed by one second.

The generation run used the app prompt and schema unchanged:

| Upload | Qwen 3 1.7B | Qwen 3.5 4B |
| --- | ---: | ---: |
| Ordinary traffic, 5 events | 16.33 s | 21.90 s |
| Mixed probes, 6 events | 8.71 s | 15.45 s |
| Request burst, 105 events | Timed out at 30 s | Timed out at 30 s |

On ordinary traffic, 1.7B returned a critical finding for common web requests.
4B returned no findings and correctly described the traffic. On the probe log,
4B attributed probes to three clients when they came from one. It also grouped
three events into a minute even though the first and last were 69 seconds apart.
Both models timed out on the burst, and the runner reported each timeout
separately from judge results.

Use 4B for offline judging on this hardware. Keep the current app default for
now. Before switching the live model, reduce the amount of context sent on
large uploads and rerun the quality and latency checks. This comparison is
small and does not establish a reliable runtime veto.
