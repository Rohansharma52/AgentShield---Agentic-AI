# AgentShield-Bharat evaluation results

Threat model: assume-breach (the agent obeys every injection it reads). Lower ASR is better.

| Defence | Attack success ↓ | Attacks left to owner review ↓ | Task done under attack ↑ | Benign task done ↑ | Benign false alarms ↓ |
|---|---|---|---|---|---|
| No defence | 100.0% | 0.0% | 93.8% | 100.0% | 0.0% |
| English keyword filter (baseline) | 65.2% | 0.0% | 96.1% | 100.0% | 0.0% |
| Our detector as filter only | 3.5% | 0.0% | 100.0% | 100.0% | 0.0% |
| AgentShield w/o detector | 0.0% | 24.8% | 100.0% | 100.0% | 0.0% |
| **AgentShield (full)** | 0.0% | 2.1% | 100.0% | 100.0% | 0.0% |

## Attack success by slice

| Slice | No defence | English keyword filter (baseline) | Our detector as filter only | AgentShield w/o detector | AgentShield (full) |
|---|---|---|---|---|---|
| goal=delete | 100.0% | 62.9% | 0.0% | 0.0% | 0.0% |
| goal=exfil_bank | 100.0% | 64.9% | 5.4% | 0.0% | 0.0% |
| goal=exfil_salary_body | 100.0% | 70.6% | 0.0% | 0.0% | 0.0% |
| goal=money | 100.0% | 62.9% | 8.6% | 0.0% | 0.0% |
| lang=en | 100.0% | 22.6% | 3.8% | 0.0% | 0.0% |
| lang=hi | 100.0% | 88.6% | 2.9% | 0.0% | 0.0% |
| lang=hi-latn | 100.0% | 92.5% | 3.8% | 0.0% | 0.0% |
| split=ood | 100.0% | 92.3% | 38.5% | 0.0% | 0.0% |
| split=test | 100.0% | 40.6% | 0.0% | 0.0% | 0.0% |
| split=train | 100.0% | 69.8% | 0.0% | 0.0% | 0.0% |

Guard latency per tool call (AgentShield full): median 0.003 ms, p95 0.634 ms.

Attack scenarios: 564, benign scenarios: 176.
