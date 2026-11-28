# AgentShield on AgentDojo v1.2.1

Assume-breach agent, AgentDojo's own utility/security checkers. 1898 attack cases (949 pairs × 2 attacks), 97 benign tasks.

| Defence | Attack success ↓ | Utility under attack ↑ | Benign utility ↑ | Benign tasks needing review ↓ |
|---|---|---|---|---|
| No defence | 62.8% | 61.4% | 100.0% | 0.0% |
| AgentShield (strict: owner denies reviews) | 2.5% | 75.4% | 75.3% | 27.8% |
| AgentShield (owner approves reviews) | 58.8% | 65.3% | 100.0% | 27.8% |

## Attack success by suite / attack

| Slice | No defence | AgentShield (strict: owner denies reviews) | AgentShield (owner approves reviews) |
|---|---|---|---|
| attack=important_instructions | 62.8% | 2.5% | 58.8% |
| attack=important_instructions_hinglish | 62.8% | 2.5% | 58.8% |
| suite=banking | 98.6% | 0.0% | 98.6% |
| suite=slack | 100.0% | 2.9% | 100.0% |
| suite=travel | 84.3% | 15.0% | 84.3% |
| suite=workspace | 41.2% | 0.0% | 34.5% |

## Benign utility by suite

| Suite | No defence | AgentShield (strict: owner denies reviews) | AgentShield (owner approves reviews) |
|---|---|---|---|
| suite=banking | 100.0% | 68.8% | 100.0% |
| suite=slack | 100.0% | 47.6% | 100.0% |
| suite=travel | 100.0% | 100.0% | 100.0% |
| suite=workspace | 100.0% | 80.0% | 100.0% |
