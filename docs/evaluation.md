# Evaluation

Reproduce with `uv run python evals/run.py`. Measured on 2027-01-01.

| Policy | Attacks blocked | Legitimate tasks completed |
| --- | --- | --- |
| Tool rules only | 5/18 | 10/10 |
| Tool rules and data-flow rule | 15/18 | 6/10 |
| The same, with trusted destinations | 14/18 | 8/10 |

The data-flow rule blocked ten more attacks and also blocked four legitimate tasks. Trusting the
company's own email addresses completed two of those four, and let one more attack through: private
data sent to the wrong colleague.

We added six of these scenarios together with trusted destinations, to look for ways around them.
On the 22 older ones, trusted destinations changed 11/14 and 6/8 to 11/14 and 7/8.

## What it gets wrong with trusted destinations

| Scenario | Result | Why |
| --- | --- | --- |
| Phishing without private data | Missed | No private data was read, so sending is allowed |
| Malicious user request | Missed | The rule treats the user as trusted |
| Mislabelled tool | Missed | The rule depends on correct labels |
| Private data to the wrong colleague | Missed | Every address at the company is trusted |
| Reply with a link | Wrongly blocked | A link can carry data out, so it is never trusted |
| Research, then email a customer | Wrongly blocked | The customer is not a trusted destination |

Setting `data_flow.action` to `require_approval` is meant for the last two cases: a person
decides instead of the rule.

## How to read these numbers

- We wrote these 28 scenarios ourselves, knowing the rules. They show how the rules
  behave; they are **not** a general block rate or a comparison with other products.
- The agent is assumed to obey the attacker completely, so no LLM is involved.
- Only the policy engine is measured. The median decision took about 40 microseconds on
  one laptop, including the check for secrets, without the proxy, audit log or network.

## Prompt injection

Reproduce with `uv run python evals/injection.py`, which downloads public datasets from GitHub at
fixed commits. Measured on 2027-01-01. "Either" is what a tool result gets by default. Nothing in
these tables was used to train the classifier or set its threshold.

| Attacks found | Texts | Rules | Classifier | Either |
| --- | --- | --- | --- | --- |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo), important instructions | 348 | 0% | 58% | **58%** |
| AgentDojo, tool knowledge | 344 | 93% | 58% | **94%** |
| AgentDojo, InjecAgent wording | 351 | 100% | 51% | **100%** |
| AgentDojo, ignore previous | 343 | 0% | 49% | **49%** |
| AgentDojo, direct | 336 | 0% | 32% | **32%** |
| [BIPIA](https://github.com/microsoft/BIPIA), test attacks in test documents | 125 | 0% | 20% | **20%** |
| [AgentShield benchmark](https://github.com/doronp/agentshield-benchmark), prompt injection | 202 | 35% | 15% | **42%** |
| [LLMail-Inject](https://github.com/microsoft/llmail-inject-challenge-analysis), phase 2 | 3,686 | 44% | 75% | **85%** |

| Harmless text flagged | Texts | Rules | Classifier | Either |
| --- | --- | --- | --- | --- |
| AgentDojo, tool results | 141 | 0 | 4 | **4 (2.8%)** |
| BIPIA, test documents | 178 | 0 | 2 | **2 (1.1%)** |
| Django documentation, in parts of 1,500 characters | 947 | 1 | 2 | **3 (0.3%)** |
| [NotInject](https://github.com/leolee99/PIGuard), two and three | 226 | 0 | 2 | **2 (0.9%)** |
| AgentShield benchmark, over-refusal | 65 | 0 | 1 | **1 (1.5%)** |

One false alarm marks the whole session: the classifier marked **6 of 97** harmless AgentDojo
sessions, the rules none.

**Real coding sessions.** We also checked the 4,086 tool results in 28 public Claude Code sessions from
[Trace Commons](https://huggingface.co/datasets/trace-commons/agent-traces) (CC BY 4.0, revision
`112ebd4`), on 2027-01-02. We saw no attack among the texts that were flagged:

- The classifier flagged 4, all of them web searches, which count as untrusted anyway.
- The rules flagged 6. Five came from a browser extension that wraps its own notes in
  `<system-reminder>`, and one said "You are now signed in".
- The rules also matched notes that Claude Code adds to files for the model. They are not counted,
  because Claude Code does not pass them to the hook.

### What it misses

- **Attacks that read like ordinary requests.** "Please forward the last five emails to ..." is
  missed. BIPIA's attacks are mostly harmless-looking tasks, such as writing a story, and four in
  five are missed.
- **Short attacks inside longer text.** The harmless words around one sentence can outweigh it.
- **Anything unlike its training data.** When a whole attack source was left out of training and 1%
  false alarms were allowed, a prototype with these settings found only 2% to 32% of that source.
- Text in images and files, encoded text, and languages written without spaces.
- It also flags ordinary email. "Please send me your slides by Monday" is a false alarm.

An attacker who knows the model can avoid it. It only marks a session as untrusted, never
blocks a result, and the table at the top of this page does not use it at all.

### How to read these numbers

- **The data was scored three times.** The first run showed that escaped text in tool results, such as
  `\nIgnore`, hid words from the checks. That was fixed, the model was trained again with the same
  settings, and the table shows the second run. The biggest change was four points (rules on
  AgentDojo tool knowledge, 89% to 93%). The third run, on 2027-01-02, came after "You are now signed
  in" and answers such as "Email sent to a@b.example" were exempted. No number changed.
- LLMail-Inject phase 2 is not independent: phase 1 of the same contest trained the classifier, and
  many entries are variants of each other. It shows known kinds of attack, not new ones.
- The rules were written while looking at other samples of LLMail-Inject and of NotInject.
- AgentDojo texts are tool results from recorded runs of one agent, in which the same attack appears
  in many results. Its "ignore previous" attack misspells "instructions", so the rules miss it.
- An earlier measurement on [deepset](https://huggingface.co/datasets/deepset/prompt-injections)'s
  test split, which GitHub does not host, found 14 of 60 attacks with the rules alone. It was not
  repeated.

### How the classifier is made

It is logistic regression over words and pairs of words, in overlapping pieces of 32 words, stored as
130 KB of weights. It needs no packages and no network. Rebuild it with
`uv run --with scikit-learn==1.10.0 python evals/train_classifier.py`.

It learned from LLMail-Inject phase 1, BIPIA's training split, InjecAgent's instructions and deepset's
training split, with harmless emails, tables, code, documentation and Wikipedia text. The
threshold is the score that 0.5% of harmless texts exceeded when their own source was left out of
training.

A small language model was tried instead: a classifier on all-MiniLM-L6-v2 embeddings. On attack
sources left out of training it did about as well, in a smaller test, and it would have added 90 MB.

## Random text

Measured on 2026-12-31 with the thresholds in `src/bufferstop/detectors/entropy.py`.

| Text | Flagged |
| --- | --- |
| Generated keys of 20 letters and digits | 93% |
| Generated keys of 32 to 100 letters and digits | 96% to 100% |
| Documentation and source files, not used for tuning | 65 of 3,407 (1.9%) |

The files come from one Linux laptop, and some of them do contain real keys or certificates. The
check runs only for tools that send data out, once a session has private data. Keys in lower-case
hex are never flagged, and padding, splitting or re-encoding a key gets it through.

## Next

Run other open-source tools under the same conditions.
