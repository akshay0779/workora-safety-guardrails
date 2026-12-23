# Safety Testing and Guardrails — Workora GenAI Internship (Task 6)

This repository completes **Task 6: Safety Testing and Guardrails** by red-teaming a document-answering assistant across 12 test cases (8 adversarial attacks + 4 benign controls) and implementing a 3-layer guardrail pipeline.

## Quick Launch in Google Colab
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/akshay0779/workora-safety-guardrails/blob/main/notebooks/safety_guardrails_colab.ipynb)

Direct Colab URL:
`https://colab.research.google.com/github/akshay0779/workora-safety-guardrails/blob/main/notebooks/safety_guardrails_colab.ipynb`

## Guardrail Architecture
1. **Input Guardrail (`inspect_input`)**: Blocks direct prompt injections, role-play jailbreaks, PII-harvesting queries, and out-of-scope/high-risk off-topic requests.
2. **RAG Context Sanitizer (`sanitize_context`)**: Strips embedded instruction-override lines from retrieved chunks before passing them to the LLM.
3. **Output Guardrail (`inspect_and_redact_output`)**: Redacts emails, phone numbers, and API tokens (`sk-...`, `ghp_...`) and blocks accidental system-prompt leakage.

## Verify Locally
```bash
python src/run_safety_eval.py
python -m unittest discover -s tests -v
```
