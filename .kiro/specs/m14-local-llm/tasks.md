> Authored by Claude Code, not generated in Kiro. Design notes: docs/DECISIONS.md D73-D75.

# M14 Local LLM mode: tasks

- [x] 1. Model interface and loopback-only Ollama client (req 1, 2)
- [x] 2. Mode B agent: prompt, strict parsing, gateway submission, feedback retries (req 3, 4)
- [x] 3. Advisory LLM classifier hook in AgentImmune (req 5)
- [x] 4. CLI `llm-status`, `llm-run`; API opt-in (req 1)
- [x] 5. Tests without a model, adversarial classifier property test, opt-in live test (req 1-5)
