"""Scripted stand-in for a local model (tests only; no model or network involved)."""

from agentshield.llm.client import LLMUnavailable


class ScriptedModel:
    name = "scripted"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts: list[str] = []

    def complete(self, prompt: str, *, system: str | None = None) -> str:
        self.prompts.append(prompt)
        answer = self.answers.pop(0) if self.answers else "{}"
        if isinstance(answer, Exception):
            raise answer
        return answer


def unavailable():
    return ScriptedModel(LLMUnavailable("connection refused"))
