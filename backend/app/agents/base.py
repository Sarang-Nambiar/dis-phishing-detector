"""Base class shared by all agents: LLM configuration and a tool-calling run loop."""

import os

from langchain_anthropic import ChatAnthropic
from langgraph.prebuilt import create_react_agent

DEFAULT_MODEL = "claude-sonnet-5"


class BaseAgent:
    name: str = "base"
    system_prompt: str = ""
    tools: list = []

    def __init__(self, model: str | None = None, temperature: float = 0.0):
        self.llm = ChatAnthropic(
            model=model or os.getenv("PHISHING_DETECTOR_MODEL", DEFAULT_MODEL),
            temperature=temperature,
            max_tokens=4096,
        )
        self.executor = create_react_agent(self.llm, tools=self.tools, prompt=self.system_prompt)

    def run(self, task: str) -> str:
        """Run the agent on a task and return its final text answer."""
        result = self.executor.invoke(
            {"messages": [{"role": "user", "content": task}]},
            config={"recursion_limit": 25},
        )
        return _message_text(result["messages"][-1].content)


def _message_text(content) -> str:
    """Anthropic responses can be a string or a list of content blocks."""
    if isinstance(content, str):
        return content
    return "\n".join(
        block.get("text", "") for block in content
        if isinstance(block, dict) and block.get("type") == "text"
    )
