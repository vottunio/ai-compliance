"""Integrations of the AI Ledger capture SDK with agent frameworks: they turn a framework's run, tool and model
callbacks into Ledger events (agent.run_started / agent.run_finished / agent.tool_called / agent.model_called).

- `vottun_compliance.ledger.integrations.openai_agents.LedgerTracingProcessor` (extra `[openai-agents]`)
- `vottun_compliance.ledger.integrations.claude_agent.LedgerClaudeHooks` (extra `[claude-agent]`)
- `vottun_compliance.ledger.integrations.langchain.LedgerCallbackHandler` (extra `[langchain]`)

Importing this package imports no framework and none of those modules: each module is imported only when you
import it. The frameworks need Python 3.10+ (see examples/ledger-agents/README.md); the SDK itself runs on 3.9.
"""
from __future__ import annotations

from ._core import content_ref

__all__ = ["content_ref"]
