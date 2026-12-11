"""Ledger integration for LangChain (`pip install "vottun-compliance[langchain]"`, langchain-core 1.x, Python 3.10+).

The hook point is a callback handler (a `langchain_core.callbacks.BaseCallbackHandler`). Pass it at request time so
that every child run (model, tools, nested chains) reports to it::

    from vottun_compliance.ledger.integrations.langchain import LedgerCallbackHandler

    handler = LedgerCallbackHandler(ledger_client, actor="agent:research")
    agent.invoke({"messages": [...]}, config={"callbacks": [handler]})

Mapping:
- a run is a root LangChain run (no parent_run_id: the chain, graph or agent you invoke, or a model or tool called
  on its own): its start -> agent.run_started, its end -> agent.run_finished (is_error on *_error). A run whose
  parent the handler never saw (a handler given to one component instead of at request time) is a run of its own;
  retrievers record nothing but keep the tree;
- on_tool_start + on_tool_end -> agent.tool_called (args: `inputs` when LangChain gives the dict, else the input
  string; result: the ToolMessage's content, or the output itself; is_error: on_tool_error, or a ToolMessage with
  status "error"); on_tool_error -> agent.tool_called with is_error and result_ref null;
- on_llm_end -> agent.model_called (`model`: the message's response_metadata model_name/model, else llm_output,
  else the ls_model_name metadata or invocation_params of the start callback; tokens: the messages'
  usage_metadata input_tokens / output_tokens, else llm_output token_usage).

trace_id: the root run's run_id (a UUID) as 32 hex, the id LangSmith shows for the trace. parent_ref: the run's
parent_run_id as text (a UUID, which follows the parent_ref rule).

Veto: with on_failure="block" the handler sets `raise_error = True` and on_tool_start raises LedgerUnavailable when
`client.raise_if_unavailable()` says the Ledger is unavailable; LangChain re-raises an error of a handler with
raise_error and calls on_tool_start before it runs the tool, so the tool does not run and the error reaches the
caller. The handler is a synchronous handler on purpose: LangChain swallows the errors of async (coroutine)
callbacks even with raise_error. Every other Ledger failure is caught and logged in every mode.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from ._core import Recorder, logger, pick

try:  # the framework's base class when it is installed; the handler also works without it (duck typing)
    from langchain_core.callbacks.base import BaseCallbackHandler as _HandlerBase
except Exception:  # noqa: BLE001 - not installed, or a Python version it does not support
    _HandlerBase = object  # type: ignore[assignment,misc]

__all__ = ["LedgerCallbackHandler"]


class LedgerCallbackHandler(_HandlerBase):  # type: ignore[misc,valid-type]
    """A LangChain callback handler that records Ledger events. Raises only the block-mode veto of a tool call."""

    run_inline = False

    def __init__(self, client: Any, *, actor: str = "agent:langchain", capture_content: bool = False,
                 on_event: Optional[Callable[[str, str, str], Any]] = None):
        self._rec = Recorder(client, framework="langchain", actor=actor, capture_content=capture_content,
                             on_event=on_event)
        self.raise_error = self._rec.blocking  # only the veto in on_tool_start ever raises
        self._root: Dict[Any, Any] = {}  # run_id -> the run_id of its root run (the Ledger run key)
        self._tools: Dict[Any, float] = {}  # tool run_id -> when it started
        self._models: Dict[Any, Optional[str]] = {}  # model run_id -> the model named at its start
        self._args: Dict[Any, Any] = {}  # tool run_id -> its arguments

    # the ignore_* switches of BaseCallbackHandler: this handler wants every event
    @property
    def ignore_llm(self) -> bool:
        return False

    @property
    def ignore_retry(self) -> bool:
        return False

    @property
    def ignore_chain(self) -> bool:
        return False

    @property
    def ignore_agent(self) -> bool:
        return False

    @property
    def ignore_retriever(self) -> bool:
        return False

    @property
    def ignore_chat_model(self) -> bool:
        return False

    @property
    def ignore_custom_event(self) -> bool:
        return False

    # -- runs ---------------------------------------------------------------------

    def _enter(self, run_id: Any, parent_run_id: Any):
        """The Ledger run of a LangChain run that starts now. A run without parent starts a Ledger run, and so does a
        run whose parent this handler never saw (a handler attached below the root, e.g. to one model): that run is
        then a Ledger run of its own, closed when it ends, with the unseen parent as its parent_ref."""
        with self._rec.lock:
            root = self._root.get(parent_run_id, run_id) if parent_run_id is not None else run_id
            self._root[run_id] = root
        return self._rec.run_for(root) or self._rec.start_run(root, root)

    def _leave(self, run_id: Any):
        """The Ledger run of a LangChain run that ends now; a root run ends its Ledger run after the caller records."""
        with self._rec.lock:
            root = self._root.pop(run_id, run_id)
        return root, self._rec.run_for(root)

    def _close_if_root(self, run_id: Any, root: Any, *, is_error: bool) -> None:
        if run_id == root:
            self._rec.finish_run(root, is_error=is_error)

    def _guard(self, what: str, fn, *args: Any, **kwargs: Any) -> None:
        try:
            fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - a Ledger failure never breaks the agent
            self._rec.log_failure("handle " + what, exc)

    # -- chains ---------------------------------------------------------------------

    def on_chain_start(self, serialized: Any, inputs: Any, *, run_id: Any, parent_run_id: Any = None,
                       **kwargs: Any) -> None:
        self._guard("on_chain_start", self._enter, run_id, parent_run_id)

    def on_chain_end(self, outputs: Any, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_chain_end", self._end_plain, run_id, False)

    def on_chain_error(self, error: BaseException, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_chain_error", self._end_plain, run_id, True)

    def _end_plain(self, run_id: Any, is_error: bool) -> None:
        root, _ = self._leave(run_id)
        self._close_if_root(run_id, root, is_error=is_error)

    # -- retrievers: no event of their own, but they are part of the run tree -------------

    def on_retriever_start(self, serialized: Any, query: Any, *, run_id: Any, parent_run_id: Any = None,
                           **kwargs: Any) -> None:
        self._guard("on_retriever_start", self._enter, run_id, parent_run_id)

    def on_retriever_end(self, documents: Any, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_retriever_end", self._end_plain, run_id, False)

    def on_retriever_error(self, error: BaseException, *, run_id: Any, parent_run_id: Any = None,
                           **kwargs: Any) -> None:
        self._guard("on_retriever_error", self._end_plain, run_id, True)

    # -- models ---------------------------------------------------------------------

    def on_chat_model_start(self, serialized: Any, messages: Any, *, run_id: Any, parent_run_id: Any = None,
                            metadata: Optional[dict] = None, **kwargs: Any) -> None:
        self._guard("on_chat_model_start", self._model_start, run_id, parent_run_id, metadata, kwargs)

    def on_llm_start(self, serialized: Any, prompts: Any, *, run_id: Any, parent_run_id: Any = None,
                     metadata: Optional[dict] = None, **kwargs: Any) -> None:
        self._guard("on_llm_start", self._model_start, run_id, parent_run_id, metadata, kwargs)

    def _model_start(self, run_id: Any, parent_run_id: Any, metadata: Any, kwargs: Dict[str, Any]) -> None:
        self._enter(run_id, parent_run_id)
        params = kwargs.get("invocation_params") or {}
        hint = pick(metadata, "ls_model_name") or pick(params, "model") or pick(params, "model_name")
        with self._rec.lock:
            self._models[run_id] = hint if isinstance(hint, str) else None

    def on_llm_end(self, response: Any, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_llm_end", self._model_end, response, run_id, parent_run_id)

    def on_llm_error(self, error: BaseException, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        def end() -> None:
            with self._rec.lock:
                self._models.pop(run_id, None)
            self._end_plain(run_id, True)

        self._guard("on_llm_error", end)

    def _model_end(self, response: Any, run_id: Any, parent_run_id: Any) -> None:
        root, run = self._leave(run_id)
        with self._rec.lock:
            hint = self._models.pop(run_id, None)
        if run is not None:
            model, input_tokens, output_tokens = _model_and_usage(response)
            self._rec.model_called(run, model=model or hint, input_tokens=input_tokens, output_tokens=output_tokens,
                                   parent=parent_run_id)
        self._close_if_root(run_id, root, is_error=False)

    # -- tools ------------------------------------------------------------------------

    def on_tool_start(self, serialized: Any, input_str: Any, *, run_id: Any, parent_run_id: Any = None,
                      inputs: Optional[dict] = None, **kwargs: Any) -> None:
        try:
            self._enter(run_id, parent_run_id)
            with self._rec.lock:
                self._tools[run_id] = self._rec.now()
                self._args[run_id] = (pick(serialized, "name") or kwargs.get("name"),
                                      inputs if inputs is not None else input_str)
            refused = self._rec.veto()
        except Exception as exc:  # noqa: BLE001
            self._rec.log_failure("handle on_tool_start", exc)
            return
        if refused is not None:  # the veto: LangChain re-raises it (raise_error) before the tool runs
            with self._rec.lock:
                self._tools.pop(run_id, None)
                self._args.pop(run_id, None)
                root = self._root.pop(run_id, run_id)
            if root == run_id:
                self._rec.finish_run(root, is_error=True)
            logger.error("ledger: on_failure=\"block\" and the Ledger is unavailable (%s: %s): the langchain "
                         "integration stops the tool call", refused.__class__.__name__, refused)
            raise refused

    def on_tool_end(self, output: Any, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_tool_end", self._tool_end, output, run_id, parent_run_id, False)

    def on_tool_error(self, error: BaseException, *, run_id: Any, parent_run_id: Any = None, **kwargs: Any) -> None:
        self._guard("on_tool_error", self._tool_end, None, run_id, parent_run_id, True)

    def _tool_end(self, output: Any, run_id: Any, parent_run_id: Any, raised: bool) -> None:
        root, run = self._leave(run_id)
        with self._rec.lock:
            started = self._tools.pop(run_id, None)
            name, args = self._args.pop(run_id, (None, None))
        is_error = raised
        result = output
        if not raised and _is_tool_message(output):
            result = output.content
            is_error = getattr(output, "status", "success") == "error"
            name = name or getattr(output, "name", None)
        if run is not None:
            self._rec.tool_called(run, tool_name=name, args=args, result=result, has_result=not raised,
                                  is_error=is_error, duration_ms=self._rec.ms_since(started), parent=parent_run_id)
        self._close_if_root(run_id, root, is_error=is_error)


def _is_tool_message(value: Any) -> bool:
    return getattr(value, "type", None) == "tool" and hasattr(value, "content") and hasattr(value, "tool_call_id")


def _model_and_usage(response: Any):
    """(model, input_tokens, output_tokens) of an LLMResult."""
    model = None
    input_tokens = output_tokens = None
    for batch in pick(response, "generations") or []:
        for generation in batch or []:
            message = pick(generation, "message")
            meta = pick(message, "response_metadata") or {}
            model = model or pick(meta, "model_name") or pick(meta, "model")
            usage = pick(message, "usage_metadata")
            if usage:
                input_tokens = (input_tokens or 0) + (pick(usage, "input_tokens") or 0)
                output_tokens = (output_tokens or 0) + (pick(usage, "output_tokens") or 0)
    llm_output = pick(response, "llm_output") or {}
    model = model or pick(llm_output, "model_name") or pick(llm_output, "model")
    if input_tokens is None and output_tokens is None:
        usage = pick(llm_output, "token_usage") or pick(llm_output, "usage") or {}
        input_tokens = pick(usage, "input_tokens") if pick(usage, "input_tokens") is not None else pick(usage, "prompt_tokens")
        output_tokens = pick(usage, "output_tokens") if pick(usage, "output_tokens") is not None else pick(usage, "completion_tokens")
    return (model if isinstance(model, str) else None), input_tokens, output_tokens
