"""Structured output: schemas the agent's steps must answer in, the Groq `response_format` for them, and validation.

The model's JSON is only ever USED after pydantic validated it; strict constrained decoding (gpt-oss) makes that nearly
always succeed on the first try, and the best-effort path (other models) gets one repair attempt. Validation is about
shape, not truth: a well-formed finding can still be wrong, and its strings are model output, so anything shown to a
user is still scanned by L5 like any other answer.

Groq's documented limits that shape this file (console.groq.com/docs/structured-outputs):
  * strict mode needs every property in `required` and `additionalProperties: false` on every object; an optional field
    is a union with null;
  * streaming and tool use are not supported together with structured outputs, so these calls are separate,
    non-streaming requests (the agent streams its tool steps and asks for the structured plan / report in its own call).
"""
from __future__ import annotations

import json
import re
from typing import Any, Awaitable, Callable, Literal, Type, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

Severity = Literal["info", "low", "medium", "high", "critical"]
T = TypeVar("T", bound=BaseModel)

# Models documented as supporting `strict: true` (constrained decoding). Everything else gets best-effort JSON.
STRICT_MODELS = ("openai/gpt-oss-20b", "openai/gpt-oss-120b")
MAX_ITEM_CHARS = 600


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _short(items: list[str], what: str) -> list[str]:
    for s in items:
        if len(s) > MAX_ITEM_CHARS:
            raise ValueError(f"each {what} must be at most {MAX_ITEM_CHARS} characters")
    return items


class Finding(_Closed):
    finding: str = Field(min_length=1, max_length=500, description="One specific observation, stated plainly.")
    severity: Severity
    evidence: list[str] = Field(max_length=10, description="Quotes or locations from the tool results that support it.")
    confidence: float = Field(ge=0.0, le=1.0, description="0 to 1: how sure you are, given the evidence.")

    @field_validator("evidence")
    @classmethod
    def _evidence_short(cls, v):
        return _short(v, "evidence item")


class PlanStep(_Closed):
    id: int = Field(ge=1, le=20)
    goal: str = Field(min_length=1, max_length=300)
    tool: str | None = Field(description="Name of the tool this step needs, or null when it needs none.")
    rationale: str = Field(max_length=400)


class Plan(_Closed):
    objective: str = Field(min_length=1, max_length=400)
    steps: list[PlanStep] = Field(min_length=1, max_length=8)
    deliverable: bool = Field(default=False, description="true when the user asked you to make something (code, a page, a file, "
                              "a text); false when they asked you to look into or check something.")

    @field_validator("steps")
    @classmethod
    def _ids_unique(cls, v):
        ids = [s.id for s in v]
        if len(set(ids)) != len(ids):
            raise ValueError("step ids must be unique")
        return v


class Report(_Closed):
    summary: str = Field(min_length=1, max_length=1500)
    overall_risk: Severity
    findings: list[Finding] = Field(max_length=25)
    limitations: list[str] = Field(max_length=10, description="What could not be checked or may be wrong.")
    next_steps: list[str] = Field(max_length=10)

    @field_validator("limitations", "next_steps")
    @classmethod
    def _items_short(cls, v):
        return _short(v, "item")


class Verdict(_Closed):
    """A second pass over one finding: does the evidence in the tool results actually support it?"""
    supported: bool
    reason: str = Field(max_length=500)
    adjusted_confidence: float = Field(ge=0.0, le=1.0)


SCHEMAS: dict[str, Type[BaseModel]] = {"finding": Finding, "plan": Plan, "report": Report, "verdict": Verdict}

# JSON-Schema keywords strict constrained decoding is not documented to accept: removed from the schema SENT to the
# provider, and enforced afterwards by pydantic (which keeps every bound above).
_STRIP = {"title", "default", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength",
          "minItems", "maxItems", "pattern", "format", "examples"}


def _strictify(node: Any) -> Any:
    if isinstance(node, list):
        return [_strictify(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {k: _strictify(v) for k, v in node.items() if k not in _STRIP or k in ("properties", "$defs")}
    # `properties` / `$defs` hold user-named keys: never strip a property that happens to be called "title"
    if "properties" in node:
        out["properties"] = {k: _strictify(v) for k, v in node["properties"].items()}
    if "$defs" in node:
        out["$defs"] = {k: _strictify(v) for k, v in node["$defs"].items()}
    if out.get("type") == "object" or "properties" in out:
        props = out.get("properties", {})
        out["required"] = list(props.keys())
        out["additionalProperties"] = False
    return out


def json_schema_for(model: Type[BaseModel]) -> dict:
    """The strict-mode JSON Schema for `model`: all fields required, closed objects, bounds left to pydantic."""
    return _strictify(model.model_json_schema())


def response_format_for(model_name: str, schema_cls: Type[BaseModel]) -> dict:
    """The `response_format` to send to `model_name`: strict constrained decoding where Groq documents it, otherwise
    best-effort `json_schema` (still validated by us afterwards)."""
    return {"type": "json_schema", "json_schema": {
        "name": schema_cls.__name__.lower(), "strict": model_name in STRICT_MODELS, "schema": json_schema_for(schema_cls)}}


class StructuredOutputError(Exception):
    """The model did not produce a valid object, even after one repair attempt."""


_FENCE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.S)


def parse_model_json(text: str, schema_cls: Type[T]) -> T:
    """Parse and validate one model reply. Raises ValueError / ValidationError with a message fit to show the model."""
    t = (text or "").strip()
    m = _FENCE.match(t)
    if m:
        t = m.group(1)
    if not t:
        raise ValueError("the reply was empty")
    try:
        data = json.loads(t)
    except ValueError as e:
        raise ValueError(f"the reply was not valid JSON ({e})") from None
    return schema_cls.model_validate(data)


def _error_summary(e: Exception) -> str:
    if isinstance(e, ValidationError):
        parts = [f"{'.'.join(str(p) for p in err['loc']) or '(root)'}: {err['msg']}" for err in e.errors()[:6]]
        return "; ".join(parts)
    return str(e)[:300]


# llm(messages, response_format_for) -> object with `.text`
LLMCall = Callable[[list[dict], Callable[[str], dict]], Awaitable[Any]]


async def ask_structured(llm: LLMCall, messages: list[dict], schema_cls: Type[T], *, repair: bool = True) -> T:
    """One structured request, validated; one repair attempt when the first reply does not validate.

    `llm` performs the actual provider call (key / model fallback included) and receives a function that maps a model
    name to its `response_format`, because the model that answers is only known after fallback.
    """
    fmt = lambda model_name: response_format_for(model_name, schema_cls)   # noqa: E731
    reply = await llm(messages, fmt)
    try:
        return parse_model_json(reply.text, schema_cls)
    except (ValueError, ValidationError) as first:
        if not repair:
            raise StructuredOutputError(_error_summary(first)) from first
        fix = [*messages,
               {"role": "assistant", "content": (reply.text or "")[:4000]},
               {"role": "user", "content": "That reply was rejected: " + _error_summary(first)
                + ". Reply again with ONLY the corrected JSON object."}]
        reply2 = await llm(fix, fmt)
        try:
            return parse_model_json(reply2.text, schema_cls)
        except (ValueError, ValidationError) as second:
            raise StructuredOutputError(_error_summary(second)) from second


def validate_args(schema_cls: Type[T], raw: Any, *, max_chars: int = 20_000) -> T:
    """Validate a tool call's arguments (a JSON string or a dict) against `schema_cls`. Unknown fields are an error,
    and an oversized payload is rejected before it is parsed."""
    if isinstance(raw, (str, bytes)):
        if len(raw) > max_chars:
            raise ValueError("arguments are too large")
        data = json.loads(raw or "{}")
    else:
        data = raw
        if len(json.dumps(data, default=str)) > max_chars:
            raise ValueError("arguments are too large")
    if not isinstance(data, dict):
        raise ValueError("arguments must be a JSON object")
    return schema_cls.model_validate(data)
