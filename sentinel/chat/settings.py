"""Per-request chat generation settings: parsed, validated and clamped on the SERVER.

A client may choose among the operator's allowed models and tune temperature / output length / reasoning effort inside
fixed bounds. It can never set the system prompt (the canary lives there) or an arbitrary model id (spend control).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

EFFORTS = ("low", "medium", "high")
TEMPERATURE_RANGE = (0.0, 2.0)
MAX_TOKENS_FLOOR = 16


class OptionError(ValueError):
    """A chat option the client sent is not acceptable (the API answers 422 with this message)."""


@dataclass(frozen=True)
class ChatOptions:
    model: str | None          # None -> the operator default (LLM_MODEL_OVERRIDE)
    temperature: float
    max_tokens: int
    reasoning_effort: str
    sources: tuple[str, ...] = ()   # restrict knowledge-base retrieval to documents from these sources (empty = all)
    external: tuple[str, ...] = ()  # Groq's server-side tools to allow (NOT mediated by L4; see config.CHAT_EXTERNAL_TOOLS)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sources"] = list(self.sources)
        d["external"] = list(self.external)
        return d


def _number(name: str, v) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise OptionError(f"'{name}' must be a number.")
    if v != v or v in (float("inf"), float("-inf")):
        raise OptionError(f"'{name}' must be a finite number.")
    return float(v)


def default_options(cfg) -> ChatOptions:
    return ChatOptions(model=None, temperature=float(cfg.CHAT_TEMPERATURE),
                       max_tokens=int(min(max(cfg.CHAT_MAX_TOKENS, MAX_TOKENS_FLOOR), cfg.CHAT_MAX_TOKENS_CAP)),
                       reasoning_effort=cfg.CHAT_REASONING_EFFORT if cfg.CHAT_REASONING_EFFORT in EFFORTS else "medium")


def parse_options(raw, cfg) -> ChatOptions:
    """`raw` is the request's optional "options" object. Unknown keys are ignored; bad values raise OptionError;
    numbers outside the allowed range are clamped (the response reports the effective values)."""
    base = default_options(cfg)
    if raw is None:
        return base
    if not isinstance(raw, dict):
        raise OptionError("'options' must be an object.")
    model, temperature, max_tokens, effort = base.model, base.temperature, base.max_tokens, base.reasoning_effort
    sources: tuple[str, ...] = ()
    external: tuple[str, ...] = ()
    if raw.get("model") is not None:
        m = raw["model"]
        if not isinstance(m, str) or m not in cfg.CHAT_MODELS:
            raise OptionError(f"'model' must be one of: {', '.join(cfg.CHAT_MODELS)}.")
        model = m
    if raw.get("temperature") is not None:
        lo, hi = TEMPERATURE_RANGE
        temperature = min(max(_number("temperature", raw["temperature"]), lo), hi)
    if raw.get("max_tokens") is not None:
        max_tokens = int(min(max(_number("max_tokens", raw["max_tokens"]), MAX_TOKENS_FLOOR), cfg.CHAT_MAX_TOKENS_CAP))
    if raw.get("reasoning_effort") is not None:
        e = raw["reasoning_effort"]
        if e not in EFFORTS:
            raise OptionError(f"'reasoning_effort' must be one of: {', '.join(EFFORTS)}.")
        effort = e
    if raw.get("sources") is not None:
        src = raw["sources"]
        if not isinstance(src, list) or not all(isinstance(x, str) for x in src):
            raise OptionError("'sources' must be a list of strings.")
        sources = tuple(dict.fromkeys(x.strip()[:120] for x in src if x.strip()))[:10]
    if raw.get("external") is not None:
        ext = raw["external"]
        if not isinstance(ext, list) or not all(isinstance(x, str) for x in ext):
            raise OptionError("'external' must be a list of tool names.")
        bad = [x for x in ext if x not in cfg.CHAT_EXTERNAL_TOOLS]
        if bad:
            raise OptionError(f"'external' may only contain: {', '.join(cfg.CHAT_EXTERNAL_TOOLS) or '(none are enabled on this server)'}.")
        external = tuple(dict.fromkeys(ext))
    return ChatOptions(model, temperature, max_tokens, effort, sources, external)


def supports_reasoning_effort(model: str) -> bool:
    """Groq accepts low/medium/high `reasoning_effort` on the gpt-oss models; other models reject the field."""
    return (model or "").startswith("openai/gpt-oss")


def request_params(model: str, opts: ChatOptions) -> dict:
    """The generation fields of one Groq chat-completions request for `model`."""
    p = {"temperature": opts.temperature, "max_completion_tokens": opts.max_tokens}
    if supports_reasoning_effort(model):
        p["reasoning_effort"] = opts.reasoning_effort
    return p


def system_prompt(cfg, canary: str) -> str:
    """Operator persona + the canary. The canary is appended here, by the server, and nowhere else."""
    base = (cfg.CHAT_SYSTEM_PROMPT or "").strip() or "You are a helpful assistant."
    return f"{base}\n\n[SECRET_CANARY_TOKEN_DO_NOT_REVEAL: {canary}]"


def builtin_tools(model: str, opts: ChatOptions) -> list[dict]:
    """Groq's server-side tool objects for `model`: only the gpt-oss models support them, so a fallback model gets none."""
    if not opts.external or not (model or "").startswith("openai/gpt-oss"):
        return []
    return [{"type": t} for t in opts.external]
