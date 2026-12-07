"""The AI provider, in one place. Everything specific to it lives here, so supporting a new
model or another provider means editing this file (plus the `model` default in action.yml,
which a test keeps equal to DEFAULT). The rest of the agent only sees these names:

    DEFAULT          model used when REVIEW_MODEL is unset
    PRICES           USD per million tokens (in, out)
    cost(model, i, o)  -> (USD, model it was priced as); unknown models are priced as DEFAULT
    valid(model)     True if `model` looks like an id this provider accepts
    api_key()        the key from REVIEW_API_KEY (the action sets it), or None
    client()         an SDK client for the review calls
    call(...)        one schema-constrained call -> (text, stop, (tokens_in, tokens_out))
    describe(e)      a short log line for a failed call (never the key)
"""
import os
import re

KEY_ENV = "REVIEW_API_KEY"
LOCAL_KEY_ENV = "ANTHROPIC_API_KEY"  # also read, so local eval runs work with the SDK's usual name
DEFAULT = "claude-sonnet-5-5"
PRICES = {"claude-sonnet-5-5": (2.0, 10.0), "claude-opus-5-5": (4.0, 20.0),
          "claude-haiku-5-5": (0.10, 0.50), "claude-fable-5-2": (8.0, 40.0)}
_ID = re.compile(r"^claude-[a-z0-9][a-z0-9.-]{0,60}$")


def valid(model):
    return bool(_ID.match(model))


def cost(model, tokens_in, tokens_out):
    priced_as = model if model in PRICES else DEFAULT
    pin, pout = PRICES[priced_as]
    return round(tokens_in * pin / 1e6 + tokens_out * pout / 1e6, 2), priced_as


def api_key():
    return os.environ.get(KEY_ENV) or os.environ.get(LOCAL_KEY_ENV) or None


def client():
    import anthropic
    return anthropic.Anthropic(api_key=api_key(), timeout=90.0, max_retries=2)


def call(client, model, system, user, schema, max_tokens):
    """stop is "end" (finished), "cut" (hit max_tokens) or the provider's own reason
    (e.g. "refusal"). API errors raise; the caller logs describe(e)."""
    resp = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=system,
        # Decoding is constrained to this schema: the reply can only be this JSON shape.
        output_config={"format": {"type": "json_schema", "schema": schema}},
        messages=[{"role": "user", "content": user}],
    )
    stop = {"end_turn": "end", "max_tokens": "cut"}.get(resp.stop_reason, resp.stop_reason)
    text = "".join(b.text for b in resp.content if b.type == "text")
    return text, stop, (resp.usage.input_tokens, resp.usage.output_tokens)


def describe(e):
    status = getattr(e, "status_code", None)
    body = getattr(e, "body", None)
    detail = (body.get("error") or {}).get("message", "") if isinstance(body, dict) else ""
    return f"{type(e).__name__} status={status} {detail[:300]}"
