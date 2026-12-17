"""Client for the local vLLM server (OpenAI-compatible /v1/chat/completions)."""
import json
import logging
import re
import threading
import time
from functools import lru_cache

import httpx
from sqlalchemy.orm import Session

from . import app_settings
from .config import settings
from .db import SessionLocal
from .security import decrypt_token, encrypt_token

log = logging.getLogger(__name__)


class LLMError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _Retry(Exception):
    """A request that stalled, lost its connection or couldn't connect: tried once more before it fails."""


class ContextTooLong(LLMError):
    """vLLM refused the request because the prompt and the reply don't fit in the model's context."""
    def __init__(self, message: str, limit: int, prompt_tokens: int, reply_tokens: int):
        super().__init__(message, 400)
        self.limit, self.prompt_tokens, self.reply_tokens = limit, prompt_tokens, reply_tokens


# vLLM: "This model's maximum context length is 262144 tokens. However, you requested 30000 output tokens and your
# prompt contains at least 232145 tokens, ..." (older versions: "However, you requested 262145 tokens (232145 in the
# messages, 30000 in the completion)").
_TOO_LONG = re.compile(r"maximum context length is (\d+) tokens.*?(?:requested (\d+) output tokens and your prompt "
                       r"contains at least (\d+)|\((\d+) in the messages, (\d+) in the completion\))", re.S)


def _context_error(status: int, text: str) -> LLMError:
    m = _TOO_LONG.search(text)
    if status != 400 or not m:
        return LLMError(f"vLLM returned {status}: {text[:500]}", status)
    limit = int(m[1])
    reply, prompt = (int(m[2]), int(m[3])) if m[2] else (int(m[5]), int(m[4]))
    return ContextTooLong(f"The prompt ({prompt} tokens) and the reply ({reply} tokens) don't fit in the model's "
                          f"context of {limit} tokens.", limit, prompt, reply)


class BadReply(LLMError):
    """vLLM answered, but not with usable JSON (e.g. the reply was cut off at the token limit)."""


MAX_TOKENS_RANGE = (1024, 32768)
CONTEXT_BUDGET_RANGE = (4000, 1000000)  # tokens of code per finding
RETRY_PAUSE_S = 5  # before the one retry of a request that stalled or lost its connection
RETRY_TOKENS_CAP = 16384  # a reply cut off at the limit is retried with up to this many tokens
SHORTER = ("\n\nYour previous answer was too long and was cut off. Answer again with the same JSON object, "
           "keeping every text field short (reasoning under 150 words).")


# ---------------------------------------------------------------- settings (.env defaults, admin overrides)
def _env_defaults() -> dict:
    return {"base_url": settings.llm_base_url, "model": settings.llm_model, "api_key": settings.llm_api_key,
            "structured_output": settings.llm_structured_output, "timeout_s": settings.llm_timeout_s,
            "parallel": settings.llm_parallel, "max_tokens": settings.llm_max_tokens, "thinking": settings.llm_thinking,
            "context_budget": settings.context_token_budget}


def llm_overrides(db: Session) -> dict[str, str]:
    return app_settings.load(db, "llm")


def llm_config(db: Session | None = None) -> dict:
    """The vLLM settings in effect: what an administrator saved in the app, else the .env values."""
    if db is None:
        with SessionLocal() as own:
            return llm_config(own)
    cfg = _env_defaults()
    saved = llm_overrides(db)
    for key in ("base_url", "model"):
        if saved.get(key):
            cfg[key] = saved[key]
    if saved.get("api_key"):
        try:
            cfg["api_key"] = decrypt_token(saved["api_key"])
        except ValueError:
            log.warning("Saved vLLM API key can't be decrypted (secret key changed); using the .env key.")
    if "structured_output" in saved:
        cfg["structured_output"] = saved["structured_output"] == "true"
    if "thinking" in saved:
        cfg["thinking"] = saved["thinking"] == "true"
    if saved.get("timeout_s", "").isdigit():
        cfg["timeout_s"] = int(saved["timeout_s"])
    if saved.get("parallel", "").isdigit():
        cfg["parallel"] = int(saved["parallel"])
    cfg["parallel"] = min(max(cfg["parallel"], 1), 32)
    if saved.get("max_tokens", "").isdigit():
        cfg["max_tokens"] = int(saved["max_tokens"])
    cfg["max_tokens"] = min(max(cfg["max_tokens"], MAX_TOKENS_RANGE[0]), MAX_TOKENS_RANGE[1])
    if saved.get("context_budget", "").isdigit():
        cfg["context_budget"] = int(saved["context_budget"])
    cfg["context_budget"] = min(max(cfg["context_budget"], CONTEXT_BUDGET_RANGE[0]), CONTEXT_BUDGET_RANGE[1])
    return cfg


def save_llm_config(db: Session, base_url: str, model: str, structured_output: bool, timeout_s: int,
                    api_key: str | None = None, parallel: int | None = None, max_tokens: int | None = None,
                    thinking: bool | None = None, context_budget: int | None = None):
    """api_key None keeps the saved key; any string (EMPTY for none) replaces it."""
    values = {"base_url": base_url, "model": model, "structured_output": "true" if structured_output else "false",
              "timeout_s": str(timeout_s)}
    if parallel is not None:
        values["parallel"] = str(parallel)
    if max_tokens is not None:
        values["max_tokens"] = str(max_tokens)
    if thinking is not None:
        values["thinking"] = "true" if thinking else "false"
    if context_budget is not None:
        values["context_budget"] = str(context_budget)
    if api_key is not None:
        values["api_key"] = encrypt_token(api_key)
    app_settings.save(db, "llm", values)


def reset_llm_config(db: Session):
    app_settings.clear(db, "llm")


@lru_cache(maxsize=1)
def _tokenizer():
    if not settings.tokenizer_path:
        return None
    try:
        from transformers import AutoTokenizer  # optional dependency
        return AutoTokenizer.from_pretrained(settings.tokenizer_path, local_files_only=True)
    except Exception as exc:  # noqa: BLE001 - fall back to estimation
        log.warning("Tokenizer unavailable (%s); estimating tokens from characters.", exc)
        return None


def count_factor() -> float:
    """How much more than count_tokens the model may really count: little with the model's tokenizer, up to about
    1.5 times with the character estimate (long lines, symbols, non-English text)."""
    return 1.05 if _tokenizer() is not None else 1.5


def count_tokens(text: str) -> int:
    tok = _tokenizer()
    if tok is not None:
        return len(tok.encode(text, add_special_tokens=False))
    return int(len(text) / 3.2) + 1  # conservative for code


def _extract_json(text: str) -> dict:
    # Reasoning models put their thinking before the answer when vLLM runs without a reasoning parser; Qwen3 sends
    # an empty <think></think> when thinking is off. A reply cut off while thinking has no closing tag.
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    text = re.sub(r"^\s*<think>.*", "", text, flags=re.S)
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start:end + 1])
        raise


class LLMClient:
    def __init__(self, thinking: bool | None = None):
        # Read once per client: a job keeps the settings it started with. thinking overrides the default per job.
        self.cfg = llm_config()
        if thinking is not None:
            self.cfg["thinking"] = thinking
        # Replies are streamed, so the read timeout is the longest silence (queueing, or a stalled server), not the
        # length of the whole reply: a long reply that keeps arriving never times out.
        self.http = httpx.Client(base_url=self.cfg["base_url"], timeout=httpx.Timeout(self.cfg["timeout_s"], connect=30.0),
                                 headers={"Authorization": f"Bearer {self.cfg['api_key']}"})
        # Requests this client (one job) may have open at once; held only around the HTTP call.
        self._slots = threading.BoundedSemaphore(self.cfg["parallel"])
        self._context_length: int | None = None
        self._context_checked = False
        self._context_lock = threading.Lock()  # findings run in parallel: the others wait for the first answer

    def context_length(self) -> int | None:
        """The model's context in tokens (vLLM's --max-model-len, from /models), or None if vLLM doesn't say."""
        with self._context_lock:
            if not self._context_checked:
                try:
                    r = self.http.get("/models", timeout=10)
                    r.raise_for_status()
                    for m in r.json().get("data", []):
                        if m.get("id") == self.cfg["model"] and str(m.get("max_model_len") or "").isdigit():
                            self._context_length = int(m["max_model_len"])
                except Exception as exc:  # noqa: BLE001 - without it, a too-long prompt is still retried with less code
                    log.warning("Couldn't read the model's context length: %s", exc)
                self._context_checked = True
            return self._context_length

    def health(self) -> dict:
        model = self.cfg["model"]
        try:
            r = self.http.get("/models", timeout=10)
            r.raise_for_status()
            data = r.json().get("data", [])
            models = [m["id"] for m in data]
            length = next((m.get("max_model_len") for m in data if m["id"] == model), None)
            return {"ok": model in models, "models": models, "context_length": length,
                    "detail": "" if model in models else f"Model {model} isn't served."}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "models": [], "detail": f"Can't reach vLLM at {self.cfg['base_url']}: {exc}"}

    def _post(self, messages: list, schema: dict, name: str, temperature: float, max_tokens: int,
              usage: list | None = None) -> tuple[str, bool]:
        """One request; returns (reply text, whether it was cut off at max_tokens). Appends the tokens the model
        generated (thinking included) to usage."""
        body = {"model": self.cfg["model"], "messages": messages, "temperature": temperature,
                "max_tokens": max_tokens,
                # Qwen3's chat template switches its thinking with this; templates without it ignore it.
                "chat_template_kwargs": {"enable_thinking": bool(self.cfg["thinking"])}}
        if self.cfg["structured_output"]:
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": name, "schema": schema, "strict": True}}
        body["stream"], body["stream_options"] = True, {"include_usage": True}
        for attempt in (1, 2):
            try:
                with self._slots:
                    return self._send(body, usage)
            except _Retry as exc:
                if attempt == 2:
                    raise LLMError(str(exc)) from exc.__cause__
                log.warning("%s; retrying once in %s s", exc, RETRY_PAUSE_S)
                time.sleep(RETRY_PAUSE_S)
        raise AssertionError("unreachable")

    def _send(self, body: dict, usage: list | None) -> tuple[str, bool]:
        """Sends one request and reads the streamed reply (or a plain JSON one, if the server doesn't stream)."""
        try:
            with self.http.stream("POST", "/chat/completions", json=body) as r:
                if r.status_code >= 400:
                    r.read()
                    raise _context_error(r.status_code, r.text)
                if "text/event-stream" not in r.headers.get("content-type", ""):
                    reply = json.loads(r.read())
                    if usage is not None:
                        usage.append((reply.get("usage") or {}).get("completion_tokens") or 0)
                    choice = reply["choices"][0]
                    return choice["message"].get("content") or "", choice.get("finish_reason") == "length"
                parts, finish, tokens = [], None, 0
                for line in r.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    chunk = json.loads(data)
                    if chunk.get("error"):
                        err = chunk["error"]
                        raise LLMError(f"vLLM failed while answering: {err.get('message') if isinstance(err, dict) else err}")
                    if chunk.get("usage"):
                        tokens = chunk["usage"].get("completion_tokens") or 0
                    for c in chunk.get("choices") or []:
                        parts.append((c.get("delta") or {}).get("content") or "")
                        finish = c.get("finish_reason") or finish
                if usage is not None:
                    usage.append(tokens)
                return "".join(parts), finish == "length"
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise _Retry(f"Can't reach vLLM at {self.cfg['base_url']}: {exc or type(exc).__name__}") from exc
        except httpx.ReadTimeout as exc:
            raise _Retry(f"vLLM sent nothing for {self.cfg['timeout_s']} s while answering (it is reachable, but "
                         "stalled or overloaded). Retry the failed finding, or on the Admin page raise the timeout or "
                         "lower Parallel requests.") from exc
        except (httpx.RemoteProtocolError, httpx.ReadError) as exc:
            raise _Retry(f"vLLM closed the connection in the middle of the reply: {exc or type(exc).__name__}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"Request to vLLM failed: {exc or type(exc).__name__}") from exc

    def chat_json(self, system: str, user: str, schema: dict, name: str,
                  temperature: float = 0.0, max_tokens: int | None = None,
                  usage: list | None = None) -> tuple[dict, str]:
        """Returns (parsed JSON, raw text). Retries once if the reply isn't valid JSON: a reply cut off at the token
        limit is asked again with a larger limit and a request to be brief, anything else is asked for only the JSON."""
        tokens = max_tokens or self.cfg["max_tokens"]
        first = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        raw, cut = self._post(first, schema, name, temperature, tokens, usage)
        try:
            return _extract_json(raw), raw
        except (json.JSONDecodeError, ValueError) as exc:
            err = exc
        if cut:
            log.info("Model reply cut off at %s tokens; retrying with a larger limit", tokens)
            short = [first[0], {"role": "user", "content": user + SHORTER}]
            bigger = max(tokens, min(tokens * 2, RETRY_TOKENS_CAP))
            try:
                raw, cut = self._post(short, schema, name, temperature, bigger, usage)
            except LLMError as exc:
                if exc.status != 400 or bigger == tokens:
                    raise
                # Most likely the prompt plus the larger reply exceed the model's context: keep the old limit.
                bigger = tokens
                raw, cut = self._post(short, schema, name, temperature, tokens, usage)
            try:
                return _extract_json(raw), raw
            except (json.JSONDecodeError, ValueError) as exc:
                if cut:
                    raise BadReply(f"Model reply was cut off at {bigger} tokens, even when asked to be brief. "
                                   "Raise Max tokens on the Admin page, then retry the failed findings.") from exc
                err = exc
        else:
            raw2, _ = self._post(first + [{"role": "assistant", "content": raw},
                                          {"role": "user", "content": "Reply with only the JSON object."}],
                                 schema, name, temperature, tokens, usage)
            try:
                return _extract_json(raw2), raw2
            except (json.JSONDecodeError, ValueError) as exc:
                err = exc
        raise BadReply(f"Model reply wasn't valid JSON: {err}")

    def close(self):
        self.http.close()
