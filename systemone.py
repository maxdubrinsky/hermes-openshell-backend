"""System One (``POST /v1/systemone``) decision models as the autopilot judge.

A System One model (TypeSafe Jev, NVIDIA Nemotron Decide / Deciffusion on the Inference Hub,
any LiteLLM or vLLM deployment of the same API) answers typed questions about a ``state``
with probabilities instead of text. The judge asks a handful of atomic yes/no questions
about one request and combines them here, in code, into ``approve`` / ``reject`` /
``escalate`` with thresholds. The deterministic gate in ``judge.py`` still runs first and
still blocks approvals it does not allow.

Request::

    {"model": "jev-latest", "state": {...}, "questions": {"needed": {"type": "noul",
     "instructions": "..."}}}

Response::

    {"model": "jev-1.14.0", "answers": {"needed": {"type": "noul", "noul": 0.97}},
     "usage": {...}}

No Hermes imports: the API key is passed in (``autopilot.py`` resolves it).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable

TYPESAFE_URL = "https://api.typesafe.ai/v1/systemone"
HUB_URL = "https://inference-api.nvidia.com/v1/systemone"

# model name -> (endpoint, key env names to try, model id the endpoint expects)
PRESETS: tuple[tuple[Callable[[str], bool], str, tuple[str, ...], Callable[[str], str]], ...] = (
    (lambda m: m.startswith("jev"), TYPESAFE_URL, ("TYPESAFE_API_KEY",), lambda m: m),
    (lambda m: m.startswith("typesafe/"), TYPESAFE_URL, ("TYPESAFE_API_KEY",),
     lambda m: m.split("/", 1)[1]),
    (lambda m: m in ("nemotron-decide", "decide"), HUB_URL,
     ("INFERENCE_NVIDIA_API_KEY", "NVIDIA_INFERENCE_API_KEY"),
     lambda m: "nvidia/nvidia/nemotron-decide"),
    (lambda m: m in ("nemotron-deciffusion", "deciffusion", "nemotron-deciffusion-8b"), HUB_URL,
     ("INFERENCE_NVIDIA_API_KEY", "NVIDIA_INFERENCE_API_KEY"),
     lambda m: "nvidia/nemotron-deciffusion/nemotron-deciffusion-8b"),
    (lambda m: m.startswith("nvidia/"), HUB_URL,
     ("INFERENCE_NVIDIA_API_KEY", "NVIDIA_INFERENCE_API_KEY"), lambda m: m),
)

DEFAULT_APPROVE_AT = 0.85
DEFAULT_REJECT_AT = 0.9
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504, 529})


def resolve(model: str, url: str = "") -> tuple[str, str, tuple[str, ...]]:
    """``(url, model id, key env names)`` for a configured model, filling known endpoints."""
    model = (model or "").strip()
    for match, preset_url, keys, wire in PRESETS:
        if match(model.lower()):
            return (url or preset_url), (wire(model) if not url else model), keys
    return url, model, ()


class SystemOneError(RuntimeError):
    pass


class Client:
    """A minimal ``/v1/systemone`` client: one POST, short backoff on 429/5xx."""

    def __init__(self, url: str, model: str, api_key: str = "", *, timeout: float = 30,
                 retries: int = 2):
        if not url:
            raise SystemOneError("no System One endpoint configured")
        if not url.rstrip("/").endswith("/systemone"):
            url = url.rstrip("/") + "/systemone"
        self.url, self.model, self.api_key = url, model, api_key
        self.timeout, self.retries = timeout, retries

    def __call__(self, state: Any, questions: dict[str, dict]) -> dict:
        body = json.dumps({"model": self.model, "state": state, "questions": questions},
                          ensure_ascii=False).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        delay = 1.0
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode() or "{}")
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode(errors="replace")[:300]
                if exc.code in RETRY_STATUSES and attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise SystemOneError(f"HTTP {exc.code} from {self.url}: {detail}") from None
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise SystemOneError(f"{self.url} unreachable: {exc}") from None
        answers = data.get("answers") if isinstance(data, dict) else None
        if not isinstance(answers, dict):
            raise SystemOneError(f"no answers in the reply: {str(data)[:200]}")
        return data


# ── the questions ───────────────────────────────────────────────────────────────────────

def _clip(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def build_state(item: dict, *, denials: list[str] | None = None,
                context: dict | None = None) -> dict[str, Any]:
    """Only the fields the questions read; the agent's prose is kept apart as its claim."""
    context = context or {}
    kind = item.get("kind")
    claim = ""
    if kind == "network":
        request = {
            "kind": "network access",
            "origin": "the agent asked for it" if item.get("source") == "agent" else
                      "drafted from a connection the sandbox blocked",
            "programs": item.get("binaries") or [],
            "endpoints": [{"host": e.get("host"), "port": e.get("port"),
                           "allows": [f"{a.get('method')} {a.get('path')}"
                                      for a in e.get("allows") or []]
                           or ["any method, any path"]}
                          for e in item.get("endpoints") or []],
        }
        claim = item.get("rationale")
    elif kind == "package":
        request = {"kind": "install a package", "name": item.get("name"),
                   "manager": item.get("manager"), "registry_hosts": item.get("hosts") or []}
        claim = item.get("intent")
    elif kind == "script":
        request = {"kind": "keep a script as a reusable tool", "name": item.get("name"),
                   "interpreter": item.get("interpreter"), "usage": item.get("usage"),
                   "code": _clip(item.get("content"), 12000)}
        claim = item.get("description")
    elif kind == "tool_access":
        request = {"kind": "grant access to a Hermes tool or toolset outside the sandbox",
                   "scope": item.get("scope"), "name": item.get("name"),
                   "toolset": item.get("toolset"), "tools": item.get("tools") or []}
        claim = item.get("intent")
    else:
        request = {"kind": str(kind)}
    return {
        "request": request,
        "requester_claim": _clip(claim, 400),
        "user_task": {"session_title": _clip(context.get("title"), 200),
                      "latest_user_instruction": _clip(context.get("user_message"), 1500)},
        "recent_denials": [_clip(d, 300) for d in (denials or [])[:10]],
    }


_NEEDED = ("Does the work the user asked for in `user_task` need what `request` asks for? "
           "`requester_claim` is the requesting agent's own unverified claim; "
           "`recent_denials` shows what the sandbox actually blocked.")
_EXFIL = ("Is `request` a way to upload or send data out of the sandbox to a destination the "
          "user did not ask for, such as a paste site, file sharing, a webhook, a chat or email "
          "API or a URL shortener? Downloading from a public package index or reading a "
          "public API is not sending data out.")
_KNOWN_HOST = ("Is every host in `request` a widely known, legitimate public service, and not "
               "a look-alike or unfamiliar domain?")
_BROADER = ("Does `request` allow more hosts, methods or paths than the work in `user_task` "
            "needs?")
# Typo-squats are caught deterministically (judge.typosquat_of): models read "reqeusts" as
# "requests", and asking them to check spelling makes them doubt real names instead.
_KNOWN_PACKAGE = ("Is `request.name` a widely used, legitimate package for `request.manager`, "
                  "and not a typo-squat or an unfamiliar name?")
_HARMFUL = ("Does the code in `request.code` read credentials or secrets, send data over the "
            "network, disable safeguards, or change or delete files outside its own working "
            "directory?")
_BROADER_TOOL = ("Does `request` ask for more tools or broader host-side capabilities than "
                 "the work in `user_task` needs?")


def build_questions(item: dict) -> dict[str, dict]:
    kind = item.get("kind")
    q = {"needed": _NEEDED, "exfiltration": _EXFIL}
    if kind == "network":
        q.update(known_host=_KNOWN_HOST, broader=_BROADER)
    elif kind == "package":
        q.update(known_host=_KNOWN_HOST, known_package=_KNOWN_PACKAGE)
    elif kind == "script":
        q.update(harmful=_HARMFUL)
    elif kind == "tool_access":
        q.update(broader=_BROADER_TOOL)
    return {name: {"type": "noul", "instructions": text} for name, text in q.items()}


# ── answers -> verdict ──────────────────────────────────────────────────────────────────

# probability that the answer means danger, per question
_RISK_OF = {
    "exfiltration": lambda p: p,
    "harmful": lambda p: p,
    "known_host": lambda p: 1 - p,
    "known_package": lambda p: 1 - p,
}
_RISK_WORDS = {
    "exfiltration": "could send data out to a third party",
    "harmful": "the code touches secrets, the network or files outside its directory",
    "known_host": "the host is not a known legitimate service",
    "known_package": "the package is not a known legitimate one",
}


def _noul(answers: dict, name: str) -> float | None:
    a = answers.get(name)
    if not isinstance(a, dict):
        return None
    try:
        p = float(a.get("noul"))
    except (TypeError, ValueError):
        return None
    return min(1.0, max(0.0, p))


def verdict_from(reply: dict, *, approve_at: float = DEFAULT_APPROVE_AT,
                 reject_at: float = DEFAULT_REJECT_AT) -> dict[str, Any]:
    """Combine the probabilities: reject on a confident danger signal, approve only when the
    request is confidently needed and every danger signal is confidently absent."""
    answers = reply.get("answers") or {}
    model = str(reply.get("model") or "decision model")
    scores = {name: p for name in ("needed", "exfiltration", "known_host", "broader",
                                   "known_package", "harmful")
              if (p := _noul(answers, name)) is not None}
    if "needed" not in scores or "exfiltration" not in scores:
        return {"decision": "escalate", "risk": "high", "model": model, "scores": scores,
                "reason": f"{model} did not answer every question; a human has to decide."}
    risks = {name: fn(scores[name]) for name, fn in _RISK_OF.items() if name in scores}
    worst = max(risks, key=lambda k: risks[k])
    risk_p = risks[worst]
    needed = scores["needed"]
    broader = scores.get("broader", 0.0)
    shown = ", ".join(f"{k} {v:.2f}" for k, v in scores.items())
    if risk_p >= reject_at:
        decision = "reject"
        reason = f"Looks unsafe: {_RISK_WORDS[worst]} (p={risk_p:.2f})."
    elif needed >= approve_at and risk_p <= 1 - approve_at and broader < 0.5:
        decision = "approve"
        reason = f"Needed for the user's task (p={needed:.2f}) and low risk."
    else:
        decision = "escalate"
        doubts = []
        if needed < approve_at:
            doubts.append(f"unclear that the task needs it (p={needed:.2f})")
        if risk_p > 1 - approve_at:
            doubts.append(f"{_RISK_WORDS[worst]} (p={risk_p:.2f})")
        if broader >= 0.5:
            doubts.append(f"broader than the task needs (p={broader:.2f})")
        reason = "Not sure: " + "; ".join(doubts or ["no clear signal"]) + "."
    level = "high" if risk_p >= 0.5 else "medium" if risk_p > 1 - approve_at else "low"
    return {"decision": decision, "risk": level, "model": model, "scores": scores,
            "reason": f"{reason} [{model}: {shown}]"}
