#!/usr/bin/env python3
"""Single-shot call to any OpenAI-compatible chat API (no tool calls).

Runtime-agnostic escape hatch next to the ACP workers: use it for one-off
model calls (triage, CE, report polishing) when the model is only exposed
through a plain API.

Env:
  API_BASE   required (any OpenAI-compatible endpoint, e.g. https://api.mistral.ai/v1)
  API_KEY    or MISTRAL_API_KEY
Usage:
  api-call.py --model <model> --prompt "..." [--prompt-file f] [--system "..."]
              [--max-tokens N] [--temperature T] [--json]
"""
import argparse, json, os, sys, urllib.request


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--prompt")
    ap.add_argument("--prompt-file")
    ap.add_argument("--system", default="You are a precise security research assistant.")
    ap.add_argument("--max-tokens", type=int, default=4096)
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--json", action="store_true", help="force JSON output mode")
    a = ap.parse_args()
    prompt = a.prompt or (open(a.prompt_file, encoding="utf-8").read() if a.prompt_file else None)
    if not prompt:
        sys.exit("api-call: --prompt or --prompt-file required")
    base = (os.environ.get("API_BASE") or "").rstrip("/")
    if not base:
        sys.exit("api-call: set API_BASE to your OpenAI-compatible endpoint (e.g. https://api.mistral.ai/v1)")
    scheme, _, rest = base.partition("://")
    host = rest.split("/")[0].rsplit("@", 1)[-1]
    host = host[1:].split("]")[0] if host.startswith("[") else host.split(":")[0]
    if scheme != "https" and not (scheme == "http" and host in ("localhost", "127.0.0.1", "::1")):
        sys.exit(f"api-call: API_BASE must be https:// (http only to localhost): the API key "
                 f"would travel in clear text to {host or base}")
    key = os.environ.get("API_KEY") or os.environ.get("MISTRAL_API_KEY")
    if not key:
        sys.exit("api-call: set API_KEY or MISTRAL_API_KEY")
    body = {"model": a.model, "temperature": a.temperature, "max_tokens": a.max_tokens,
            "messages": [{"role": "system", "content": a.system},
                         {"role": "user", "content": prompt}]}
    if a.json:
        body["response_format"] = {"type": "json_object"}
    req = urllib.request.Request(
        f"{base}/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        sys.exit(f"api-call: HTTP {e.code}: {e.read().decode()[:500]}")
    except urllib.error.URLError as e:
        sys.exit(f"api-call: cannot reach API_BASE ({e.reason}); check the URL/network")
    msg = out["choices"][0]["message"]["content"]
    u = out.get("usage") or {}
    print(msg)
    print(f"\n[tokens: in={u.get('prompt_tokens')} out={u.get('completion_tokens')}]", file=sys.stderr)


if __name__ == "__main__":
    main()
