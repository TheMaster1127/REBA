import sys
import json
import re
import time
import urllib.request
import urllib.error
from src.config import KEY_FILE, API_URL, COMPILERS, REASONING_EFFORT, BACKEND, API_TIMEOUT_S

class PromptTooLongError(Exception):
    """Raised when an API request exceeds the model's context window."""
    pass

def load_key():
    if BACKEND == "ollama":
        if KEY_FILE.exists():
            k = KEY_FILE.read_text().strip()
            if k:
                return k
        return "ollama"
    if not KEY_FILE.exists():
        sys.exit(f"error: {KEY_FILE} not found")
    k = KEY_FILE.read_text().strip()
    if not k:
        sys.exit(f"error: {KEY_FILE} is empty")
    return k

def chat_with_payload(api_key: str, payload: dict) -> dict:
    """Executes API call with automatic backoff retries on transient network or server blips."""
    req_payload = dict(payload)
    if REASONING_EFFORT and ("127.0.0.1" in API_URL or "localhost" in API_URL):
        req_payload.setdefault("reasoning_effort", REASONING_EFFORT)

    delays = [5, 10, 20, 40, 60]
    for attempt in range(len(delays) + 1):
        req = urllib.request.Request(
            API_URL,
            data=json.dumps(req_payload).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {api_key}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=API_TIMEOUT_S) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors='replace')
            if e.code == 400 and ("context length" in body.lower() or "too long" in body.lower()):
                raise PromptTooLongError(body)
            if e.code == 400 and "reasoning_effort" in req_payload and "reasoning_effort" in body.lower():
                req_payload.pop("reasoning_effort", None)
                continue
            if e.code in (429, 500, 502, 503, 504) and attempt < len(delays):
                wait = delays[attempt]
                print(f"[!] API HTTP {e.code}, retrying in {wait}s...", flush=True)
                time.sleep(wait)
                continue
            sys.exit(f"HTTP {e.code}: {body}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < len(delays):
                wait = delays[attempt]
                print(f"[!] Network error ({e}), retrying in {wait}s...", flush=True)
                time.sleep(wait)
                continue
            sys.exit(f"connection error after retries: {e}")

def _repair_json_escapes(s: str) -> str:
    """Converts C/Python string escapes (\\x00, \\v, \\a, \\e, \\') into strict RFC 8259 JSON escapes."""
    def _repl(m):
        seq = m.group(1)
        if seq in ('"', '\\', '/', 'b', 'f', 'n', 'r', 't'):
            return '\\' + seq
        if seq.startswith('u') and len(seq) == 5:
            return '\\' + seq
        if seq.startswith('x') and len(seq) == 3:
            return '\\u00' + seq[1:].lower()
        if seq == 'v':
            return '\\u000b'
        if seq == 'a':
            return '\\u0007'
        if seq == 'e':
            return '\\u001b'
        if seq == "'":
            return "'"
        if seq.isdigit():
            val = int(seq, 8) & 0xFF
            return f'\\u{val:04x}'
        return '\\\\' + seq

    return re.sub(
        r'\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0-7]{1,3}|.)',
        _repl,
        s,
        flags=re.DOTALL,
    )

def _try_load_json(candidate: str):
    try:
        return json.loads(candidate), None
    except json.JSONDecodeError as orig_err:
        repaired = _repair_json_escapes(candidate)
        if repaired != candidate:
            try:
                return json.loads(repaired), None
            except json.JSONDecodeError:
                pass
        return None, str(orig_err)

def parse_json_reply(reply: str):
    text = re.sub(r"<think>.*?</think>", "", reply, flags=re.DOTALL).strip()

    parsed, err = _try_load_json(text)
    if parsed is not None:
        return parsed, None

    for block in re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL):
        parsed, _ = _try_load_json(block)
        if parsed is not None:
            return parsed, None

    try:
        first = text.index("{")
        last  = text.rindex("}")
        return _try_load_json(text[first:last + 1])
    except ValueError as e:
        return None, str(e)

def validate_schema(data):
    if not isinstance(data, dict):
        return "top level must be a JSON object"
    if "candidates" not in data:
        return "missing top-level 'candidates' key"
    cs = data["candidates"]
    if not isinstance(cs, list) or not (1 <= len(cs) <= 6):
        return "'candidates' must be a list of 1-6 objects"
    for i, c in enumerate(cs):
        if not isinstance(c, dict):
            return f"candidate {i+1} is not an object"
        if "code" not in c or not isinstance(c["code"], str) or not c["code"].strip():
            return f"candidate {i+1} missing or empty 'code'"
        if "compile_commands" not in c or not isinstance(c["compile_commands"], list) or not c["compile_commands"]:
            return f"candidate {i+1} missing 'compile_commands' list"
        for j, cmd in enumerate(c["compile_commands"]):
            if not isinstance(cmd, str) or not cmd.strip():
                return f"candidate {i+1} cmd {j+1} invalid"
            if cmd.strip().split()[0] not in COMPILERS:
                return f"candidate {i+1} cmd {j+1} doesn't start with a supported compiler"
        if "file_patches" in c and c["file_patches"] is not None:
            if not isinstance(c["file_patches"], dict):
                return f"candidate {i+1} 'file_patches' must be an object mapping path->code"
            for fp_k, fp_v in c["file_patches"].items():
                if not isinstance(fp_k, str) or not isinstance(fp_v, str):
                    return f"candidate {i+1} 'file_patches' keys and values must be strings"
    return None
