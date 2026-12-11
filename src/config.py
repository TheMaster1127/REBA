import os
from pathlib import Path

# Paths
BASE                = Path(__file__).parent.parent.resolve()
SRC_DIR             = BASE / "src"
KEY_FILE            = BASE / "api_key.txt"
PROMPT_FILE         = BASE / "prompt.txt"
HTRE_CLI            = BASE / "htre_cli.py"
ORACLE              = BASE / "the_oracle.py"
OUT_DIR             = BASE / ".reba_outputs"
HISTORY_BASE        = BASE / ".reba_history"
CHECKPOINTS_BASE    = BASE / ".reba_checkpoints"

# Backend Profile ("deepseek" by default, or "ollama" via --local / REBA_BACKEND=ollama)
DEFAULT_BACKEND     = "deepseek"
BACKEND             = os.environ.get("REBA_BACKEND", DEFAULT_BACKEND).strip().lower()
ALLOW_ASM           = os.environ.get("REBA_ALLOW_ASM", "0") == "1"

if BACKEND == "ollama":
    API_URL             = os.environ.get("REBA_API_URL", "http://127.0.0.1:11434/v1/chat/completions")
    DEFAULT_MODEL       = "qwen-deep"
    REASONING_EFFORT    = "low"          # "off", "low", "high", "xhigh"
    MAX_ANALYSIS_BYTES  = 120_000        # Triggers chunking above 120KB
    MAX_CHUNK_BYTES     = 32_000         # Fits comfortably in 16k-24k local context
    MAX_FUNCS_PER_CHUNK = 5
    CHUNKS_PREVIEW_BYTES = 15_000
    API_TIMEOUT_S       = 1000
else:
    API_URL             = os.environ.get("REBA_API_URL", "https://api.deepseek.com/chat/completions")
    DEFAULT_MODEL       = "deepseek-flash"   # "deepseek-flash" or "deepseek-v4-pro"
    REASONING_EFFORT    = None
    MAX_ANALYSIS_BYTES  = 500_000        # Triggers chunking above 500KB
    MAX_CHUNK_BYTES     = 150_000        # Bytes per helper chunk
    MAX_FUNCS_PER_CHUNK = 15             # Max functions per chunk
    CHUNKS_PREVIEW_BYTES = 80_000
    API_TIMEOUT_S       = 400

MODEL               = os.environ.get("REBA_MODEL", DEFAULT_MODEL)
COMPILERS           = ("gcc", "g++", "clang", "clang++", "cc", "rustc")

# Pre-Flight Feasibility Thresholds
MAX_FUNC_DISASM_BYTES   = 350_000        # Max single-function assembly (~80k tokens of asm)
MAX_FUNC_DECOMP_BYTES   = 120_000        # Max single-function decompiled C (~3,000 lines of C)
MAX_TOTAL_ANALYSIS_CAP  = 3_000_000      # 3MB hard analysis ceiling

# Retry & Sandbox Settings
CHUNK_MAX_ATTEMPTS  = 5                  # Compiler error retry budget
MAX_HISTORY         = 8
MAX_ITERATIONS      = 10                 # Root verification attempts
MAX_FORMAT_RETRIES  = 3
SANDBOX_TIMEOUT_S   = 3.0
COMPILE_TIMEOUT_S   = 30.0
