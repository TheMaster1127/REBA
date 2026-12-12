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

# Backend Profile ("deepseek" by default, or "local" Strata via --local / REBA_BACKEND=local)
DEFAULT_BACKEND     = "deepseek"
BACKEND             = os.environ.get("REBA_BACKEND", DEFAULT_BACKEND).strip().lower()
ALLOW_ASM           = os.environ.get("REBA_ALLOW_ASM", "0") == "1"

if BACKEND == "local":
    API_URL             = os.environ.get("REBA_API_URL", "http://127.0.0.1:8080/v1/chat/completions")
    DEFAULT_MODEL       = "qwen4-35b-a3b-gsq-rco-iq3_xxs"
    REASONING_EFFORT    = os.environ.get("REBA_THINK", "high")  # Capped at 3000 tokens by Strata
    MAX_ANALYSIS_BYTES  = 180_000        # Clean chunking boundary for 128K local context
    MAX_CHUNK_BYTES     = 64_000         # Bytes per helper chunk
    MAX_FUNCS_PER_CHUNK = 8              # Max functions per chunk
    CHUNKS_PREVIEW_BYTES = 120_000       # Lets main() see all helper chunks inside 128K context
    API_TIMEOUT_S       = 1800

    # Limitless local gates (no cloud cost limits; Ctrl+C saves closest_winner anytime)
    MAX_FUNC_DISASM_BYTES   = 5_000_000
    MAX_FUNC_DECOMP_BYTES   = 2_000_000
    MAX_TOTAL_ANALYSIS_CAP  = 50_000_000
    CHUNK_MAX_ATTEMPTS      = 9999
    MAX_HISTORY             = 8
    MAX_ITERATIONS          = 9999
    MAX_FORMAT_RETRIES      = 999
    TESTGEN_MAX_ATTEMPTS    = 50
else:
    API_URL             = os.environ.get("REBA_API_URL", "https://api.deepseek.com/chat/completions")
    DEFAULT_MODEL       = "deepseek-flash"   # "deepseek-flash" or "deepseek-v4-pro"
    REASONING_EFFORT    = None
    MAX_ANALYSIS_BYTES  = 500_000        # Triggers chunking above 500KB
    MAX_CHUNK_BYTES     = 150_000        # Bytes per helper chunk
    MAX_FUNCS_PER_CHUNK = 15             # Max functions per chunk
    CHUNKS_PREVIEW_BYTES = 80_000
    API_TIMEOUT_S       = 400

    # Cloud cost-safety thresholds
    MAX_FUNC_DISASM_BYTES   = 350_000
    MAX_FUNC_DECOMP_BYTES   = 120_000
    MAX_TOTAL_ANALYSIS_CAP  = 3_000_000
    CHUNK_MAX_ATTEMPTS      = 5
    MAX_HISTORY             = 8
    MAX_ITERATIONS          = 10
    MAX_FORMAT_RETRIES      = 3
    TESTGEN_MAX_ATTEMPTS    = 3

MODEL               = os.environ.get("REBA_MODEL", DEFAULT_MODEL)
COMPILERS           = ("gcc", "g++", "clang", "clang++", "cc", "rustc")

# Sandbox Timeouts
SANDBOX_TIMEOUT_S   = 4.0
COMPILE_TIMEOUT_S   = 30.0
