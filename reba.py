#!/usr/bin/env python3
"""
REBA — Reverse Engineer Basically Everything
Slim CLI entry point (orchestration lives in src/pipeline.py).
"""

import os
import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.resolve()))


def main():
    parser = argparse.ArgumentParser(description="REBA: Autonomous Reverse Engineering Engine")
    parser.add_argument("binary", help="Target binary to reconstruct")
    parser.add_argument("--func", help="Isolate reconstruction to a single function", default=None)
    parser.add_argument("--chunked", action="store_true", help="Force multi-pass bottom-up chunking mode")
    parser.add_argument("--clean", action="store_true", help="Wipe cached checkpoints and start fresh")
    parser.add_argument("--skip-feasibility", action="store_true", help="Override feasibility pre-check and force run")
    parser.add_argument("--local", action="store_true", help="Use local Strata engine instead of DeepSeek cloud")
    parser.add_argument("--model", help="Override model name (e.g. qwen4-35b-a3b-gsq-rco-iq3_xxs, deepseek-flash)", default=None)
    parser.add_argument("--allow-asm", action="store_true", help="Allow multi-instruction inline asm dumps instead of enforcing C/C++/Rust")
    args = parser.parse_args()

    if args.local:
        os.environ["REBA_BACKEND"] = "local"
    if args.model:
        os.environ["REBA_MODEL"] = args.model
    if args.allow_asm:
        os.environ["REBA_ALLOW_ASM"] = "1"

    from src.pipeline import run_pipeline
    run_pipeline(args)


if __name__ == "__main__":
    main()
