# REBA — Reverse Engineer Basically Everything

> **An autonomous, sandbox-verified AI reverse-engineering pipeline that lifts compiled, stripped (and `sstrip`ped) Linux ELF binaries back into clean, modular, compilable, and behaviorally equivalent C/C++/Rust source code.**

**⚠️ PLATFORM SUPPORT: LINUX ONLY.**  
*Windows is **not supported**. REBA relies directly on Linux ELF tooling (`readelf`, `nm`, `objdump`), POSIX resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`), and Linux kernel namespaces (`bubblewrap`) for air-gapped compilation and execution.*

---

## 1. Runtime & API Pricing (Cloud vs. Local)

REBA supports two backends out of the box:
1. **DeepSeek Cloud API (Default):** Fast (~1–5 minutes for small binaries, ~10–20 minutes for multi-chunk targets), large context, low cost.
2. **Local OpenAI-Compatible / Ollama Mode (`--local`):** **$0.00 API cost** and 100% offline/air-gapped on your own GPU (see **[Section 4: Running Completely Locally with Ollama](#4-running-completely-locally-with-ollama)**).

### DeepSeek Cloud API Pricing *(as of November 20, 2026)*
> *Note: API pricing below reflects DeepSeek rates **as of November 20, 2026**, and may change in the future when you are reading this.*

REBA is **not super expensive** when using **DeepSeek Flash** (`deepseek-flash`):
* **Small binaries:** Typically cost around **8–10 cents** (or slightly more depending on retries).
* **Larger binaries** *(like `/usr/bin/hostname` or bigger multi-function binaries)*: Expect it to cost more—anywhere up to **around $1 USD, or potentially even more** for very large targets or multi-pass runs.
* **Starter Tip:** If you have never used the DeepSeek API before, putting **$3** on your account is plenty to get started and run several tests safely without worrying about burning through money.

> **Recommendation:** Don't immediately spend tokens on a huge binary. First verify your local tools work (0 API calls), then write a tiny C program, compile it yourself, and run REBA on that first to make sure everything works smoothly on your machine.

---

## 2. Key Capabilities

* **Fast Rust Decompilation + `sstrip` Repair (`htre_cli.py` + Kuna):** Extracts ELF metadata, section-mapped strings, `.rodata`/`.data` hex dumps (for non-ASCII constants and XOR tables), `objdump` disassembly, and clean C ASTs via **[Kuna](https://github.com/Noelo-Lab/kuna)** (~60–150ms vs. 25s+ for JVM Ghidra headless), with fallbacks to `ceasta-cli` and Ghidra. Automatically reconstructs synthetic section headers on a temporary copy when targets are `sstrip`ped (`e_shoff = 0`).
* **Reachability-Safe Call Graph & Multi-Pass Chunking (`src/graph.py` & `src/chunker.py`):** Maps direct `call`, `jmp`, and `lea` function pointers across `.text`, groups mutual recursion via Tarjan's Strongly Connected Components (SCC), audits unreachable startup code for hidden constructors, solves large binaries bottom-up in context-sized chunks, and auto-splits or prunes raw assembly if a monolithic function approaches the context limit.
* **Object-Level Link Hygiene (`src/sandbox.py` & `src/chunker.py`):** Runs `nm -u` on every compiled chunk `.o` file inside Bubblewrap to reject dangling phantom labels (`dat_*`, `unk_*`) and catches system header re-declarations before they poison downstream builds.
* **Linker Hot-Patching & Direct Chunk Patching (`src/builder.py` & `src/pipeline.py`):** Combines `-Wl,--allow-multiple-definition` with an optional AI `"file_patches"` mechanism so the root pass can fix or override buggy helper chunks on the fly.
* **Persistent Checkpointing & Cross-Run Warm-Start (`src/memory.py`):** Caches verified chunks, test suites, and your highest-scoring candidate (`closest_winner/`) in `.reba_checkpoints/` so interrupted or multi-run jobs pick up where they left off instead of starting over. Semantically filters static-libc `(only B)` noise from oracle diffs without blindly truncating user code.
* **Two-Stage Sandboxed Adversarial Verification (`src/verifier.py` & `src/sandbox.py`):**
  * **Stage 1:** An adversarial Test AI inspects `.rodata`/`.data` hex, strings, `.text` disassembly, and Kuna C output to craft an exhaustive branch-coverage test suite.
  * **Stage 2 ("Double-Poke"):** Candidates passing 100% of Stage 1 trigger a second AI pass generating harder edge cases (integer overflows, empty/malformed args, embedded `\x00` stdin tests, flag combinations).
  * **Exact Unified Diffs:** Failures preserve full outputs and unified diffs (`stdout_diff` / `stderr_diff`) so even a 1-character capitalization or trailing `\x00` mismatch is visible to the AI.
  * **Air-Gapped Bubblewrap Sandbox:** Every compilation and execution runs inside `bwrap --unshare-all --cap-drop ALL` with `/home` completely invisible and zero network access.
* **Recovery Packager (`manual_build.sh`):** Extracts the winning candidate and its exact compiler flags from any of your past runs in `.reba_history/`, runs a sandboxed launch check, and packages a clean `Makefile` project.

---

## 3. Prerequisites & Installation (Linux Only)

### Required Toolchain
* **Python 3.10+** + `capstone`
* **GNU Binutils & ELF Tools:** `objdump`, `readelf`, `nm`, `strings`, `file`, `ldd`
* **Compilers:** `gcc`, `g++` *(Optional: `clang`, `rustc`, `lld`)*
* **Sandboxing Runtime:** `bwrap` (**Bubblewrap** — mandatory; REBA refuses unisolated execution)
* **Decompiler Backend:** **[Kuna](https://github.com/Noelo-Lab/kuna)** + optional `ceasta-cli` *(Legacy fallback: Ghidra + JDK 17)*
* **Backend AI:** **DeepSeek API Key** (default) **OR** **Ollama** (`--local`)

### Installation by Distribution

#### Arch Linux / Artix Linux / Manjaro
```bash
sudo pacman -S --needed python python-pip binutils file gcc clang bubblewrap rust lld
pip install capstone --break-system-packages
```

#### Debian / Ubuntu / Kali Linux
```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-capstone binutils file gcc g++ clang bubblewrap rustc lld curl
```

#### Fedora / RHEL
```bash
sudo dnf install -y python3 python3-pip python3-capstone binutils file gcc gcc-c++ clang bubblewrap rust lld
```

### Installing Kuna (Primary Decompiler)

1. Download a release binary from [Noelo-Lab/kuna](https://github.com/Noelo-Lab/kuna/releases) or build from source:
   ```bash
   git clone https://github.com/Noelo-Lab/kuna.git
   cd kuna
   cargo build --release --bin kuna --features embed-specs
   sudo cp target/release/kuna /usr/local/bin/
   ```
2. Verify it is on your `PATH`:
   ```bash
   kuna --version
   ```

---

## 4. Running Completely Locally with Ollama (`--local`)

You can run REBA 100% locally at zero API cost using **Ollama** (`/v1/chat/completions`), tested with **`qwen4:35b-a3b`**.

### Can Your PC Run It? (Hardware Requirements)

`qwen4:35b-a3b` is a **33.6 GiB** MoE model (`~3.8B` active parameters per token + a **13.4 GiB** `mmap`ped n-gram embedding table stored in host RAM/SSD):

* **Recommended for `qwen4:35b-a3b`:**
  * **16 GB VRAM GPU** (AMD ROCm or NVIDIA CUDA) + **32 GB System RAM** + **NVMe SSD**.
  * Expect ~**25–28 tokens/sec** (around 13–14 GB sits on your GPU while ~17 layers + the 13.4 GiB n-gram table sit in host RAM). Small single-shot binaries take ~5–15 minutes; large multi-chunk binaries like `/usr/bin/hostname` take significantly longer across multiple chunks.
  * **⚠️ VRAM & RAM Warning:** Do **not** run other VRAM-heavy GPU workloads simultaneously on a 16 GB card (e.g., GPU Whisper speech-to-text, local image generation, or heavy WebGL) while `qwen4:35b-a3b` is loaded—it uses ~14+ GB VRAM and leaving <1.5 GB for Wayland/Hyprland/X11 compositors can crash your display server. Likewise, close heavy RAM hogs (e.g., dozens of browser tabs) on 32 GB RAM machines so Linux doesn't evict the `mmap`ped n-gram table to disk and tank generation speed.
* **Smaller PCs (8–12 GB VRAM or 16 GB System RAM):**
  * **Do not try to run `qwen4:35b-a3b`**—it will spill heavily onto CPU/swap and crawl or OOM-freeze your desktop.
  * Instead, pull a smaller **7B–14B coding/reasoning model** (e.g., `qwen3:14b` or `qwen2.5-coder:14b`, ~5–9 GB at Q4) that fits **100% inside VRAM** at 50–80+ tokens/sec, and pass `--local --model <model_name>`.

### Step 1: Install / Update Ollama

`qwen4:35b-a3b` requires **Ollama `v0.40.21` or newer**.

```bash
# Official Linux installer (works on systemd, OpenRC/Artix, etc.)
curl -fsSL https://ollama.com/install.sh | sh

# Verify version (must be >= v0.40.21 for qwen4)
ollama --version
```
*(Or via distro packages if up to date, e.g. `sudo pacman -Syu ollama` on Arch/Artix.)*

### Step 2: Pull the Model & Build the `Modelfile` (`qwen-deep`)

Ollama defaults to a tiny **4,096-token** context window, which will truncate REBA prompts and cut off reasoning mid-thought. You must create a **`Modelfile`** to set a real context window (`24576` tokens—or `16384` if VRAM is tight), disable output truncation (`num_predict -1`), and keep Qwen4's native sampling parameters:

```bash
# 1. Pull base model (~34 GB download)
ollama pull qwen4:35b-a3b

# 2. Create a Modelfile (in ~ or anywhere)
cat <<'EOF' > ~/Modelfile
FROM qwen4:35b-a3b

# 24k context gives large functions headroom without blowing up VRAM
# (Drop to 16384 if you hit VRAM pressure on your desktop)
PARAMETER num_ctx 24576

# -1 = never truncate output mid-thought
PARAMETER num_predict -1

# Native Qwen4 sampling settings
PARAMETER temperature 1.0
PARAMETER top_p 0.95
PARAMETER top_k 20
EOF

# 3. Compile the custom manifest into Ollama (takes ~2 seconds)
ollama create qwen-deep -f ~/Modelfile
```
*(Once `ollama create` finishes, you can delete `~/Modelfile` if you want; Ollama stores the manifest internally.)*

### Step 3: Start Ollama Server (with Quantized KV Cache)

Running with `OLLAMA_KV_CACHE_TYPE=q8_0` cuts KV cache VRAM usage in half so your desktop compositor keeps plenty of VRAM breathing room:

```bash
OLLAMA_KV_CACHE_TYPE=q8_0 ollama serve
```

Quick 10-second sanity check in another terminal to verify `qwen-deep` answers fast with `"reasoning_effort": "low"`:
```bash
curl -s http://127.0.0.1:11434/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"qwen-deep","reasoning_effort":"low","messages":[{"role":"user","content":"What is little-endian 3c c6 03 00 in decimal? Reply JSON: {\"val\": N}"}]}'
```

### Step 4: Run REBA in Local Mode

No `api_key.txt` is required when using `--local`:

```bash
# Use local Ollama with the default `qwen-deep` model
python3 reba.py /path/to/your_binary --local

# Or point --local at any other Ollama model you pulled (e.g. a 14B model on 8-12GB GPUs)
python3 reba.py /path/to/your_binary --local --model qwen3:14b
```

**What `--local` automatically changes (`src/config.py`):**
* Points `API_URL` to `http://127.0.0.1:11434/v1/chat/completions` and `MODEL` to `qwen-deep`.
* Sends `"reasoning_effort": "low"` so Qwen4 reasons cleanly without spiraling into 12,000-token loops.
* Shrinks chunk caps (`MAX_ANALYSIS_BYTES = 120_000`, `MAX_CHUNK_BYTES = 32_000`, `MAX_FUNCS_PER_CHUNK = 5`, `CHUNKS_PREVIEW_BYTES = 15_000`) to fit 16k–24k local contexts.
* Increases `API_TIMEOUT_S` from `400s` to `1000s`.

*(To make Ollama permanent without passing `--local`, open `src/config.py` and change `DEFAULT_BACKEND = "deepseek"` to `DEFAULT_BACKEND = "ollama"`.)*

---

## 5. How to Test First (Before Running Big Targets)

Before running REBA on a large binary, make sure your local tools work cleanly:

### Step 1: Zero-Token Local Sanity Check
Verify Kuna, `htre_cli.py`, and `the_oracle.py` work on a tiny binary you compile yourself (0 API calls):
```bash
cat <<'EOF' > /tmp/smoke.c
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 5;
    for (int i = 0; i < n; i++) printf("%d\n", i);
    return 0;
}
EOF
gcc -O2 -s /tmp/smoke.c -o /tmp/smoke

# Test static extraction + Kuna (0 API calls)
python3 htre_cli.py /tmp/smoke --stdout | head -n 40

# Test byte/instruction oracle (0 API calls)
python3 the_oracle.py /tmp/smoke /tmp/smoke
```

### Step 2: Run Your Small Test Binary

**With DeepSeek Cloud (default):**
```bash
echo "sk-your-deepseek-api-key" > api_key.txt
python3 reba.py /tmp/smoke
```

**Or with Local Ollama:**
```bash
python3 reba.py /tmp/smoke --local
```

If `/tmp/smoke` builds inside Bubblewrap, passes Stage 1 + Stage 2 verification, and finishes cleanly, your environment is functional and ready for real targets.

### Troubleshooting & Reporting Issues
If something fails on your machine:
* Inspect the logs inside `.reba_history/<binary>_<timestamp>/` (`session.log`, `timeline.txt`, `00_extraction/htre_cmd_and_stderr.log`, and `iter_XX/candidates/*_compile.log`).
* Gather diagnostic command outputs (`kuna --version`, `bwrap --version`, `gcc --version`, `python3 htre_cli.py /path/to/your_binary --list-funcs`).
* Open a GitHub Issue describing everything that went wrong along with those logs and command outputs so it can be investigated and fixed.

---

## 6. CLI Usage

```bash
# Automatic mode using DeepSeek cloud default (single-shot or multi-pass chunked)
python3 reba.py /path/to/your_binary

# Run using local Ollama (`qwen-deep` by default)
python3 reba.py /path/to/your_binary --local

# Override the model name (works with either DeepSeek or --local Ollama)
python3 reba.py /path/to/your_binary --local --model qwen3:14b

# Force multi-pass bottom-up chunking on a smaller binary
python3 reba.py /path/to/your_binary --chunked

# Wipe previous checkpoints for this binary and start fresh
# (Omit --clean to resume an interrupted run from .reba_checkpoints/ in 0 API calls!)
python3 reba.py /path/to/your_binary --clean

# Isolate reconstruction to a single function by name or hex address
python3 reba.py /path/to/your_binary --func 0x401140

# Override pre-flight size rejection
python3 reba.py /path/to/your_binary --skip-feasibility
```

### Packaging From Any of Your Past Runs (`manual_build.sh`)
After you run `reba.py` on a binary, its sessions are saved in `.reba_history/`. You can rebuild and package the winning (or highest-scoring) attempt from any of your completed or interrupted runs into a clean `Makefile` project folder:
```bash
chmod +x manual_build.sh

# Auto-pick the winning/best attempt for a binary you previously ran
./manual_build.sh /path/to/your_binary my_rebuilt_project

# Or target a specific attempt number (e.g., iter_03)
./manual_build.sh /path/to/your_binary my_rebuilt_project 3

cd my_rebuilt_project && make
```

### Standalone Extraction (`htre_cli.py`)
```bash
./htre_cli.py /path/to/your_binary --func main --only-decomp --stdout
./htre_cli.py /path/to/your_binary --list-funcs
./htre_cli.py /path/to/your_binary --backend kuna --format json -o report.json -v
```

---

## 7. Project Structure

```text
REBA/
├── reba.py                 # Thin CLI entry point (--local, --model, --chunked, --clean)
├── manual_build.sh         # Sandboxed project packager for your past runs in .reba_history/
├── htre_cli.py             # Headless ELF, sstrip repair, data hex, objdump & Kuna/Ghidra extractor
├── the_oracle.py           # Instruction & byte-level diffing engine (ELF32/ELF64/ARM/AArch64)
├── prompt.txt              # Compiler-aware system prompt
├── DecompileBatch.java     # Optional Ghidra batch fallback script
├── DecompileHeadless.java  # Optional Ghidra single-function fallback script
├── README.md               # User guide & setup
├── DOCUMENTATION.md        # Technical architecture & engineering post-mortem
└── src/
    ├── config.py           # Cloud/local backend profiles, model selection & chunking thresholds
    ├── pipeline.py         # Main orchestration pipeline & verification loop
    ├── memory.py           # Cross-run failure memory, semantic CRT diff filter & anchored prompts
    ├── winner.py           # Percentage-based scoring, checkpointing & output saving
    ├── builder.py          # Modular project writer & Makefile generator
    ├── chunker.py          # Bottom-up chunk solver, PromptTooLong auto-split & nm -u hygiene
    ├── graph.py            # Reachability-safe call graph (call/jmp/lea + Tarjan SCC)
    ├── validator.py        # Pre-flight feasibility & output budget gate
    ├── sandbox.py          # Hardened Bubblewrap (--unshare-all, hidden /home) compiler & runner
    ├── verifier.py         # Adversarial test generator & unified-diff fuzzer
    ├── tracker.py          # Real-time forensic logger (timeline, ai_thinking, JSONL test streams)
    └── api.py              # DeepSeek/Ollama OpenAI-compatible HTTP client & JSON escape repair
```

*(Runtime directories `.reba_originals/`, `.reba_checkpoints/`, `.reba_outputs/`, `.reba_history/`, `.htre_cache/` and `api_key.txt` are created locally on demand and excluded via `.gitignore`.)*

---

## 8. Security Model & Known Limits

* **Air-Gapped Compilation & Execution:** Both `gcc`/`rustc` compilation and Stage 1/2 binary execution run inside `bwrap --unshare-all --cap-drop ALL --new-session --clearenv` with `/home` completely invisible and zero network sockets.
* **Host-Level Parsers:** Static tools (`kuna`, `objdump`, `readelf`) read untrusted ELF bytes on the host without executing them. For analyzing live wild malware, always run REBA itself inside an isolated KVM/QEMU virtual machine with no shared host directories.
* **Known Limits:**
  * **Windows PE/DLLs:** Not supported.
  * **Packed / VM-Protected Binaries (UPX, VMProtect, Themida):** Must be unpacked before running REBA.
  * **Monolithic Single Functions (>120 KB decompiled C):** Require manual `--func` slicing or future SESE basic-block splitting.
  * **GUI / TUI Event Loops & `fd = 1` / TTY Input Quirks:** Pipe-based sandboxes cannot drive X11/Wayland windows, `ncurses` PTYs, or legacy crackmes that `sys_read` from `stdout` (`fd = 1`) instead of `stdin` (`fd = 0`); isolate business logic via `--func <addr>`.

---

## License

This project is licensed under the [GNU General Public License v3.0 (GPLv3)](https://www.gnu.org/licenses/gpl-3.0.html).
