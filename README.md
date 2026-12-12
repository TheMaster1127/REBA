# REBA — Reverse Engineer Basically Everything

> **An autonomous, sandbox-verified AI reverse-engineering pipeline that lifts compiled, stripped (and `sstrip`ped) Linux ELF binaries back into clean, modular, compilable, and behaviorally equivalent C/C++/Rust source code.**

**⚠️ PLATFORM SUPPORT: LINUX ONLY.**  
*Windows is **not supported**. REBA relies directly on Linux ELF tooling (`readelf`, `nm`, `objdump`), POSIX resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`), and Linux kernel namespaces (`bubblewrap`) for air-gapped compilation and execution.*

---

## 1. Runtime & API Pricing (Cloud vs. Local)

REBA supports two backends out of the box:
1. **DeepSeek Cloud API (Default):** Fast (~1–5 minutes for small binaries, ~10–20 minutes for multi-chunk targets), large context, low cost.
2. **Local OpenAI-Compatible / Strata Mode (`--local`):** **$0.00 API cost**, **unlimited retries/iterations**, and 100% offline/air-gapped on your own GPU (see **[Section 4: Running Completely Locally with Strata](#4-running-completely-locally-with-strata)**).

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
  * **Runaway & Infinite-Loop Guardrails:** Test generation is capped (`max_tokens = 8192`) to prevent repetitive JSON loops, and any candidate that hangs 8 tests in a row while the original binary succeeds is automatically aborted early so REBA immediately feeds the timeout back to the AI.
  * **Exact Unified Diffs:** Failures preserve full outputs and unified diffs (`stdout_diff` / `stderr_diff`) so even a 1-character capitalization or trailing `\x00` mismatch is visible to the AI.
  * **Air-Gapped Bubblewrap Sandbox:** Every compilation and execution runs inside `bwrap --unshare-all --cap-drop ALL` with `/home` completely invisible and zero network access.
* **Recovery Packager (`manual_build.sh`):** Extracts the winning candidate and its exact compiler flags from any of your past runs in `.reba_history/`, runs a sandboxed launch check, and packages a clean `Makefile` project.

---

## 3. Prerequisites & Installation (Linux Only)

### Required Toolchain
* **Python 3.10+** + `capstone`
* **GNU Binutils & ELF Tools:** `objdump`, `readelf`, `nm`, `strings`, `file`, `ldd`
* **Compilers:** `gcc`, `g++` *(Optional: `clang`, `rustc`, `lld`; for 32-bit `-m32` targets install `lib32-gcc-libs` / `gcc-multilib`)*
* **Sandboxing Runtime:** `bwrap` (**Bubblewrap** — mandatory; REBA refuses unisolated execution)
* **Decompiler Backend:** **[Kuna](https://github.com/Noelo-Lab/kuna)** + optional `ceasta-cli` *(Legacy fallback: Ghidra + JDK 17)*
* **Backend AI:** **DeepSeek API Key** (default) **OR** **Strata** (`--local`, or any OpenAI-compatible local server via `REBA_API_URL`)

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

## 4. Running Completely Locally with Strata (`--local`)

You can run REBA 100% locally at **$0.00 API cost** using **[Strata](https://github.com/Niko1221/Strata)** (`/v1/chat/completions` on port `8080`), tested with **`qwen4-35b-a3b-gsq-rco-iq3_xxs`** at **128K context** (`~75–85 tokens/sec` on an AMD RX 9060 XT 16 GB + 32 GB RAM).

### Why Strata + `GSQ-RCO-IQ3_XXS` Instead of Standard Backends?
`Qwen4-35B-A3B` combines a 35B Mixture-of-Experts model (3B active per token) with a large ~21.8 GB `Q8_0` n-gram table:
* **Dynamic Hot-Expert Caching:** Strata keeps the attention layers, 128K KV cache, and the most-used MoE specialists (~7.6 GB) in GPU VRAM while cold specialists stay in DDR5 RAM and the n-gram table streams lazily from your NVMe SSD—delivering ~2.5×–3× higher speed than naive static layer splitting.
* **Hard Thinking Budget (`reasoning_budget_tokens`):** Capping reasoning at `3000` tokens (~38 seconds max) allows high-effort reasoning on tricky binaries without letting the model stall for 5–10 minutes in thinking loops.
* **No Cloud Cost Limits in `--local`:** REBA automatically unlocks limitless iterations (`MAX_ITERATIONS = 9999`), higher chunk retries (`15`), and raised feasibility ceilings (`50 MB`) when `--local` is passed. Press **`Ctrl+C`** anytime to cleanly save the highest-scoring `closest_winner/`.

### Can Your PC Run It? (Hardware Requirements)

* **Recommended (`qwen4-35b-a3b-gsq-rco-iq3_xxs`):**
  * **16 GB VRAM GPU** (AMD ROCm/HIP or NVIDIA CUDA) + **32 GB System RAM** + **NVMe SSD** (~40 GB free disk space).
  * Expect **~75–85 tokens/sec** (about 12–13 GB VRAM used, ~25–27 GB total system RAM while active).
* **Smaller PCs (8–12 GB VRAM or 16 GB System RAM):**
  * Choose a smaller model inside Strata's setup wizard (such as **`Qwen4-35B-A3B Compact`** for 12 GB GPUs or **`Inkling-2-Mini`** for 8 GB GPUs / 16 GB RAM), and pass `--local --model <model_id>`.

### Step 1: Tune Linux Swap & Install Strata

Lower `vm.swappiness` so Linux drops SSD-mapped n-gram pages instead of swapping out desktop apps when 32 GB RAM fills up:
```bash
echo "vm.swappiness=10" | sudo tee /etc/sysctl.d/99-swappiness.conf
sudo sysctl --system
```

Install Strata (optionally point `STRATA_DATA_DIR` to a secondary SSD so heavy n-gram reads don't contend with your OS drive):
```bash
export STRATA_DATA_DIR="$HOME/.local/share/strata"   # Or e.g. /path/to/second_ssd/strata
curl -fsSL --connect-timeout 15 --max-time 120 \
  https://github.com/Niko1221/Strata/releases/latest/download/install.sh -o install.sh && sh install.sh
```

Add these environment variables to your `~/.bashrc` (adjust `STRATA_DATA_DIR` if you chose a custom drive) and reload your shell:
```bash
export PATH="$HOME/.local/bin:$PATH"
export STRATA_DATA_DIR="$HOME/.local/share/strata"
export STRATA_RESIDENT_PIN=0   # Important on 32 GB RAM machines to prevent pinning OOMs
```
```bash
source ~/.bashrc
```

### Step 2: Run Strata Setup Wizard & Download `GSQ-RCO-IQ3_XXS`

```bash
strata launch --open
```

In the terminal setup menu:
1. **Model (`[1 Model]`):** Select **`Pick a model`** $\rightarrow$ **`Qwen Qwen4-35B-A3B GSQ-RCO-IQ3_XXS`** (~38 GB download; 3.25-bit GSQ-RCO keeps ~99.6% accuracy with built-in AMD/NVIDIA-tuned MTP draft layer).
2. **Folder (`2 Folder`):** Confirm your storage directory.
3. **Context (`3 Context`):** Select **`128K`** (~`+1.8 GB` VRAM).
4. **Pictures (`4 Pictures`):** Select **Off** (not needed for REBA; also disabled on AMD in Strata).
5. **Parallel / Tuning / Save (`5–9`):** Accept defaults and save.

Wait for the download to finish; Strata will open `http://127.0.0.1:8080` in your browser.

### Step 3: Critical Desktop Stability & Thinking Budget Settings

Before running REBA, configure two critical settings inside the Strata web UI (`http://127.0.0.1:8080`):
1. Open the **`About`** tab $\rightarrow$ **Model settings**:
   * **GPU memory for other apps (`vram_reserve_mib`):** Set to **`4096`** on 16 GB desktop GPUs (at least `3072`–`4096`).  
     *⚠️ **CRITICAL FOR LINUX DESKTOPS (especially AMD/Hyprland/Wayland):** Leaving this at the default `~700 MiB` lets free VRAM drop below 512 MiB once your browser/compositor uses GPU memory, forcing the driver to spill gigabytes into System RAM, freeze audio, and trigger `SIGKILL` (OOM). Reserving `4096 MiB` leaves ~12 GB for Strata (~7.6 GB cached experts) while keeping multi-monitor desktops, video streams, and audio completely smooth.*
   * **Thinking budget (`reasoning_budget_tokens`):** Set to **`3000`** (caps internal `<think>` at ~38s max and forces the model to output the full answer instead of spiraling).
   * Save/Apply.
2. On the **`Chat`** tab $\rightarrow$ **Chat settings** sidebar:
   * Keep **Max tokens** empty (`until done`) so long C files are never truncated.
   * Keep **Use for other apps too** **OFF** so API clients (REBA) use the clean `About` defaults.

Restart Strata once to lock in the VRAM reserve and thinking budget:
```bash
strata launch --stop
MALLOC_MMAP_THRESHOLD_=1048576 MALLOC_ARENA_MAX=4 strata launch
```
*(Add `--open` if you want the browser UI to open; omit `--open` to keep it running quietly in the background. On subsequent boots, use that same `MALLOC_... strata launch` command to start, and `strata launch --stop` to free 100% of VRAM before gaming.)*

### Step 4: Verify Strata API & Run REBA in Local Mode

Check that Strata responds on port `8080`:
```bash
curl -s http://127.0.0.1:8080/v1/models
```

Run REBA with `--local` (no `api_key.txt` needed):
```bash
# Uses local Strata (`qwen4-35b-a3b-gsq-rco-iq3_xxs` at http://127.0.0.1:8080)
python3 reba.py /path/to/your_binary --local

# Wipe checkpoints and start fresh
python3 reba.py /path/to/your_binary --local --clean

# Faster thinking effort (`low` instead of `high`, still capped at 3000 tokens max)
REBA_THINK=low python3 reba.py /path/to/your_binary --local

# Override model name or point --local at a custom OpenAI-compatible local server
python3 reba.py /path/to/your_binary --local --model <model_id>
REBA_API_URL=http://127.0.0.1:11434/v1/chat/completions python3 reba.py /path/to/your_binary --local --model <model_id>
```

**What `--local` automatically sets (`src/config.py`):**
* Points `API_URL` to `http://127.0.0.1:8080/v1/chat/completions` and `DEFAULT_MODEL` to `qwen4-35b-a3b-gsq-rco-iq3_xxs`.
* Sends `"reasoning_effort": "high"` (override via `REBA_THINK=low|medium|high|none`), hard-bounded by Strata's `reasoning_budget_tokens`.
* Uses `128K`-friendly chunk budgets (`MAX_ANALYSIS_BYTES = 180_000`, `MAX_CHUNK_BYTES = 64_000`, `MAX_FUNCS_PER_CHUNK = 8`, `CHUNKS_PREVIEW_BYTES = 30_000`).
* Removes cloud cost limits (`MAX_ITERATIONS = 9999`, `CHUNK_MAX_ATTEMPTS = 15`, `MAX_FORMAT_RETRIES = 6`, `MAX_TOTAL_ANALYSIS_CAP = 50_000_000`, `API_TIMEOUT_S = 1800`).

*(To make local mode permanent without passing `--local`, change `DEFAULT_BACKEND = "deepseek"` to `DEFAULT_BACKEND = "local"` in `src/config.py`.)*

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

**Or with Local Strata (`--local`):**
```bash
python3 reba.py /tmp/smoke --local --clean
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

# Run using local Strata (`qwen4-35b-a3b-gsq-rco-iq3_xxs` by default, limitless retries)
python3 reba.py /path/to/your_binary --local

# Override the model name (works with either DeepSeek or --local)
python3 reba.py /path/to/your_binary --local --model <model_id>

# Force multi-pass bottom-up chunking on a smaller binary
python3 reba.py /path/to/your_binary --chunked

# Wipe previous checkpoints for this binary and start fresh
# (Omit --clean to resume an interrupted run from .reba_checkpoints/ in 0 API calls!)
python3 reba.py /path/to/your_binary --clean

# Isolate reconstruction to a single function by name or hex address
python3 reba.py /path/to/your_binary --func 0x401140

# Override pre-flight size rejection
python3 reba.py /path/to/your_binary --skip-feasibility

# Allow multi-instruction inline asm blocks (for bare-metal / raw syscall ELF targets)
python3 reba.py /path/to/your_binary --allow-asm
```

### Environment Variables
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `REBA_BACKEND` | `deepseek` | Set to `local` (same as `--local`) |
| `REBA_API_URL` | `https://api.deepseek.com/chat/completions` *(or `http://127.0.0.1:8080/v1/chat/completions` with `--local`)* | Override OpenAI-compatible endpoint |
| `REBA_MODEL` | `deepseek-flash` / `qwen4-35b-a3b-gsq-rco-iq3_xxs` | Override model name (same as `--model`) |
| `REBA_THINK` | `high` *(local)* / `None` *(cloud)* | Thinking effort sent to local engine (`none`, `low`, `medium`, `high`) |
| `REBA_ALLOW_ASM` | `0` | Set to `1` (same as `--allow-asm`) |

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
├── reba.py                 # Thin CLI entry point (--local, --model, --chunked, --clean, --allow-asm)
├── manual_build.sh         # Sandboxed project packager for your past runs in .reba_history/
├── htre_cli.py             # Headless ELF, sstrip repair, data hex, objdump & Kuna/Ghidra extractor
├── the_oracle.py           # Instruction & byte-level diffing engine (ELF32/ELF64/ARM/AArch64)
├── prompt.txt              # Compiler-aware system prompt
├── DecompileBatch.java     # Optional Ghidra batch fallback script
├── DecompileHeadless.java  # Optional Ghidra single-function fallback script
├── README.md               # User guide & local/cloud setup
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
    ├── verifier.py         # Adversarial test generator, loop guardrails & unified-diff fuzzer
    ├── tracker.py          # Real-time forensic logger (timeline, ai_thinking, JSONL test streams)
    └── api.py              # DeepSeek/Local OpenAI-compatible HTTP client & JSON escape repair
```

*(Runtime directories `.reba_originals/`, `.reba_checkpoints/`, `.reba_outputs/`, `.reba_history/`, `.htre_cache/` and `api_key.txt` are created locally on demand and excluded via `.gitignore`.)*

---

## 8. Security Model & Known Limits

* **Air-Gapped Compilation & Execution:** Both `gcc`/`rustc` compilation and Stage 1/2 binary execution run inside `bwrap --unshare-all --cap-drop ALL --new-session --clearenv` with `/home` completely invisible and zero network sockets.
* **Host-Level Parsers:** Static tools (`kuna`, `objdump`, `readelf`) read untrusted ELF bytes on the host without executing them. For analyzing live wild malware, always run REBA itself inside an isolated KVM/QEMU virtual machine with no shared host directories.
* **Known Limits:**
  * **Windows PE/DLLs:** Not supported.
  * **Packed / VM-Protected Binaries (UPX, VMProtect, Themida):** Must be unpacked before running REBA.
  * **Monolithic Single Functions (>120 KB decompiled C on cloud):** Require manual `--func` slicing, `--skip-feasibility`, or future SESE basic-block splitting.
  * **GUI / TUI Event Loops:** Pipe-based sandboxes cannot drive X11/Wayland windows or interactive `ncurses` PTYs; isolate business logic via `--func <addr>`. *(Note: raw freestanding binaries using `sys_read(1, ...)` from `stdout` work cleanly when fed via Bubblewrap pipe stdin.)*

---

## License

This project is licensed under the [GNU General Public License v3.0 (GPLv3)](https://www.gnu.org/licenses/gpl-3.0.html).
