# Model fit and routing — the measured law

Measured **2026-10-08** on the dev laptop (Dell 15 DC15255, 7.21 GB RAM, no GPU, Windows 11).
Method: Ollama / llama.cpp, one prompt, 64 generated tokens, `temperature 0`, **one model
resident at a time**, each unloaded before the next ran.

Written down because the numbers change a routing decision, and re-deriving them costs a
session.

---

## 1. The law

    tok/s ≈ BANDWIDTH / model_size_GB

| model | weights | tok/s | s/token | size x tok/s |
|---|---|---|---|---|
| deepseek-coder:1.3b | 0.78 GB | 22.95 | 0.04 | 17.9 GB/s |
| qwen2.5:3b | 1.93 GB | 10.70 | 0.09 | 20.7 GB/s |
| llama-3.2-3b-abliterated | 2.02 GB | 10.42 | 0.10 | 21.0 GB/s |
| dolphin3.0-llama3.1-8b | 4.92 GB | 4.35 | 0.23 | 21.4 GB/s |

**~20 GB/s, constant across a 6x size range.** That constant is the host's effective memory
bandwidth, and it is the whole model:

- Inference here is **memory-bandwidth-bound, not compute-bound.** The CPU is not short of
  math; it is short of bandwidth to the weights.
- Throughput is therefore **predictable from model size alone**, before anything is loaded.
- The 1.93 → 2.02 GB pair is the control: a 4.7% size change produced a 2.6% speed change
  (0.97x). The law holds where the model fits.

## 2. The cliff is fit, not size

The law is only valid **while the model is RAM-resident**. Same 8B, same CPU, same machine:

| condition | free RAM | tok/s |
|---|---|---|
| paging (model overran RAM) | 0.42 GB | **0.28** |
| RAM-resident | 3.67 GB | **4.35** |

**15.5x, from freeing RAM. Nothing about the model or the CPU changed.**

So there is no gradual degradation with size. Within RAM it is smooth and linear; the moment
the model spills into the page file, throughput collapses by an order of magnitude. This is a
**regime change, not a slope** — the same shape as the expert-cache cliff in the K3 engine.

Corollary: the *after-load* free-RAM figure is the risk metric. The 8B above left **0.13 GB**
free even while "running fine" — one browser tab would have pushed it back over the line.

## 3. Routing rule for HISS

Derived from the above, for dispatch planning:

1. **Read available RAM before dispatch** — not total RAM.
2. **Pick the largest model that fits with headroom**, not the largest model available. Target
   weights ≤ ~60% of available RAM, leaving real margin.
3. **Size the expected cost before dispatch:** `seconds ≈ (expected_tokens x model_size_GB) / 20`.
   A router that can say "4 minutes" up front beats one that discovers it.
4. **Unload on completion** (`"keep_alive": 0`). A model left resident is the thing that causes
   the next task to page. This was observed directly: a leftover 8B held 5.3 GB of commit and
   was the largest single cause of the box being slow.
5. **Never allow two models resident at once** on a host this size.

Practical sizing for a 7.21 GB host: **≤3 GB weights for interactive work; ~4 GB is the
"quality if you can wait" tier; ≥5 GB will thrash the moment anything else is running.**

## 4. Caveats — state these with the numbers

- **One host, one prompt, 64 tokens, temperature 0.** The bandwidth constant (~20 GB/s) is
  this machine's; a different machine needs its own two-row calibration.
- **GGUF quantized weights**, not fp16. Size in the table is on-disk weight size.
- **Short samples.** Ollama stops at EOS; a short answer under-measures. 64 forced tokens was
  used to avoid that, but the 1.3B row still stops early on some prompts.
- **AirLLM is a different regime and must not be compared directly.** Its 19.64 s/token on a 3B
  is roughly 200x slower than llama.cpp's 0.09 s/token on the same model, because it moves
  layers between devices in Python per token. AirLLM's value is models that *cannot* be made
  resident — not throughput.
- **NCL constraint:** the rules cap self-hosted VRAM at 32 GB (weights + context) and require
  consumer-available models. Model selection for NCL must respect both; this host is far under
  the cap and is not the constraint — RAM is.
