# PackGuard Stage 2 `v7.1` — Model Download & Verification

Heavy ONNX binaries and prototype banks are hosted on GitHub Releases (`v2.0-model`) rather than committed to Git.

## Bundle Contents (`packguard-stage2-v7.1-onnx.tar.gz`)

- **Archive:** `packguard-stage2-v7.1-onnx.tar.gz` (`66,846,020` bytes / `63.75 MB`, SHA-256: `be44e9d35a8d5587b85c914a6b6f27ef029b3a8675c466c79983c7600e7ffead`)
- `packguard_v7_1_scout_int8.onnx` (`13,509,074` bytes / `12.88 MB`, SHA-256: `474fa3234e3c0e1df18706af8990798f8ba763b6e943e78b6a04af683a47394b`) — Tier-1 `Nano-Scout` (`4L x 384d` Fused RoPE + Rank-128 SVD embeddings, INT8)
- `packguard_v7_1_beast_int8.onnx` (`81,461,186` bytes / `77.69 MB`, SHA-256: `7e0e268f810a4b4180cf98a072afbb619de417e4056ede8ded140f53f2e52a89`) — Tier-2 `Beast-Verifier` (`8L x 768d` Pretrained ModernBERT RoPE + GeGLU, 100% vocab fidelity, INT8)
- `prototype_bank.npz` (`1,937,530` bytes / `1.85 MB`, SHA-256: `6c1d9ac6ce55790971c8189183e589bc3a385b4ed3f823e17e7bfe55cfb2b27d`) — Leak-free `train` cosine prototype centroids (`P_mal (4096, 64)`, `P_ben (4096, 64)`)
- `tokenizer.json` (`3,583,228` bytes / `3.42 MB`, SHA-256: `6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30`) & `tokenizer_config.json` (`380` bytes) — Real ModernBERT BPE tokenizer
- `best_threshold.json` (`374,677` bytes / `0.36 MB`, SHA-256: `0195511026cdca9c8e2bb137c768a8080791ebc34af2dfce9db3afebb4fdf240`) — Calibrated cascade exit gates & `NeedleAttentionMIL` weights

## 1-Command Setup

**Linux / macOS:**
```bash
bash "stage 2 LLM Model/v7.1/install_model.sh"
```

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.1/install_model.ps1"
```

## Runtime Requirements (100% CPU-Only — Zero PyTorch / GPU Needed)
```bash
pip install onnxruntime tokenizers numpy
python "stage 2 LLM Model/v7.1/stage2_filter.py" --self-test
```
