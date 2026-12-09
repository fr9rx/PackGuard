# PackGuard Stage 2 `v7.2` — Model Download & Verification

Heavy ONNX binaries and prototype banks are hosted on GitHub Releases (`v2.0-model`) rather than committed to Git.

## Bundle Contents (`packguard-stage2-v7.2-onnx.tar.gz`)

- **Archive:** `packguard-stage2-v7.2-onnx.tar.gz` (`343,430,972` bytes / `327.52 MB`, SHA-256: `05ffbc2d0372b390ee59c29c03c036895b59016b41886739db4f13dea21e0b39`)
- `packguard_v7_2_scout_int8.onnx` (`13,509,217` bytes / `12.88 MB`, SHA-256: `844676aa7309eb3f32e33b079931e1143f5d05a21813a95aeb53cbbeeb83c5d2`) — Tier-1 `Nano-Scout` (`4L x 384d` Fused RoPE + Rank-128 SVD embeddings, INT8)
- `packguard_v7_2_beast_int8.onnx` (`81,460,484` bytes / `77.69 MB`, SHA-256: `f2d855337c8b873c1f7c792cc31e35856fb3f57bea05b2e23d2fa311b7a070d1`) — Tier-2 `Beast-Verifier` (`8L x 768d` Pretrained ModernBERT RoPE + GeGLU, 100% vocab fidelity, INT8)
- `packguard_v7_2_titan_int8.onnx` (`404,335,874` bytes / `385.61 MB`, SHA-256: `58a6f48158e63d3e0b98e91ddb5dd59e95b77b5d6503eab014b6b2b945785a5d`) — Tier-3 `Titan-Judge` (`28L x 1024d` Pretrained `ModernBERT-large` 398M, alternating global/local RoPE + sliding window, INT8)
- `prototype_bank.npz` (`9,063,042` bytes / `8.64 MB`, SHA-256: `0aeee82497fb106212a2ee08fe5b867424e19001e7b3f20175d1cfde5ee42b92`) — Dense `float16` dual cosine prototype banks (`P_mal (6500, 64)`, `P_ben (32768, 64)`, `T_mal (6494, 64)`, `T_ben (32768, 64)`)
- `tokenizer.json` (`3,583,228` bytes / `3.42 MB`, SHA-256: `6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30`) & `tokenizer_config.json` (`380` bytes) — Real ModernBERT BPE tokenizer
- `best_threshold.json` (`375,146` bytes / `0.36 MB`, SHA-256: `c3b7f62b7d644d192a1a820bd2ae42b0d0c89bed94af3fb0dad08aa2e74eef96`) — Calibrated 3-tier cascade exit gates, Titan fusion weights, & `NeedleAttentionMIL` weights

## 1-Command Setup

**Linux / macOS:**
```bash
bash "stage 2 LLM Model/v7.2/install_model.sh"
```

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.2/install_model.ps1"
```

## Runtime Requirements (100% CPU-Only — Zero PyTorch / GPU Needed)
```bash
pip install onnxruntime tokenizers numpy
python "stage 2 LLM Model/v7.2/stage2_filter.py" --self-test
```
