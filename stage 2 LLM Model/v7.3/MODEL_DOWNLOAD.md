# PackGuard Stage 2 `v7.3` — Model Download & Verification

Heavy ONNX binaries and prototype banks are hosted on GitHub Releases (`v2.0-model`) rather than committed to Git.

## Bundle Contents (`packguard-stage2-v7.3-onnx.tar.gz`)

- **Archive:** `packguard-stage2-v7.3-onnx.tar.gz` (`343,501,812` bytes / `327.59 MB`, SHA-256: `2c3d015352b51c76838119e93695d1a13fbb85b12a07223d76b89140ce4f6e30`)
- `packguard_v7_3_scout_int8.onnx` (`13,509,216` bytes / `12.88 MB`, SHA-256: `a9d40f17bce71f01b105eaaf8a68186c65c67c3eaed9dbc19452e0f49579b83e`) — Tier-1 `Nano-Scout` (`4L x 384d` Fused RoPE + Rank-128 SVD embeddings, INT8)
- `packguard_v7_3_beast_int8.onnx` (`81,460,484` bytes / `77.69 MB`, SHA-256: `f703bba6907c174e7ff39c98fbe04e2103f1d7e4fb963d6c95e464a4361528d5`) — Tier-2 `Beast-Verifier` (`8L x 768d` Pretrained ModernBERT RoPE + GeGLU, WiSE-FT `alpha=0.50` DoRA soup, INT8)
- `packguard_v7_3_titan_int8.onnx` (`404,335,874` bytes / `385.61 MB`, SHA-256: `a5b1b3bffd6573d1ae63796df72a8a6b21e4a26ed6af61e95cbbebf2d19feea2`) — Tier-3 `Titan-Judge` (`28L x 1024d` Pretrained `ModernBERT-large` 398M, rsLoRA `r=32`, INT8)
- `prototype_bank.npz` (`9,124,522` bytes / `8.70 MB`, SHA-256: `3e2e98d9204c0ae4641628f06752e23943e64de49e3b39d17c3ff4354f113cc2`) — Dense `float16` dual cosine prototype banks (`P_mal (6507, 64)`, `P_ben (32768, 64)`, `T_mal (6489, 64)`, `T_ben (32768, 64)`)
- `tokenizer.json` (`3,583,228` bytes / `3.42 MB`, SHA-256: `6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30`) & `tokenizer_config.json` (`380` bytes, SHA-256: `fb54f027372062b2ca52282efb04d178a8b57167a00cd8f4e816515823a2c016`) — Real ModernBERT BPE tokenizer
- `best_threshold.json` (`375,403` bytes / `0.36 MB`, SHA-256: `48eb1687aa83c38465099f3f424281d17fb4b0b3a241753c759a3e2559049cb7`) — Calibrated 3-stage funnel exit gates, Titan fusion weights (`cal_bias=1.367277`), & `NeedleAttentionMIL` weights

## 1-Command Setup

**Linux / macOS:**
```bash
bash "stage 2 LLM Model/v7.3/install_model.sh"
```

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.3/install_model.ps1"
```

## Runtime Requirements (100% CPU-Only — Zero PyTorch / GPU Needed)
```bash
pip install onnxruntime tokenizers numpy
python "stage 2 LLM Model/v7.3/stage2_filter.py" --self-test
```
