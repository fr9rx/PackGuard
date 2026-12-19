"""
PackGuard Stage 2 v7.1 — Fused-QKV RoPE + GeGLU Cascade Models (`scout4` & `beast12`)
and Neural `NeedleAttentionMIL` Bag Aggregator.

Architectures:
  1. `scout4` (`Nano-Scout`): 4L x 384d, 6 heads, GeGLU 768, Rank-128 SVD token embeddings,
     Fused QKV projection (`wqkv`), pre-sliced RoPE buffers (~10 MB INT8 ONNX).
     Outputs: `(binary_logits [B, 2], tactic_logits [B, 8])`.
  2. `beast12` (`Beast-Verifier`): 12L x 768d, 12 heads, GeGLU 1152, full unfactorized
     `nn.Embedding(50368, 768)` (100% pretrained vocab fidelity, zero `tok_proj` MatMul),
     1:1 transferred from `ModernBERT-base` layers `[0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 21]`,
     Fused QKV (`wqkv`), plus L2-normalized window representation `win_emb [B, 64]`.
     Outputs: `(binary_logits [B, 2], tactic_logits [B, 8], win_emb [B, 64])`.
  3. `NeedleAttentionMIL`: Pure-neural Ilse gated attention + needle-preserving order
     statistics (`[top1_m, top2_m, top3_m, lse_m, has_inst, inst_max_m, max_proto_diff,
     max_proto_mal]`), with zero dilution (`mean_m`/`frac_hi`) and zero brittle regex rules.
"""

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F

NEEDLE_STAT_DIM = 8
MIL_WIN_BASE_DIM = 92  # win_emb(64) + bin_logits(2) + tac_probs(8) + pkg_type_probs(12) + proto_feats(5) + is_install(1)


def _rotate_half(x: torch.Tensor) -> torch.Tensor:
    q1, q2 = torch.chunk(x, 2, dim=-1)
    return torch.cat((-q2, q1), dim=-1)


def _build_rope_cache(
    max_seq_len: int, head_dim: int, rope_theta: float = 160000.0
) -> Tuple[torch.Tensor, torch.Tensor]:
    inv_freq = 1.0 / (rope_theta ** (torch.arange(0, head_dim, 2, dtype=torch.float32) / float(head_dim)))
    t = torch.arange(max_seq_len, dtype=torch.float32)
    freqs = torch.outer(t, inv_freq)
    emb = torch.cat((freqs, freqs), dim=-1)
    cos = emb.cos().unsqueeze(0).unsqueeze(0)
    sin = emb.sin().unsqueeze(0).unsqueeze(0)
    return cos, sin


class FusedRoPEAttention(nn.Module):
    """Fused QKV multi-head self-attention consuming shared pre-sliced `(cos, sin)` RoPE tables."""

    def __init__(self, d_model: int = 768, num_heads: int = 12, dropout: float = 0.05):
        super().__init__()
        assert d_model % num_heads == 0
        self.d_model = d_model
        self.num_heads = num_heads
        self.head_dim = d_model // num_heads
        assert self.head_dim % 2 == 0, "RoPE requires even head_dim"
        self.scale = 1.0 / math.sqrt(self.head_dim)

        self.wqkv = nn.Linear(d_model, 3 * d_model, bias=False)
        self.out_proj = nn.Linear(d_model, d_model, bias=False)
        self.dropout = nn.Dropout(dropout)

    def forward(
        self,
        x: torch.Tensor,
        cos: torch.Tensor,
        sin: torch.Tensor,
        attention_mask: Optional[torch.Tensor] = None,
        local_attn_bias: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        bsz = x.shape[0]
        seq_len = x.shape[1]

        qkv = self.wqkv(x)
        q, k, v = torch.chunk(qkv, 3, dim=-1)
        q = q.reshape(bsz, seq_len, self.num_heads, self.head_dim).transpose(1, 2)
        k = k.reshape(bsz, seq_len, self.num_heads, self.head_dim).transpose(1, 2)
        v = v.reshape(bsz, seq_len, self.num_heads, self.head_dim).transpose(1, 2)

        q = (q * cos) + (_rotate_half(q) * sin)
        k = (k * cos) + (_rotate_half(k) * sin)

        if x.is_cuda and not torch.onnx.is_in_onnx_export():
            attn_bias = local_attn_bias.to(dtype=q.dtype) if local_attn_bias is not None else None
            if attention_mask is not None:
                pad_bias = (1.0 - attention_mask.unsqueeze(1).unsqueeze(2).to(dtype=q.dtype)) * -10000.0
                attn_bias = pad_bias if attn_bias is None else (attn_bias + pad_bias)
            ctx = F.scaled_dot_product_attention(
                q,
                k,
                v,
                attn_mask=attn_bias,
                dropout_p=(self.dropout.p if self.training else 0.0),
                is_causal=False,
            )
            ctx = ctx.transpose(1, 2).contiguous().reshape(bsz, seq_len, self.d_model)
            return self.out_proj(ctx)

        scores = torch.matmul(q, k.transpose(-2, -1)) * self.scale
        if local_attn_bias is not None:
            scores = scores + local_attn_bias.to(dtype=scores.dtype)
        if attention_mask is not None:
            mask = attention_mask.unsqueeze(1).unsqueeze(2).to(dtype=scores.dtype)
            scores = scores + (1.0 - mask) * -10000.0

        attn = self.dropout(F.softmax(scores, dim=-1))
        ctx = torch.matmul(attn, v)
        ctx = ctx.transpose(1, 2).contiguous().reshape(bsz, seq_len, self.d_model)
        return self.out_proj(ctx)


class FusedRoPEGeGLUBlock(nn.Module):
    """Pre-Norm RoPE + GeGLU encoder block matching ModernBERT weight layout."""

    def __init__(
        self,
        d_model: int = 768,
        num_heads: int = 12,
        intermediate_size: int = 1152,
        dropout: float = 0.05,
        norm_bias: bool = False,
        use_norm1: bool = True,
    ):
        super().__init__()
        self.intermediate_size = intermediate_size
        self.use_norm1 = use_norm1
        self.norm1 = (
            nn.LayerNorm(d_model, eps=1e-5, elementwise_affine=True, bias=norm_bias) if use_norm1 else nn.Identity()
        )
        self.self_attn = FusedRoPEAttention(d_model=d_model, num_heads=num_heads, dropout=dropout)
        self.drop1 = nn.Dropout(dropout)

        self.norm2 = nn.LayerNorm(d_model, eps=1e-5, elementwise_affine=True, bias=norm_bias)
        self.ffn_wi = nn.Linear(d_model, intermediate_size * 2, bias=False)
        self.ffn_wo = nn.Linear(intermediate_size, d_model, bias=False)
        self.act = nn.GELU()
        self.drop_ffn = nn.Dropout(dropout)
        self.drop2 = nn.Dropout(dropout)

    def forward(
        self,
        x: torch.Tensor,
        cos: torch.Tensor,
        sin: torch.Tensor,
        attention_mask: Optional[torch.Tensor] = None,
        local_attn_bias: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        x = x + self.drop1(
            self.self_attn(self.norm1(x), cos=cos, sin=sin, attention_mask=attention_mask, local_attn_bias=local_attn_bias)
        )
        wi_out = self.ffn_wi(self.norm2(x))
        val_half, gate_half = torch.chunk(wi_out, 2, dim=-1)
        h = self.ffn_wo(self.drop_ffn(self.act(val_half) * gate_half))
        x = x + self.drop2(h)
        return x


class PackGuardFusedRoPEModel(nn.Module):
    """
    PackGuard Stage 2 v7.1 Fused-QKV Pretrained-Initialized RoPE Classifier (`scout4` / `beast12`).
    """

    def __init__(
        self,
        vocab_size: int = 50368,
        embed_rank: int = 0,
        hidden_size: int = 768,
        num_layers: int = 12,
        num_heads: int = 12,
        intermediate_size: int = 1152,
        max_position_embeddings: int = 512,
        rope_theta: float = 160000.0,
        local_rope_theta: float = 10000.0,
        global_attn_every_n_layers: int = 1,
        local_attention: int = 0,
        num_tactics: int = 8,
        num_pkg_types: int = 12,
        win_emb_dim: int = 64,
        dropout: float = 0.06,
        layer0_identity_norm: bool = True,
    ):
        super().__init__()
        self.config_dict: Dict[str, Any] = {
            "vocab_size": int(vocab_size),
            "embed_rank": int(embed_rank),
            "hidden_size": int(hidden_size),
            "num_layers": int(num_layers),
            "num_heads": int(num_heads),
            "intermediate_size": int(intermediate_size),
            "max_position_embeddings": int(max_position_embeddings),
            "rope_theta": float(rope_theta),
            "local_rope_theta": float(local_rope_theta),
            "global_attn_every_n_layers": int(global_attn_every_n_layers),
            "local_attention": int(local_attention),
            "num_tactics": int(num_tactics),
            "num_pkg_types": int(num_pkg_types),
            "win_emb_dim": int(win_emb_dim),
            "dropout": float(dropout),
            "layer0_identity_norm": bool(layer0_identity_norm),
        }
        self.vocab_size = vocab_size
        self.embed_rank = embed_rank
        self.hidden_size = hidden_size
        self.head_dim = hidden_size // num_heads
        self.max_position_embeddings = max_position_embeddings
        self.global_attn_every_n_layers = max(1, int(global_attn_every_n_layers))
        self.local_attention = max(0, int(local_attention))
        self.num_tactics = num_tactics
        self.num_pkg_types = num_pkg_types
        self.win_emb_dim = win_emb_dim
        self.export_mode = "dual"  # "dual" | "triple" | "triple_scout" | "quad"

        if embed_rank > 0:
            self.tok_sub_embed = nn.Embedding(vocab_size, embed_rank)
            self.tok_proj = nn.Linear(embed_rank, hidden_size, bias=False)
            self.tok_embed = None
        else:
            self.tok_sub_embed = None
            self.tok_proj = None
            self.tok_embed = nn.Embedding(vocab_size, hidden_size)

        self.embed_norm = nn.LayerNorm(hidden_size, eps=1e-5, elementwise_affine=True, bias=False)
        self.embed_drop = nn.Dropout(dropout)

        self.layers = nn.ModuleList(
            [
                FusedRoPEGeGLUBlock(
                    d_model=hidden_size,
                    num_heads=num_heads,
                    intermediate_size=intermediate_size,
                    dropout=dropout,
                    norm_bias=False,
                    use_norm1=(False if (i == 0 and layer0_identity_norm) else True),
                )
                for i in range(num_layers)
            ]
        )
        self.final_norm = nn.LayerNorm(hidden_size, eps=1e-5, elementwise_affine=True, bias=False)

        max_pos_buf = max(max_position_embeddings, 1024)
        cos, sin = _build_rope_cache(max_pos_buf, self.head_dim, rope_theta=rope_theta)
        self.register_buffer("cos_cached", cos, persistent=True)
        self.register_buffer("sin_cached", sin, persistent=True)
        cos_l, sin_l = _build_rope_cache(max_pos_buf, self.head_dim, rope_theta=local_rope_theta)
        self.register_buffer("cos_local_cached", cos_l, persistent=True)
        self.register_buffer("sin_local_cached", sin_l, persistent=True)
        if self.local_attention > 0:
            half_w = self.local_attention // 2
            pos_idx = torch.arange(max_pos_buf, dtype=torch.long)
            dist = (pos_idx.unsqueeze(0) - pos_idx.unsqueeze(1)).abs()
            lmask = torch.where(dist <= half_w, torch.zeros_like(dist, dtype=torch.float32), torch.full_like(dist, -10000.0, dtype=torch.float32))
            self.register_buffer("local_mask_cached", lmask.unsqueeze(0).unsqueeze(0), persistent=True)
        else:
            self.local_mask_cached = None

        self.tok_attn_gate = nn.Linear(hidden_size, 1)
        self.pool_proj = nn.Linear(hidden_size * 3, hidden_size)
        self.pool_norm = nn.LayerNorm(hidden_size)
        self.pool_act = nn.GELU()
        self.pool_drop = nn.Dropout(dropout)

        self.classifier = nn.Linear(hidden_size, 2)
        self.tactic_head = nn.Linear(hidden_size, num_tactics)
        self.pkg_type_head = nn.Linear(hidden_size, num_pkg_types)
        self.win_emb_proj = nn.Linear(hidden_size, win_emb_dim)
        self.win_emb_norm = nn.LayerNorm(win_emb_dim)

    @classmethod
    def from_preset(cls, preset: str = "beast12", max_position_embeddings: int = 512) -> "PackGuardFusedRoPEModel":
        if preset == "scout6":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=384,
                num_layers=6,
                num_heads=6,
                intermediate_size=768,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.05,
                layer0_identity_norm=False,
            )
        if preset == "beast6":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=768,
                num_layers=6,
                num_heads=12,
                intermediate_size=1152,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        if preset == "judge12":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=768,
                num_layers=12,
                num_heads=12,
                intermediate_size=1152,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                local_rope_theta=10000.0,
                global_attn_every_n_layers=3,
                local_attention=128,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        if preset == "scout4":
            return cls(
                vocab_size=50368,
                embed_rank=128,
                hidden_size=384,
                num_layers=4,
                num_heads=6,
                intermediate_size=768,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                num_tactics=8,
                win_emb_dim=64,
                dropout=0.05,
                layer0_identity_norm=False,
            )
        if preset == "titan28":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=1024,
                num_layers=28,
                num_heads=16,
                intermediate_size=2624,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                local_rope_theta=10000.0,
                global_attn_every_n_layers=3,
                local_attention=128,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        if preset == "titan10_global":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=1024,
                num_layers=10,
                num_heads=16,
                intermediate_size=2624,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                local_rope_theta=160000.0,
                global_attn_every_n_layers=1,
                local_attention=0,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        if preset == "titan16_large":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=1024,
                num_layers=16,
                num_heads=16,
                intermediate_size=2624,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                local_rope_theta=10000.0,
                global_attn_every_n_layers=3,
                local_attention=128,
                num_tactics=8,
                num_pkg_types=12,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        if preset == "beast8":
            return cls(
                vocab_size=50368,
                embed_rank=0,
                hidden_size=768,
                num_layers=8,
                num_heads=12,
                intermediate_size=1152,
                max_position_embeddings=max_position_embeddings,
                rope_theta=160000.0,
                num_tactics=8,
                win_emb_dim=64,
                dropout=0.06,
                layer0_identity_norm=True,
            )
        return cls(
            vocab_size=50368,
            embed_rank=0,
            hidden_size=768,
            num_layers=12,
            num_heads=12,
            intermediate_size=1152,
            max_position_embeddings=max_position_embeddings,
            rope_theta=160000.0,
            num_tactics=8,
            win_emb_dim=64,
            dropout=0.06,
            layer0_identity_norm=True,
        )

    @torch.no_grad()
    def _set_rope_theta(self, rope_theta: float) -> None:
        cos, sin = _build_rope_cache(max(self.max_position_embeddings, 1024), self.head_dim, rope_theta=float(rope_theta))
        self.cos_cached.copy_(cos.to(device=self.cos_cached.device, dtype=torch.float32))
        self.sin_cached.copy_(sin.to(device=self.sin_cached.device, dtype=torch.float32))

    @torch.no_grad()
    def _set_local_rope_theta(self, rope_theta: float) -> None:
        cos, sin = _build_rope_cache(max(self.max_position_embeddings, 1024), self.head_dim, rope_theta=float(rope_theta))
        self.cos_local_cached.copy_(cos.to(device=self.cos_local_cached.device, dtype=torch.float32))
        self.sin_local_cached.copy_(sin.to(device=self.sin_local_cached.device, dtype=torch.float32))

    @torch.no_grad()
    def init_embeddings_from_src(self, src_word_embeddings: torch.Tensor) -> float:
        w = src_word_embeddings.detach().float().cpu()
        v_limit = min(w.shape[0], self.vocab_size)
        if self.tok_embed is not None:
            if w.shape[1] == self.hidden_size:
                self.tok_embed.weight.data[:v_limit].copy_(
                    w[:v_limit].to(device=self.tok_embed.weight.device, dtype=self.tok_embed.weight.dtype)
                )
                return 1.0
            u, s, _ = torch.linalg.svd(w[:v_limit], full_matrices=False)
            k = min(self.hidden_size, s.shape[0])
            energy = float((s[:k] ** 2).sum() / (s ** 2).sum().clamp(min=1e-9))
            emb_k = u[:, :k] * s[:k].unsqueeze(0)
            self.tok_embed.weight.data[:v_limit, :k].copy_(
                emb_k.to(device=self.tok_embed.weight.device, dtype=self.tok_embed.weight.dtype)
            )
            return energy

        assert self.tok_sub_embed is not None and self.tok_proj is not None
        rank = self.tok_sub_embed.embedding_dim
        u, s, vh = torch.linalg.svd(w[:v_limit], full_matrices=False)
        energy = float((s[:rank] ** 2).sum() / (s ** 2).sum().clamp(min=1e-9))
        sqrt_s = torch.sqrt(s[:rank].clamp(min=1e-8))
        sub_e = u[:, :rank] * sqrt_s.unsqueeze(0)
        self.tok_sub_embed.weight.data[:v_limit].copy_(
            sub_e.to(device=self.tok_sub_embed.weight.device, dtype=self.tok_sub_embed.weight.dtype)
        )
        if vh.shape[1] == self.hidden_size:
            proj_w = vh[:rank, :].T * sqrt_s.unsqueeze(0)
        else:
            w_approx = sub_e @ vh[:rank, :]
            _, _, vh2 = torch.linalg.svd(w_approx, full_matrices=False)
            proj_basis = vh2[: self.hidden_size, :]
            proj_w = (proj_basis @ vh[:rank, :].T) * sqrt_s.unsqueeze(0)
        self.tok_proj.weight.data.copy_(proj_w.to(device=self.tok_proj.weight.device, dtype=self.tok_proj.weight.dtype))
        return energy

    @torch.no_grad()
    def init_from_modernbert_pretrained(
        self,
        modernbert_model: nn.Module,
        layer_indices: Optional[Sequence[int]] = None,
    ) -> Dict[str, Any]:
        base = getattr(modernbert_model, "model", modernbert_model)
        hf_cfg = getattr(modernbert_model, "config", None)
        if hf_cfg is not None:
            g_theta = getattr(hf_cfg, "global_rope_theta", None)
            if isinstance(g_theta, (int, float)) and g_theta > 0:
                self._set_rope_theta(float(g_theta))
            l_theta = getattr(hf_cfg, "local_rope_theta", None)
            if isinstance(l_theta, (int, float)) and l_theta > 0:
                self._set_local_rope_theta(float(l_theta))
        emb_weight = modernbert_model.get_input_embeddings().weight
        svd_energy = self.init_embeddings_from_src(emb_weight)

        src_emb_norm = getattr(getattr(base, "embeddings", None), "norm", None)
        if src_emb_norm is not None and hasattr(src_emb_norm, "weight"):
            if src_emb_norm.weight.shape[0] == self.hidden_size:
                self.embed_norm.weight.data.copy_(src_emb_norm.weight.detach())

        src_layers = getattr(base, "layers", None)
        copied_layers: List[int] = []
        mlp_max_err = 0.0

        if src_layers is not None and len(src_layers) >= len(self.layers):
            n_src = len(src_layers)
            if layer_indices is None:
                if n_src == 22 and len(self.layers) == 12:
                    layer_indices = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 21]
                elif n_src == 22 and len(self.layers) == 6:
                    layer_indices = [0, 4, 8, 12, 16, 21]
                elif n_src == 28 and len(self.layers) == 10:
                    layer_indices = [0, 3, 6, 9, 12, 15, 18, 21, 24, 27]
                else:
                    layer_indices = [
                        int(round(i * (n_src - 1) / max(1, len(self.layers) - 1))) for i in range(len(self.layers))
                    ]

            for dst_idx, src_idx in enumerate(layer_indices[: len(self.layers)]):
                s_layer = src_layers[src_idx]
                d_layer: FusedRoPEGeGLUBlock = self.layers[dst_idx]  # type: ignore[assignment]
                s_attn = getattr(s_layer, "attn", None)
                s_mlp = getattr(s_layer, "mlp", None)
                if s_attn is None or s_mlp is None:
                    continue
                wqkv = getattr(s_attn, "Wqkv", None)
                wo = getattr(s_attn, "Wo", None)
                wi = getattr(s_mlp, "Wi", None)
                m_wo = getattr(s_mlp, "Wo", None)
                if wqkv is None or wo is None or wi is None or m_wo is None:
                    continue
                if wqkv.weight.shape != (3 * self.hidden_size, self.hidden_size):
                    continue
                if wi.weight.shape != (2 * d_layer.intermediate_size, self.hidden_size):
                    continue

                d_layer.self_attn.wqkv.weight.data.copy_(wqkv.weight.detach())
                d_layer.self_attn.out_proj.weight.data.copy_(wo.weight.detach())

                rot = getattr(s_attn, "rotary_emb", None)
                theta = getattr(rot, "base", getattr(rot, "theta", None))
                if isinstance(theta, (int, float)) and theta > 0 and dst_idx == 0:
                    self._set_rope_theta(float(theta))

                s_norm1 = getattr(s_layer, "attn_norm", None)
                if isinstance(d_layer.norm1, nn.LayerNorm):
                    if s_norm1 is not None and hasattr(s_norm1, "weight") and s_norm1.weight.shape[0] == self.hidden_size:
                        d_layer.norm1.weight.data.copy_(s_norm1.weight.detach())
                    else:
                        nn.init.ones_(d_layer.norm1.weight)

                s_norm2 = getattr(s_layer, "mlp_norm", None)
                if s_norm2 is not None and hasattr(s_norm2, "weight") and s_norm2.weight.shape[0] == self.hidden_size:
                    d_layer.norm2.weight.data.copy_(s_norm2.weight.detach())

                wi_w = wi.weight.detach().clone()
                m_wo_w = m_wo.weight.detach().clone()
                d_layer.ffn_wo.weight.data.copy_(m_wo_w)

                dev = wi.weight.device
                dt = wi.weight.dtype
                test_x = torch.randn(2, 4, self.hidden_size, device=dev, dtype=dt)
                was_training = s_mlp.training
                s_mlp.eval()
                ref_out = s_mlp(test_x).float().cpu()
                if was_training:
                    s_mlp.train()

                c0, c1 = F.linear(test_x.float().cpu(), wi_w.float().cpu()).chunk(2, dim=-1)
                out_a = F.linear(F.gelu(c0) * c1, m_wo_w.float().cpu())
                out_b = F.linear(F.gelu(c1) * c0, m_wo_w.float().cpu())
                err_a = float((ref_out - out_a).abs().max().item())
                err_b = float((ref_out - out_b).abs().max().item())

                if err_b < err_a:
                    half = d_layer.intermediate_size
                    wi_w = torch.cat([wi_w[half:], wi_w[:half]], dim=0)
                    mlp_max_err = max(mlp_max_err, err_b)
                else:
                    mlp_max_err = max(mlp_max_err, err_a)

                d_layer.ffn_wi.weight.data.copy_(wi_w)
                copied_layers.append(int(src_idx))

        src_final_norm = getattr(base, "final_norm", None)
        if src_final_norm is not None and hasattr(src_final_norm, "weight"):
            if src_final_norm.weight.shape[0] == self.hidden_size:
                self.final_norm.weight.data.copy_(src_final_norm.weight.detach())

        return {
            "svd_energy_captured": round(svd_energy, 5),
            "copied_layer_indices": copied_layers,
            "mlp_parity_max_abs_err": round(mlp_max_err, 7),
        }

    def encode_pooled(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
        input_ids = input_ids[:, : self.max_position_embeddings]
        attention_mask = attention_mask[:, : self.max_position_embeddings]
        seq_len = input_ids.shape[1]
        safe_ids = input_ids.clamp(0, self.vocab_size - 1)

        if self.tok_embed is not None:
            x = self.tok_embed(safe_ids)
        else:
            assert self.tok_sub_embed is not None and self.tok_proj is not None
            x = self.tok_proj(self.tok_sub_embed(safe_ids))
        x = self.embed_drop(self.embed_norm(x))

        cos = self.cos_cached[:, :, :seq_len, :].to(dtype=x.dtype)
        sin = self.sin_cached[:, :, :seq_len, :].to(dtype=x.dtype)
        use_local = self.local_attention > 0 and self.global_attn_every_n_layers > 1 and self.local_mask_cached is not None
        if use_local:
            cos_l = self.cos_local_cached[:, :, :seq_len, :].to(dtype=x.dtype)
            sin_l = self.sin_local_cached[:, :, :seq_len, :].to(dtype=x.dtype)
            local_bias = self.local_mask_cached[:, :, :seq_len, :seq_len].to(dtype=x.dtype)
        for li, layer in enumerate(self.layers):
            if use_local and (li % self.global_attn_every_n_layers != 0):
                x = layer(x, cos=cos_l, sin=sin_l, attention_mask=attention_mask, local_attn_bias=local_bias)
            else:
                x = layer(x, cos=cos, sin=sin, attention_mask=attention_mask)

        x = self.final_norm(x)

        cls_repr = x[:, 0, :]
        mask_f = attention_mask.unsqueeze(-1).float()
        mean_repr = ((x.float() * mask_f).sum(dim=1) / mask_f.sum(dim=1).clamp(min=1.0)).to(dtype=x.dtype)

        gate_scores = self.tok_attn_gate(x).squeeze(-1)
        gate_scores = gate_scores + (1.0 - attention_mask.to(dtype=gate_scores.dtype)) * -10000.0
        attn_weights = F.softmax(gate_scores, dim=-1).unsqueeze(-1)
        attn_repr = (x.float() * attn_weights.float()).sum(dim=1).to(dtype=x.dtype)

        combined = torch.cat([cls_repr, mean_repr, attn_repr], dim=-1)
        return self.pool_drop(self.pool_act(self.pool_norm(self.pool_proj(combined))))

    def forward_with_aux(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
        pooled = self.encode_pooled(input_ids, attention_mask)
        bin_logits = self.classifier(pooled)
        tac_logits = self.tactic_head(pooled)
        pkg_type_logits = self.pkg_type_head(pooled)
        win_emb = F.normalize(self.win_emb_norm(self.win_emb_proj(pooled)).float(), p=2, dim=-1)
        return bin_logits, tac_logits, pkg_type_logits, win_emb

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor):
        bin_logits, tac_logits, pkg_type_logits, win_emb = self.forward_with_aux(input_ids, attention_mask)
        if self.export_mode == "quad":
            return bin_logits, tac_logits, pkg_type_logits, win_emb
        if self.export_mode == "triple_scout":
            return bin_logits, tac_logits, pkg_type_logits
        if self.export_mode == "triple":
            return bin_logits, tac_logits, win_emb
        return bin_logits, tac_logits


class NeedleAttentionMIL(nn.Module):
    """
    Pure-neural Ilse gated attention + needle-preserving order-statistic MIL bag aggregator.
    Takes ragged/padded window vectors `[B, W, 80]`, boolean mask `[B, W]`, and `[B, 8]` needle stats.
    """

    def __init__(
        self,
        win_feat_dim: int = MIL_WIN_BASE_DIM,
        attn_hidden: int = 32,
        ctx_dim: int = 48,
        stat_dim: int = NEEDLE_STAT_DIM,
        mlp_hidden: int = 32,
        residual_scale: float = 0.65,
    ):
        super().__init__()
        self.ctx_proj = nn.Linear(win_feat_dim, ctx_dim)
        self.attn_V = nn.Linear(win_feat_dim, attn_hidden)
        self.attn_U = nn.Linear(win_feat_dim, attn_hidden)
        self.attn_w = nn.Linear(attn_hidden, 1)
        self.fc1 = nn.Linear(ctx_dim + stat_dim, mlp_hidden)
        self.fc2 = nn.Linear(mlp_hidden, 1)
        self.register_buffer("top1_skip", torch.tensor(1.0, dtype=torch.float32))
        self.residual_scale = float(residual_scale)

    def forward(
        self,
        win_feats_norm: torch.Tensor,
        win_mask: torch.Tensor,
        needle_stats_norm: torch.Tensor,
        raw_top1: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        # Gated attention pooling over valid windows `[B, W, D]`
        h_ctx = torch.tanh(self.ctx_proj(win_feats_norm))
        g_v = torch.tanh(self.attn_V(win_feats_norm))
        g_u = torch.sigmoid(self.attn_U(win_feats_norm))
        attn_scores = self.attn_w(g_v * g_u).squeeze(-1)  # [B, W]
        attn_scores = attn_scores.masked_fill(~win_mask, -10000.0)
        attn_weights = F.softmax(attn_scores, dim=-1).unsqueeze(-1)  # [B, W, 1]
        bag_ctx = torch.sum(attn_weights * h_ctx, dim=1)  # [B, ctx_dim]

        joint = torch.cat([bag_ctx, needle_stats_norm], dim=-1)
        h = F.gelu(self.fc1(joint), approximate="tanh")
        skip_w = torch.clamp(self.top1_skip, min=0.85)
        anchor = raw_top1 if raw_top1 is not None else needle_stats_norm[:, 0]
        return skip_w * anchor + self.residual_scale * torch.tanh(self.fc2(h).squeeze(-1))

    @torch.no_grad()
    def export_numpy_dict(
        self,
        win_mean: Any,
        win_scale: Any,
        stat_mean: Any,
        stat_scale: Any,
        enabled: bool = True,
        logit_bias: float = 0.0,
        logit_temperature: float = 1.0,
    ) -> Dict[str, Any]:
        return {
            "enabled": bool(enabled),
            "type": "needle_attention_mil_v7_1",
            "raw_top1_anchor": True,
            "residual_scale": float(self.residual_scale),
            "win_feat_dim": int(self.ctx_proj.in_features),
            "stat_dim": int(len(stat_mean)),
            "logit_bias": float(logit_bias),
            "logit_temperature": float(logit_temperature),
            "top1_skip": float(torch.clamp(self.top1_skip, min=0.85).item()),
            "win_mean": [float(v) for v in win_mean],
            "win_scale": [float(v) for v in win_scale],
            "stat_mean": [float(v) for v in stat_mean],
            "stat_scale": [float(v) for v in stat_scale],
            "ctx_w": self.ctx_proj.weight.detach().float().cpu().tolist(),
            "ctx_b": self.ctx_proj.bias.detach().float().cpu().tolist(),
            "attn_v_w": self.attn_V.weight.detach().float().cpu().tolist(),
            "attn_v_b": self.attn_V.bias.detach().float().cpu().tolist(),
            "attn_u_w": self.attn_U.weight.detach().float().cpu().tolist(),
            "attn_u_b": self.attn_U.bias.detach().float().cpu().tolist(),
            "attn_w_w": self.attn_w.weight.detach().float().cpu().tolist(),
            "attn_w_b": self.attn_w.bias.detach().float().cpu().tolist(),
            "fc1_w": self.fc1.weight.detach().float().cpu().tolist(),
            "fc1_b": self.fc1.bias.detach().float().cpu().tolist(),
            "fc2_w": self.fc2.weight.detach().float().cpu().tolist(),
            "fc2_b": self.fc2.bias.detach().float().cpu().tolist(),
        }


def get_student_lora_target_modules(has_tok_proj: bool = False) -> List[str]:
    mods = ["wqkv", "out_proj", "ffn_wi", "ffn_wo", "pool_proj"]
    if has_tok_proj:
        mods.append("tok_proj")
    return mods


def get_teacher_lora_target_modules(model: nn.Module) -> List[str]:
    preferred = ["Wqkv", "Wo", "Wi", "q_proj", "k_proj", "v_proj", "out_proj", "dense"]
    found = set()
    for name, module in model.named_modules():
        if isinstance(module, nn.Linear):
            leaf = name.rsplit(".", 1)[-1]
            if leaf in preferred and "classifier" not in name:
                found.add(leaf)
    if not found:
        raise RuntimeError("Could not find any Linear projection modules for LoRA in Teacher model.")
    return sorted(found)


def count_parameters(model: nn.Module) -> Tuple[int, int]:
    total = sum(p.numel() for p in model.parameters())
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    return total, trainable


def init_from_modernbert_base(
    model: PackGuardFusedRoPEModel,
    hf_model_name: str = "answerdotai/ModernBERT-base",
) -> Dict[str, Any]:
    """Initializes `scout6`, `beast6`, or `judge12` cleanly from pretrained `ModernBERT-base`."""
    from transformers import AutoModel

    src = AutoModel.from_pretrained(hf_model_name)
    src.eval()
    stats = model.init_from_modernbert_pretrained(src)
    del src
    return stats
