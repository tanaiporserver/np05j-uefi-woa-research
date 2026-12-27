/*
 * vpu_xlat_av1.h — Freestanding ARM64-safe AV1 OBU Bitstream Synthesizer
 * Included by vpu_c2_xlat.c inside qcdxkm8480.sys (Windows EL1, SM8750 Iris VPU35).
 *
 * Converts stateless DXVA_PicParams_AV1 (0x390 = 912 B) + DXVA_Tile_AV1[] (16 B) +
 * raw tile payload buffer into a spec-compliant stateful AV1 OBU temporal unit:
 *   OBU_TEMPORAL_DELIMITER (0x12, 0x00)
 *   [OBU_SEQUENCE_HEADER   (0x0A)]  (when emitSeqHdr || frame_type == KEY_FRAME)
 *   OBU_FRAME_HEADER       (0x1A)   (full AV1 v1.0.0 Section 5.9 uncompressed_header)
 *   OBU_TILE_GROUP         (0x22)   (raster-ordered tiles with 4-byte LE tile_size_minus_1)
 *
 * Freestanding constraints:
 *   - Uses ONLY u8, u16, u32, u64, s8, s16, s32, xmemset, xmemcpy
 *   - ZERO FP/SIMD, ZERO static writable globals, ZERO libc calls
 *   - Stack frame per function strictly <= 1024 B
 *   - Virtual 8-slot DPB remapping synchronizes stateless DXVA RefFrameMapTextureIndex[8]
 *     with stateful AV1 decoder slots (vpu35_4v.mbn / dav1d) without lookahead.
 */
#ifndef VPU_XLAT_AV1_H
#define VPU_XLAT_AV1_H

#ifndef XLAT_S16_TYPEDEF
#define XLAT_S16_TYPEDEF
typedef int16_t s16;
#endif

/* Per-session stateful AV1 reference tracker (stored in heap-allocated XLAT_SESSION) */
typedef struct {
    u8  refTex[8];          /* DXVA texture index currently held in virtual AV1 slot 0..7 (0xFF=empty) */
    u8  refAge[8];          /* LRU age since last refresh (0=newest, 255=oldest) */
    u8  refOh[8];           /* order_hint of each virtual slot (for skip_mode_allowed) */
    u8  inited;             /* 0 until initialized on first frame */
    u8  refHiddenMask;      /* v187_v14 AV1-2: bit k=1 if slot k holds a hidden (show_frame=0) AltRef */
    u8  refKeyMask;         /* v187_v14 AV1-2: bit k=1 if slot k holds a KEY_FRAME anchor */
    u8  refGoldMask;        /* v187_v24 AV1-2d: bit k=1 if slot k was ever GOLDEN_FRAME */
    u32 av1RefMisses;       /* telemetry: count of inter-frame DXVA ref slots not found in refTex[0..7] */
    s32 gmParams[8][7][6];  /* SavedGmParams[slot][ref 0..6][0..5] for global_motion_params() */
    u32 lastDiag[9];        /* v187_v28: compact DXVA_PicParams_AV1 diag for WPP AV1_H1/H2/H3 */
    u16 leafDropCnt;        /* v187_v29: shown leaf B-frames absent from next dxvaMap (SVT-AV1 rf=0) */
    u16 leafKeepCnt;        /* v187_v29: shown leaf B-frames kept in next dxvaMap (libaom rf!=0) */
    u8  prevLeafTex;        /* texture index of previous shown leaf B-frame candidate */
    u8  prevLeafValid;      /* 1 if prevLeafTex pending check against next frame's dxvaMap */
    u8  prevLeafPad[2];
} AV1_XLAT_STATE;

/* Lightweight caller-buffer AV1 MSB-first bitstream writer (no large stack arrays) */
typedef struct {
    u8 *buf;
    u32 maxBytes;
    u32 bitPos;
    u32 overflow;
} AV1_BS_WR;

/* Unaligned-safe little-endian readers for packed DXVA_PicParams_AV1 (912 B) / DXVA_Tile_AV1 (16 B) */
static inline u16 av1_rd16(const u8 *p) {
    return (u16)((u32)p[0] | ((u32)p[1] << 8));
}

static inline s16 av1_rds16(const u8 *p) {
    return (s16)av1_rd16(p);
}

static inline u32 av1_rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline s32 av1_rds32(const u8 *p) {
    return (s32)av1_rd32(p);
}

static inline void av1_wr32_le(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFFU);
    p[1] = (u8)((v >> 8) & 0xFFU);
    p[2] = (u8)((v >> 16) & 0xFFU);
    p[3] = (u8)((v >> 24) & 0xFFU);
}

/* Iris35 AV1 per-COMV buffer size formula (2 * ALIGN256(max(64x64*512, 128x128*2816))) */
static u32 XlatAv1CalcPerComv(u32 w, u32 h) {
    u32 a = ((w + 63U) >> 6) * ((h + 63U) >> 6) * 512U;
    u32 b = ((w + 127U) >> 7) * ((h + 127U) >> 7) * 2816U;
    u32 m = (a > b) ? a : b;
    return 2U * ((m + 255U) & ~255U);
}

static void av1_bs_init(AV1_BS_WR *w, u8 *buf, u32 maxBytes) {
    w->buf = buf;
    w->maxBytes = maxBytes;
    w->bitPos = 0U;
    w->overflow = 0U;
}

static void av1_put_bits(AV1_BS_WR *w, u32 val, u32 nbits) {
    if (nbits == 0U || w->overflow) return;
    for (u32 i = 0U; i < nbits; i++) {
        u32 byteIdx = w->bitPos >> 3;
        u32 bitIdx  = 7U - (w->bitPos & 7U);
        if (byteIdx >= w->maxBytes) {
            w->overflow = 1U;
            return;
        }
        if ((w->bitPos & 7U) == 0U) w->buf[byteIdx] = 0U;
        if ((val >> (nbits - 1U - i)) & 1U) {
            w->buf[byteIdx] |= (u8)(1U << bitIdx);
        }
        w->bitPos++;
    }
}

static void av1_put_su(AV1_BS_WR *w, s32 val, u32 nbits) {
    u32 mask = (nbits >= 32U) ? 0xFFFFFFFFU : ((1U << nbits) - 1U);
    av1_put_bits(w, ((u32)val) & mask, nbits);
}

static u32 av1_floor_log2(u32 x) {
    u32 s = 0U;
    while (x > 1U) {
        x >>= 1;
        s++;
    }
    return s;
}

/* AV1 Section 4.10.7 non-symmetric unsigned integer ns(n) */
static void av1_put_ns(AV1_BS_WR *w, u32 v, u32 n) {
    if (n <= 1U) return;
    u32 width = av1_floor_log2(n) + 1U;
    u32 m = (1U << width) - n;
    if (v < m) {
        av1_put_bits(w, v, width - 1U);
    } else {
        av1_put_bits(w, v + m, width);
    }
}

/* AV1 Section 5.3.4 trailing_bits(): trailing_one_bit followed by zero-pad to byte boundary */
static void av1_put_trailing_bits(AV1_BS_WR *w) {
    av1_put_bits(w, 1U, 1U);
    u32 rem = (8U - (w->bitPos & 7U)) & 7U;
    if (rem) av1_put_bits(w, 0U, rem);
}

static u32 av1_leb128_size(u32 v) {
    u32 n = 1U;
    while (v >= 0x80U) {
        v >>= 7;
        n++;
    }
    return n;
}

static u32 av1_put_leb128(u8 *dst, u32 maxDst, u32 v) {
    u32 n = 0U;
    for (;;) {
        if (n >= maxDst) return 0U;
        u8 b = (u8)(v & 0x7FU);
        v >>= 7;
        if (v != 0U) b |= 0x80U;
        dst[n++] = b;
        if (v == 0U) break;
    }
    return n;
}

/* Finalize an OBU whose payload was written starting at outBuf + 5 (1B header + 4B LEB128 reserve) */
static u32 av1_finalize_obu_inplace(u8 *outBuf, u32 maxOut, u8 obuHdr, const AV1_BS_WR *w) {
    if (w->overflow) return 0U;
    u32 payloadLen = (w->bitPos + 7U) >> 3;
    u32 lebLen = av1_leb128_size(payloadLen);
    u32 total = 1U + lebLen + payloadLen;
    if (total > maxOut || lebLen > 4U) return 0U;

    outBuf[0] = obuHdr;
    av1_put_leb128(outBuf + 1U, lebLen, payloadLen);
    if (lebLen < 4U) {
        u8 *dst = outBuf + 1U + lebLen;
        const u8 *src = outBuf + 5U;
        for (u32 i = 0U; i < payloadLen; i++) dst[i] = src[i];
    }
    return total;
}

/* AV1 Section 5.9.15 tile_log2(blkSize, target) */
static u32 av1_tile_log2(u32 blkSize, u32 target) {
    u32 k = 0U;
    while ((blkSize << k) < target) k++;
    return k;
}

/* AV1 Section 5.9.3 get_relative_dist(a, b) */
static s32 av1_rel_dist(u32 a, u32 b, u32 ohBits) {
    if (ohBits == 0U) return 0;
    s32 diff = (s32)a - (s32)b;
    s32 m = (s32)(1U << (ohBits - 1U));
    return (diff & (m - 1)) - (diff & m);
}

/* AV1 Section 5.9.13 delta_q(): 0 if delta==0, else 1 + su(7) */
static void av1_put_delta_q(AV1_BS_WR *w, s32 delta) {
    if (delta == 0) {
        av1_put_bits(w, 0U, 1U);
    } else {
        av1_put_bits(w, 1U, 1U);
        av1_put_su(w, delta, 7U);
    }
}

/* Inverse of AV1 Section 5.9.29 inverse_recenter(r, v) */
static u32 av1_recenter_to_sym(u32 r, u32 v) {
    if (v > (r << 1)) return v;
    if (v >= r) return (v - r) << 1;
    return ((r - v) << 1) - 1U;
}

/* Inverse of AV1 Section 5.9.28 decode_subexp(numSyms) with k = 3 (v187_v14 AV1-1 fix!) */
static void av1_put_subexp(AV1_BS_WR *w, u32 x, u32 numSyms) {
    u32 i = 0U;
    u32 mk = 0U;
    for (;;) {
        u32 b2 = i ? (3U + i - 1U) : 3U;
        u32 a = 1U << b2;
        if (numSyms <= mk + 3U * a) {
            av1_put_ns(w, x - mk, numSyms - mk);
            return;
        }
        if (x < mk + a) {
            av1_put_bits(w, 0U, 1U);
            av1_put_bits(w, x - mk, b2);
            return;
        }
        av1_put_bits(w, 1U, 1U);
        i++;
        mk += a;
    }
}

/* Inverse of AV1 Section 5.9.26-5.9.27 decode_signed_subexp_with_ref */
static void av1_put_signed_subexp_ref(AV1_BS_WR *w, s32 val, s32 low, s32 high, s32 ref) {
    if (val < low) val = low;
    if (val >= high) val = high - 1;
    if (ref < low) ref = low;
    if (ref >= high) ref = high - 1;

    u32 mx = (u32)(high - low);
    u32 v  = (u32)(val - low);
    u32 r  = (u32)(ref - low);
    u32 sym;
    if ((r << 1) <= mx) {
        sym = av1_recenter_to_sym(r, v);
    } else {
        sym = av1_recenter_to_sym(mx - 1U - r, mx - 1U - v);
    }
    av1_put_subexp(w, sym, mx);
}

/* Inverse of AV1 Section 5.9.25 read_global_param() */
static void av1_put_global_param(AV1_BS_WR *w, u32 wmtype, u32 idx, s32 val, s32 prevVal, u32 highPrecMv) {
    u32 absBits, precBits;
    if (idx >= 2U) {
        absBits = 12U;
        precBits = 15U;
    } else if (wmtype == 1U) { /* TRANSLATION */
        absBits = highPrecMv ? 9U : 8U;
        precBits = highPrecMv ? 3U : 2U;
    } else { /* ROTZOOM / AFFINE translation terms */
        absBits = 12U;
        precBits = 6U;
    }

    u32 precDiff = 16U - precBits;
    s32 sub = (idx == 2U || idx == 5U) ? (s32)(1U << precBits) : 0;
    s32 mx = (s32)(1U << absBits);

    /* Arithmetic shift right matching AV1 spec (prev >> precDiff) */
    s32 r = (prevVal >> precDiff) - sub;
    s32 t = (val >> precDiff) - sub;
    av1_put_signed_subexp_ref(w, t, -mx, mx + 1, r);
}

static void av1_set_identity_gm(s32 gm[7][6]) {
    for (u32 r = 0U; r < 7U; r++) {
        gm[r][0] = 0;
        gm[r][1] = 0;
        gm[r][2] = 1 << 16;
        gm[r][3] = 0;
        gm[r][4] = 0;
        gm[r][5] = 1 << 16;
    }
}

static void XlatAv1ResetState(AV1_XLAT_STATE *st) {
    if (!st) return;
    for (u32 k = 0U; k < 8U; k++) {
        st->refTex[k] = 0xFFU;
        st->refAge[k] = 255U;
        st->refOh[k]  = 0U;
        av1_set_identity_gm(st->gmParams[k]);
    }
    st->refHiddenMask = 0U;
    st->refKeyMask    = 0U;
    st->refGoldMask   = 0U;
    for (u32 i = 0U; i < 9U; i++) st->lastDiag[i] = 0U;
    if (!st->inited) {
        st->leafDropCnt = 0U;
        st->leafKeepCnt = 0U;
    }
    st->prevLeafTex   = 0xFFU;
    st->prevLeafValid = 0U;
    st->inited        = 1U;
}

/* FNV-1a hash of all DXVA_PicParams_AV1 fields emitted by XlatSynthAv1SeqHdrObu (v187_v14 AV1-3a) */
static u32 XlatHashAv1SeqHdr(const u8 *pp, u32 enableFilmGrain) {
    if (!pp) return 0U;
    u32 w0     = av1_rd32(pp + 0x000);
    u32 h0     = av1_rd32(pp + 0x004);
    u32 maxW   = av1_rd32(pp + 0x008);
    u32 maxH   = av1_rd32(pp + 0x00C);
    if (maxW == 0U) maxW = w0;
    if (maxH == 0U) maxH = h0;
    u32 bd     = pp[0x012] ? (u32)pp[0x012] : 8U;
    u32 prof   = (u32)pp[0x013] & 7U;
    u32 cFlags = av1_rd32(pp + 0x118) & 0x02008E6FU;
    u32 fFlags = (u32)pp[0x11C] & 0x70U;
    u32 ohBits = (u32)pp[0x11F];
    u32 fgPres = enableFilmGrain ? ((av1_rd32(pp + 0x118) >> 11) & 1U) : 0U;
    u32 vals[8] = { maxW, maxH, bd, prof, cFlags, fFlags, ohBits, fgPres };
    u32 h = 2166136261U;
    for (u32 i = 0U; i < 8U; i++) {
        h ^= vals[i];
        h *= 16777619U;
    }
    return h;
}

static u8 XlatAv1FindVirtualSlot(const AV1_XLAT_STATE *st, u8 texIdx) {
    if (!st || texIdx == 0xFFU) return 0xFFU;
    for (u32 k = 0U; k < 8U; k++) {
        if (st->refTex[k] == texIdx) return (u8)k;
    }
    return 0xFFU;
}

/*
 * Synthesize AV1 OBU_SEQUENCE_HEADER (0x0A + LEB128 + payload + trailing_bits)
 * from DXVA_PicParams_AV1 (0x390 B).
 *
 * Key design choices so Sequence Header stays 100% consistent across all frames in a GOP:
 *   - seq_level_idx[0] = 17 (Level 6.1), seq_tier[0] = 0
 *   - frame_width_bits_minus_1 = 15, frame_height_bits_minus_1 = 15
 *   - enable_warped_motion = 1 (DXVA coding.warped_motion is frame-level & 0 on KEY frames)
 *   - enable_superres = 1      (DXVA coding.superres is frame-level & 0 on non-superres frames)
 *   - seq_choose_screen_content_tools = 1, seq_choose_integer_mv = 1 (allows per-frame toggle)
 *   - separate_uv_delta_q = !mono_chrome (allows any frame to have u_dc != v_dc || u_ac != v_ac)
 *   - film_grain_params_present = enableFilmGrain ? ((cFlags >> 11) & 1) : 0
 */
static u32 XlatSynthAv1SeqHdrObu(const u8 *pp, u32 enableFilmGrain, u8 *outBuf, u32 maxOut) {
    if (!pp || !outBuf || maxOut < 8U) return 0U;

    u32 w0     = av1_rd32(pp + 0x000);
    u32 h0     = av1_rd32(pp + 0x004);
    u32 maxW   = av1_rd32(pp + 0x008);
    u32 maxH   = av1_rd32(pp + 0x00C);
    if (maxW == 0U) maxW = w0;
    if (maxH == 0U) maxH = h0;
    if (maxW == 0U || maxH == 0U) return 0U;

    u32 bd     = pp[0x012] ? (u32)pp[0x012] : 8U;
    u32 prof   = (u32)pp[0x013] & 7U;
    u32 cFlags = av1_rd32(pp + 0x118);
    u32 fFlags = (u32)pp[0x11C];
    u32 ohBits = (u32)pp[0x11F];
    u32 enOh   = ohBits ? 1U : 0U;
    u32 mono   = (prof == 1U) ? 0U : ((fFlags >> 6) & 1U);
    u32 subX   = (fFlags >> 4) & 1U;
    u32 subY   = (fFlags >> 5) & 1U;
    u32 fgPres = enableFilmGrain ? ((cFlags >> 11) & 1U) : 0U;

    AV1_BS_WR w;
    av1_bs_init(&w, outBuf + 5U, maxOut - 5U);

    av1_put_bits(&w, prof, 3U);                  /* seq_profile */
    av1_put_bits(&w, 0U, 1U);                    /* still_picture */
    av1_put_bits(&w, 0U, 1U);                    /* reduced_still_picture_header */
    av1_put_bits(&w, 0U, 1U);                    /* timing_info_present_flag */
    av1_put_bits(&w, 0U, 1U);                    /* initial_display_delay_present_flag */
    av1_put_bits(&w, 0U, 5U);                    /* operating_points_cnt_minus_1 */
    av1_put_bits(&w, 0U, 12U);                   /* operating_point_idc[0] */
    av1_put_bits(&w, 17U, 5U);                   /* seq_level_idx[0] = 6.1 */
    av1_put_bits(&w, 0U, 1U);                    /* seq_tier[0] */
    av1_put_bits(&w, 15U, 4U);                   /* frame_width_bits_minus_1 */
    av1_put_bits(&w, 15U, 4U);                   /* frame_height_bits_minus_1 */
    av1_put_bits(&w, (maxW - 1U) & 0xFFFFU, 16U);/* max_frame_width_minus_1 */
    av1_put_bits(&w, (maxH - 1U) & 0xFFFFU, 16U);/* max_frame_height_minus_1 */
    av1_put_bits(&w, 0U, 1U);                    /* frame_id_numbers_present_flag */
    av1_put_bits(&w, (cFlags >> 0) & 1U, 1U);    /* use_128x128_superblock */
    av1_put_bits(&w, (cFlags >> 15) & 1U, 1U);   /* enable_filter_intra */
    av1_put_bits(&w, (cFlags >> 1) & 1U, 1U);    /* enable_intra_edge_filter */
    av1_put_bits(&w, (cFlags >> 2) & 1U, 1U);    /* enable_interintra_compound */
    av1_put_bits(&w, (cFlags >> 3) & 1U, 1U);    /* enable_masked_compound */
    av1_put_bits(&w, 1U, 1U);                    /* enable_warped_motion (always 1; frame-level bit gates it) */
    av1_put_bits(&w, (cFlags >> 5) & 1U, 1U);    /* enable_dual_filter */
    av1_put_bits(&w, enOh, 1U);                  /* enable_order_hint */
    if (enOh) {
        av1_put_bits(&w, (cFlags >> 6) & 1U, 1U);  /* enable_jnt_comp */
        av1_put_bits(&w, (cFlags >> 25) & 1U, 1U); /* enable_ref_frame_mvs */
    }
    av1_put_bits(&w, 1U, 1U);                    /* seq_choose_screen_content_tools = 1 */
    av1_put_bits(&w, 1U, 1U);                    /* seq_choose_integer_mv = 1 */
    if (enOh) {
        av1_put_bits(&w, (ohBits - 1U) & 7U, 3U);/* order_hint_bits_minus_1 */
    }
    av1_put_bits(&w, 1U, 1U);                    /* enable_superres (always 1; frame-level bit gates it) */
    av1_put_bits(&w, (cFlags >> 9) & 1U, 1U);    /* enable_cdef */
    av1_put_bits(&w, (cFlags >> 10) & 1U, 1U);   /* enable_restoration */

    /* color_config() (AV1 Section 5.5.2) */
    u32 highBd = (bd >= 10U) ? 1U : 0U;
    av1_put_bits(&w, highBd, 1U);
    if (prof == 2U && highBd) {
        av1_put_bits(&w, (bd == 12U) ? 1U : 0U, 1U); /* twelve_bit */
    }
    if (prof != 1U) {
        av1_put_bits(&w, mono, 1U);              /* mono_chrome */
    }
    av1_put_bits(&w, 0U, 1U);                    /* color_description_present_flag */
    av1_put_bits(&w, 0U, 1U);                    /* color_range */
    if (!mono) {
        u32 effSubX, effSubY;
        if (prof == 0U) {
            effSubX = 1U; effSubY = 1U;
        } else if (prof == 1U) {
            effSubX = 0U; effSubY = 0U;
        } else {
            if (bd == 12U) {
                effSubX = subX;
                av1_put_bits(&w, effSubX, 1U);
                if (effSubX) {
                    effSubY = subY;
                    av1_put_bits(&w, effSubY, 1U);
                } else {
                    effSubY = 0U;
                }
            } else {
                effSubX = 1U; effSubY = 0U;
            }
        }
        if (effSubX && effSubY) {
            av1_put_bits(&w, 0U, 2U);            /* chroma_sample_position = CSP_UNKNOWN */
        }
        av1_put_bits(&w, 1U, 1U);                /* separate_uv_delta_q = 1 (unconditional when !mono) */
    }
    av1_put_bits(&w, fgPres, 1U);                /* film_grain_params_present */
    av1_put_trailing_bits(&w);

    return av1_finalize_obu_inplace(outBuf, maxOut, 0x0AU, &w);
}

/* Helper: emit AV1 Section 5.9.15 tile_info() and output TileColsLog2 / TileRowsLog2 */
static __attribute__((noinline)) void av1_emit_tile_info(AV1_BS_WR *w, const u8 *pp, u32 codedW, u32 height,
                               u32 use128, u32 *outColsLog2, u32 *outRowsLog2) {
    u32 miCols = 2U * ((codedW + 7U) >> 3);
    u32 miRows = 2U * ((height + 7U) >> 3);
    u32 sbCols = use128 ? ((miCols + 31U) >> 5) : ((miCols + 15U) >> 4);
    u32 sbRows = use128 ? ((miRows + 31U) >> 5) : ((miRows + 15U) >> 4);
    if (sbCols == 0U) sbCols = 1U;
    if (sbRows == 0U) sbRows = 1U;

    u32 sbShift = use128 ? 7U : 6U;
    u32 maxTileWidthSb = 4096U >> sbShift;
    u32 maxTileAreaSb  = (4096U * 2304U) >> (2U * sbShift);

    u32 minLog2TileCols = av1_tile_log2(maxTileWidthSb, sbCols);
    u32 maxLog2TileCols = av1_tile_log2(1U, (sbCols < 64U) ? sbCols : 64U);
    u32 maxLog2TileRows = av1_tile_log2(1U, (sbRows < 64U) ? sbRows : 64U);
    u32 minLog2Tiles    = av1_tile_log2(maxTileAreaSb, sbRows * sbCols);
    if (minLog2TileCols > minLog2Tiles) minLog2Tiles = minLog2TileCols;

    u32 tileCols = pp[0x014];
    u32 tileRows = pp[0x015];
    if (tileCols == 0U) tileCols = 1U;
    if (tileRows == 0U) tileRows = 1U;
    if (tileCols > 64U) tileCols = 64U;
    if (tileRows > 64U) tileRows = 64U;

    /* Check if DXVA widths[]/heights[] match AV1 uniform tile spacing */
    u32 uColsLog2 = 0U, uRowsLog2 = 0U;
    u32 matchCols = 0U, matchRows = 0U;
    u16 w0 = av1_rd16(pp + 0x018);
    u16 h0 = av1_rd16(pp + 0x098);

    for (u32 cl = minLog2TileCols; cl <= maxLog2TileCols; cl++) {
        u32 tw = (sbCols + (1U << cl) - 1U) >> cl;
        u32 cnt = 0U, ok = 1U;
        for (u32 sb = 0U; sb < sbCols; sb += tw) {
            u32 expW = (sb + tw <= sbCols) ? tw : (sbCols - sb);
            if (cnt >= tileCols || (w0 != 0U && av1_rd16(pp + 0x018 + cnt * 2U) != expW)) {
                ok = 0U;
                break;
            }
            cnt++;
        }
        if (ok && cnt == tileCols) {
            uColsLog2 = cl;
            matchCols = 1U;
            break;
        }
    }

    u32 minLog2TileRows = (minLog2Tiles > uColsLog2) ? (minLog2Tiles - uColsLog2) : 0U;
    if (matchCols) {
        for (u32 rl = minLog2TileRows; rl <= maxLog2TileRows; rl++) {
            u32 th = (sbRows + (1U << rl) - 1U) >> rl;
            u32 cnt = 0U, ok = 1U;
            for (u32 sb = 0U; sb < sbRows; sb += th) {
                u32 expH = (sb + th <= sbRows) ? th : (sbRows - sb);
                if (cnt >= tileRows || (h0 != 0U && av1_rd16(pp + 0x098 + cnt * 2U) != expH)) {
                    ok = 0U;
                    break;
                }
                cnt++;
            }
            if (ok && cnt == tileRows) {
                uRowsLog2 = rl;
                matchRows = 1U;
                break;
            }
        }
    }

    u32 colsLog2, rowsLog2;
    if (matchCols && matchRows) {
        av1_put_bits(w, 1U, 1U); /* uniform_tile_spacing_flag = 1 */
        for (u32 c = minLog2TileCols; c < uColsLog2; c++) av1_put_bits(w, 1U, 1U);
        if (uColsLog2 < maxLog2TileCols) av1_put_bits(w, 0U, 1U);
        for (u32 r = minLog2TileRows; r < uRowsLog2; r++) av1_put_bits(w, 1U, 1U);
        if (uRowsLog2 < maxLog2TileRows) av1_put_bits(w, 0U, 1U);
        colsLog2 = uColsLog2;
        rowsLog2 = uRowsLog2;
    } else {
        av1_put_bits(w, 0U, 1U); /* uniform_tile_spacing_flag = 0 */
        u32 widestTileSb = 1U;
        u32 startSb = 0U;
        u32 actualCols = 0U;
        for (u32 c = 0U; c < tileCols && startSb < sbCols; c++) {
            u32 rem = sbCols - startSb;
            u32 maxW = (rem < maxTileWidthSb) ? rem : maxTileWidthSb;
            u32 wSb = (u32)av1_rd16(pp + 0x018 + c * 2U);
            if (wSb < 1U) wSb = 1U;
            if (wSb > maxW) wSb = maxW;
            if (c + 1U == tileCols) wSb = (rem <= maxW) ? rem : maxW;
            av1_put_ns(w, wSb - 1U, maxW);
            if (wSb > widestTileSb) widestTileSb = wSb;
            startSb += wSb;
            actualCols++;
        }
        u32 nuMaxArea = (minLog2Tiles > 0U) ? ((sbRows * sbCols) >> (minLog2Tiles + 1U)) : (sbRows * sbCols);
        u32 maxTileHeightSb = nuMaxArea / widestTileSb;
        if (maxTileHeightSb < 1U) maxTileHeightSb = 1U;

        startSb = 0U;
        u32 actualRows = 0U;
        for (u32 r = 0U; r < tileRows && startSb < sbRows; r++) {
            u32 rem = sbRows - startSb;
            u32 maxH = (rem < maxTileHeightSb) ? rem : maxTileHeightSb;
            u32 hSb = (u32)av1_rd16(pp + 0x098 + r * 2U);
            if (hSb < 1U) hSb = 1U;
            if (hSb > maxH) hSb = maxH;
            if (r + 1U == tileRows) hSb = (rem <= maxH) ? rem : maxH;
            av1_put_ns(w, hSb - 1U, maxH);
            startSb += hSb;
            actualRows++;
        }
        colsLog2 = av1_tile_log2(1U, actualCols);
        rowsLog2 = av1_tile_log2(1U, actualRows);
    }

    if (colsLog2 > 0U || rowsLog2 > 0U) {
        u32 ctxTileId = (u32)av1_rd16(pp + 0x016);
        av1_put_bits(w, ctxTileId, colsLog2 + rowsLog2); /* context_update_tile_id */
        av1_put_bits(w, 3U, 2U);                         /* tile_size_bytes_minus_1 = 3 (4B LE) */
    }
    *outColsLog2 = colsLog2;
    *outRowsLog2 = rowsLog2;
}

/* Helper: emit AV1 Section 5.9.30 film_grain_params() */
static __attribute__((noinline)) void av1_emit_film_grain(AV1_BS_WR *w, const u8 *pp, u32 frameType,
                                u32 mono, u32 subX, u32 subY) {
    u32 fgFlags = (u32)av1_rd16(pp + 0x2EA);
    u32 applyGrain = fgFlags & 1U;
    av1_put_bits(w, applyGrain, 1U);
    if (!applyGrain) return;

    av1_put_bits(w, (u32)av1_rd16(pp + 0x2EC), 16U); /* grain_seed */
    if (frameType == 1U || frameType == 3U) {
        av1_put_bits(w, 1U, 1U);                     /* update_grain = 1 (DXVA resolves params) */
    }

    u32 numY = (u32)pp[0x30A];
    if (numY > 14U) numY = 14U;
    av1_put_bits(w, numY, 4U);
    for (u32 i = 0U; i < numY; i++) {
        av1_put_bits(w, (u32)pp[0x2EE + i * 2U], 8U);      /* point_y_value */
        av1_put_bits(w, (u32)pp[0x2EE + i * 2U + 1U], 8U); /* point_y_scaling */
    }

    u32 chromaFromLuma = 0U;
    if (!mono) {
        chromaFromLuma = (fgFlags >> 3) & 1U;
        av1_put_bits(w, chromaFromLuma, 1U);
    }

    u32 numCb = 0U, numCr = 0U;
    if (!(mono || chromaFromLuma || (subX == 1U && subY == 1U && numY == 0U))) {
        numCb = (u32)pp[0x31F];
        if (numCb > 10U) numCb = 10U;
        av1_put_bits(w, numCb, 4U);
        for (u32 i = 0U; i < numCb; i++) {
            av1_put_bits(w, (u32)pp[0x30B + i * 2U], 8U);
            av1_put_bits(w, (u32)pp[0x30B + i * 2U + 1U], 8U);
        }
        numCr = (u32)pp[0x334];
        if (numCr > 10U) numCr = 10U;
        av1_put_bits(w, numCr, 4U);
        for (u32 i = 0U; i < numCr; i++) {
            av1_put_bits(w, (u32)pp[0x320 + i * 2U], 8U);
            av1_put_bits(w, (u32)pp[0x320 + i * 2U + 1U], 8U);
        }
    }

    av1_put_bits(w, (fgFlags >> 1) & 3U, 2U); /* grain_scaling_minus_8 */
    u32 arLag = (fgFlags >> 4) & 3U;
    av1_put_bits(w, arLag, 2U);               /* ar_coeff_lag */

    u32 numPosLuma = 2U * arLag * (arLag + 1U);
    u32 numPosChroma = numPosLuma;
    if (numY > 0U) {
        numPosChroma = numPosLuma + 1U;
        for (u32 i = 0U; i < numPosLuma; i++) {
            av1_put_bits(w, (u32)pp[0x335 + i], 8U); /* ar_coeffs_y_plus_128 */
        }
    }
    if (chromaFromLuma || numCb > 0U) {
        for (u32 i = 0U; i < numPosChroma; i++) {
            av1_put_bits(w, (u32)pp[0x34D + i], 8U); /* ar_coeffs_cb_plus_128 */
        }
    }
    if (chromaFromLuma || numCr > 0U) {
        for (u32 i = 0U; i < numPosChroma; i++) {
            av1_put_bits(w, (u32)pp[0x366 + i], 8U); /* ar_coeffs_cr_plus_128 */
        }
    }

    av1_put_bits(w, (fgFlags >> 6) & 3U, 2U); /* ar_coeff_shift_minus_6 */
    av1_put_bits(w, (fgFlags >> 8) & 3U, 2U); /* grain_scale_shift */

    if (numCb > 0U) {
        av1_put_bits(w, (u32)pp[0x37F], 8U);                         /* cb_mult */
        av1_put_bits(w, (u32)pp[0x380], 8U);                         /* cb_luma_mult */
        av1_put_bits(w, (u32)av1_rd16(pp + 0x384) & 0x1FFU, 9U);     /* cb_offset */
    }
    if (numCr > 0U) {
        av1_put_bits(w, (u32)pp[0x381], 8U);                         /* cr_mult */
        av1_put_bits(w, (u32)pp[0x382], 8U);                         /* cr_luma_mult */
        av1_put_bits(w, (u32)av1_rd16(pp + 0x386) & 0x1FFU, 9U);     /* cr_offset */
    }
    av1_put_bits(w, (fgFlags >> 10) & 1U, 1U); /* overlap_flag */
    av1_put_bits(w, (fgFlags >> 11) & 1U, 1U); /* clip_to_restricted_range */
}

/* v187_v29: Detect shown leaf B-frame candidate (dist==-1 & hidden dist==+1 both in vDPB) */
static u32 XlatAv1IsLeafCandidate(const u8 *pp, const AV1_XLAT_STATE *st) {
    if (!pp || !st || !st->inited) return 0U;
    u32 fFlags = (u32)pp[0x11C];
    u32 ohBits = (u32)pp[0x11F];
    if ((fFlags & 3U) != 1U || ((fFlags >> 2) & 1U) == 0U || ohBits == 0U) return 0U;
    u32 curOh = (u32)pp[0x11E];
    u32 hasHidNext = 0U, hasPrev1 = 0U;
    for (u32 k = 0U; k < 8U; k++) {
        if (st->refTex[k] == 0xFFU) continue;
        s32 d = av1_rel_dist((u32)st->refOh[k], curOh, ohBits);
        if (((st->refHiddenMask >> k) & 1U) && d == 1) hasHidNext = 1U;
        if (d == -1) hasPrev1 = 1U;
    }
    return (hasHidNext && hasPrev1) ? 1U : 0U;
}

static u32 XlatAv1IsKnownDroppedLeaf(const u8 *pp, const AV1_XLAT_STATE *st) {
    if (!st || st->leafDropCnt <= st->leafKeepCnt) return 0U;
    return XlatAv1IsLeafCandidate(pp, st);
}

/* Helper: choose virtual slot refresh_frame_flags for non-(KEY&&show, SWITCH) frames */
static __attribute__((noinline)) u32 av1_pick_refresh_flags(const u8 *pp, const AV1_XLAT_STATE *st,
                                  const u8 vRefIdx[7], u8 currTex, u32 refUpdate) {
    if (!refUpdate) return 0U;
    if (!st) return 0xFFU;
    if (XlatAv1IsKnownDroppedLeaf(pp, st)) return 0U;

    const u8 *dxvaMap = pp + 0x21C;

    /* Pass 0: if currTex already occupies virtual slot(s), ONLY overwrite if currTex is NOT live in dxvaMap[0..7] */
    u32 currLive = 0U;
    for (u32 j = 0U; j < 8U; j++) {
        if (dxvaMap[j] == currTex) { currLive = 1U; break; }
    }
    if (!currLive) {
        u32 sameMask = 0U;
        for (u32 k = 0U; k < 8U; k++) {
            if (st->refTex[k] == currTex) sameMask |= (1U << k);
        }
        if (sameMask != 0U) return sameMask;
    }

    /* Pass 1: pick empty (0xFF) or dead slot (not present in DXVA RefFrameMapTextureIndex[8]) */
    s32 bestDead = -1;
    u32 bestAge = 0U;
    for (u32 k = 0U; k < 8U; k++) {
        u8 t = st->refTex[k];
        if (t == 0xFFU) return (1U << k);
        u32 live = 0U;
        for (u32 j = 0U; j < 8U; j++) {
            if (dxvaMap[j] == t) { live = 1U; break; }
        }
        if (!live) {
            if (bestDead < 0 || (u32)st->refAge[k] >= bestAge) {
                bestDead = (s32)k;
                bestAge = (u32)st->refAge[k];
            }
        }
    }
    if (bestDead >= 0) return (1U << (u32)bestDead);

    /* Pass 2: pick a duplicate slot (texture appears >= 2 times in st->refTex[0..7]) */
    s32 bestDup = -1;
    bestAge = 0U;
    for (u32 k = 0U; k < 8U; k++) {
        u32 cnt = 0U;
        for (u32 j = 0U; j < 8U; j++) {
            if (st->refTex[j] == st->refTex[k]) cnt++;
        }
        if (cnt >= 2U) {
            if (bestDup < 0 || (u32)st->refAge[k] >= bestAge) {
                bestDup = (s32)k;
                bestAge = (u32)st->refAge[k];
            }
        }
    }
    if (bestDup >= 0) return (1U << (u32)bestDup);

    /* Pass 2b (v187_v14 AV1-2): Overlay frame detection (shown INTER frame with exact same order_hint
     * as an existing hidden AltRef in vDPB): in AV1 (libaom/SVT-AV1), overlay frames have
     * refresh_frame_flags == 0 and must NEVER evict any of the 8 live DPB references! */
    u32 fFlags = (u32)pp[0x11C];
    u32 fType  = fFlags & 3U;
    u32 oShow  = (fFlags >> 2) & 1U;
    u32 curOh  = (u32)pp[0x11E];
    u32 ohBits = (u32)pp[0x11F];
    if (fType == 1U && oShow && ohBits > 0U) {
        for (u32 k = 0U; k < 8U; k++) {
            if (((st->refHiddenMask >> k) & 1U) != 0U && (u32)st->refOh[k] == curOh) {
                return 0U;
            }
        }
    }

    /* Pass 3 (v187_v24 AV1-2d): All 8 slots distinct & live in dxvaMap!
     * AV1 updates DPB AFTER decode (Section 7.20), so overwriting a slot in vRefIdx[0..6] is legal!
     * 6-tier eviction order (eliminates 84->0 misses on libaom lag35 B-pyramid & 2->0 on yt_svt_mandel):
     *   Tier 5: future AltRef (dist > 0) — NEVER evict
     *   Tier 4: current GOLDEN (vRefIdx[3]) or ALTREF (vRefIdx[6])
     *   Tier 3: current LAST_FRAME (vRefIdx[0])
     *   Tier 2: superseded KEY or former GOLDEN (refKeyMask | refGoldMask)
     *   Tier 1: other referenced past frames (only when !hasFuture)
     *   Tier 0: oldest unreferenced/non-anchor past frame (most negative rel_dist) */
    u32 hasFuture = 0U;
    if (ohBits) {
        for (u32 k = 0U; k < 8U; k++) {
            if (av1_rel_dist((u32)st->refOh[k], curOh, ohBits) > 0) { hasFuture = 1U; break; }
        }
    }
    u32 refUsedMask = 0U;
    u32 refAnchorMask = 0U;
    u32 refLastMask = 0U;
    if (fType == 1U || fType == 3U) {
        for (u32 r = 0U; r < 7U; r++) refUsedMask |= (1U << (vRefIdx[r] & 7U));
        refAnchorMask = (1U << (vRefIdx[3] & 7U)) | (1U << (vRefIdx[6] & 7U));
        refLastMask   = (1U << (vRefIdx[0] & 7U));
    }
    s32 bestSlot = -1;
    s32 bestTier = 99;
    s32 bestDist = 0;
    u32 bestAge3 = 0U;
    for (u32 k = 0U; k < 8U; k++) {
        s32 dist = ohBits ? av1_rel_dist((u32)st->refOh[k], curOh, ohBits) : -(s32)st->refAge[k];
        u32 isFuture  = (dist > 0) ? 1U : 0U;
        u32 isCurrAnc = ((refAnchorMask >> k) & 1U);
        u32 isLast    = ((refLastMask >> k) & 1U);
        u32 isOldAnc  = (((st->refKeyMask >> k) & 1U) || ((st->refGoldMask >> k) & 1U)) ? 1U : 0U;
        u32 isRefUsed = hasFuture ? 0U : ((refUsedMask >> k) & 1U);
        s32 tier = isFuture ? 5 : (isCurrAnc ? 4 : (isLast ? 3 : (isOldAnc ? 2 : (isRefUsed ? 1 : 0))));
        if (bestSlot < 0 ||
            tier < bestTier ||
            (tier == bestTier && !isFuture && (dist < bestDist || (dist == bestDist && (u32)st->refAge[k] > bestAge3))) ||
            (tier == bestTier && isFuture && (u32)st->refAge[k] > bestAge3)) {
            bestSlot = (s32)k;
            bestTier = tier;
            bestDist = dist;
            bestAge3 = (u32)st->refAge[k];
        }
    }
    return (1U << (u32)bestSlot);
}

/* Helper: emit AV1 OBU_FRAME_HEADER (0x1A) */
static __attribute__((noinline)) u32 av1_emit_frame_hdr_obu(const u8 *pp, u32 enableFilmGrain, const AV1_XLAT_STATE *st,
                                  const u8 vRefIdx[7], u32 refreshFlags,
                                  u8 *outBuf, u32 maxOut) {
    if (maxOut < 8U) return 0U;

    u32 width  = av1_rd32(pp + 0x000);
    u32 height = av1_rd32(pp + 0x004);
    u32 maxW   = av1_rd32(pp + 0x008);
    u32 maxH   = av1_rd32(pp + 0x00C);
    if (maxW == 0U) maxW = width;
    if (maxH == 0U) maxH = height;
    if (width == 0U || height == 0U) return 0U;

    u32 srDenom   = pp[0x011];
    u32 prof      = (u32)pp[0x013] & 7U;
    u32 cFlags    = av1_rd32(pp + 0x118);
    u32 fFlags    = (u32)pp[0x11C];
    u32 primRef   = (u32)pp[0x11D] & 7U;
    u32 curOh     = (u32)pp[0x11E];
    u32 ohBits    = (u32)pp[0x11F];
    u32 enOh      = ohBits ? 1U : 0U;

    u32 frameType = fFlags & 3U;
    u32 origShow  = (fFlags >> 2) & 1U;
    /* v122 GPU-1: Force show_frame=1 for INTER(1)/INTRA_ONLY(2) so vpu35_4v.mbn writes altref pixels
     * via OPB to Windows DpbIova[dpbIdx] and fires RAW_DONE (eliminates FENCE_WAIT_BS vs Stage-2 VPP race),
     * while keeping errRes and refresh_frame_flags untouched! */
    u32 emitShow  = (frameType == 1U || frameType == 2U) ? 1U : origShow;
    u32 showable  = (fFlags >> 3) & 1U;
    u32 subX      = (fFlags >> 4) & 1U;
    u32 subY      = (fFlags >> 5) & 1U;
    u32 mono      = (prof == 1U) ? 0U : ((fFlags >> 6) & 1U);
    if (prof == 0U && !mono) { subX = 1U; subY = 1U; }
    else if (prof == 1U)     { subX = 0U; subY = 0U; }

    u32 frameIsIntra = (frameType == 0U || frameType == 2U) ? 1U : 0U;
    u32 errRes       = (frameType == 3U || (frameType == 0U && origShow)) ? 1U : 0U;
    if (frameIsIntra || errRes) primRef = 7U; /* AV1 Spec 5.9.2: PRIMARY_REF_NONE on Intra / Switch */
    u32 disCdfUpd    = (cFlags >> 17) & 1U;
    u32 allowSct     = (cFlags >> 7) & 1U;
    u32 forceIntMv   = allowSct ? ((cFlags >> 8) & 1U) : 0U;
    if (frameIsIntra) forceIntMv = 1U;
    u32 use128       = (cFlags >> 0) & 1U;
    u32 useSuperres  = (cFlags >> 21) & 1U;
    u32 allowIntrabc = 0U;
    u32 highPrecMv   = 0U;

    u32 frameSzOver  = (frameType == 3U || width != maxW || height != maxH) ? 1U : 0U;
    u32 codedW       = width;
    if (useSuperres) {
        if (srDenom < 9U) srDenom = 9U;
        if (srDenom > 16U) srDenom = 16U;
        codedW = (width * 8U + (srDenom >> 1)) / srDenom;
    }

    AV1_BS_WR w;
    av1_bs_init(&w, outBuf + 5U, maxOut - 5U);

    /* AV1 Section 5.9.2 uncompressed_header() */
    av1_put_bits(&w, 0U, 1U);         /* show_existing_frame = 0 */
    av1_put_bits(&w, frameType, 2U);  /* frame_type */
    av1_put_bits(&w, emitShow, 1U);   /* show_frame */
    if (!emitShow) {
        av1_put_bits(&w, showable, 1U); /* showable_frame */
    }
    if (!(frameType == 3U || (frameType == 0U && emitShow))) {
        av1_put_bits(&w, 0U, 1U);     /* error_resilient_mode = 0 */
    }
    av1_put_bits(&w, disCdfUpd, 1U);  /* disable_cdf_update */
    av1_put_bits(&w, allowSct, 1U);   /* allow_screen_content_tools (seq_choose=1) */
    if (allowSct) {
        av1_put_bits(&w, (cFlags >> 8) & 1U, 1U); /* force_integer_mv (seq_choose=1) */
    }
    if (frameType != 3U) {
        av1_put_bits(&w, frameSzOver, 1U); /* frame_size_override_flag */
    }
    if (enOh) {
        av1_put_bits(&w, curOh, ohBits);   /* order_hint */
    }
    if (!frameIsIntra && !errRes) {
        av1_put_bits(&w, primRef, 3U);     /* primary_ref_frame */
    }
    if (!(frameType == 3U || (frameType == 0U && emitShow))) {
        av1_put_bits(&w, refreshFlags & 0xFFU, 8U); /* refresh_frame_flags */
    }
    if ((!frameIsIntra || (refreshFlags & 0xFFU) != 0xFFU) && errRes && enOh) {
        for (u32 i = 0U; i < 8U; i++) {
            u32 roh = st ? (u32)st->refOh[i] : 0U;
            av1_put_bits(&w, roh, ohBits); /* ref_order_hint[i] (SWITCH_FRAME) */
        }
    }

    if (frameIsIntra) {
        /* frame_size() + superres_params() + render_size() */
        if (frameSzOver) {
            av1_put_bits(&w, (width - 1U) & 0xFFFFU, 16U);
            av1_put_bits(&w, (height - 1U) & 0xFFFFU, 16U);
        }
        av1_put_bits(&w, useSuperres, 1U); /* enable_superres=1 in SeqHdr */
        if (useSuperres) {
            av1_put_bits(&w, (srDenom - 9U) & 7U, 3U);
        }
        av1_put_bits(&w, 0U, 1U);          /* render_and_frame_size_different = 0 */
        if (allowSct && !useSuperres) {
            allowIntrabc = (cFlags >> 12) & 1U;
            av1_put_bits(&w, allowIntrabc, 1U); /* allow_intrabc */
        }
    } else {
        if (enOh) {
            av1_put_bits(&w, 0U, 1U);      /* frame_refs_short_signaling = 0 */
        }
        for (u32 i = 0U; i < 7U; i++) {
            av1_put_bits(&w, (u32)(vRefIdx[i] & 7U), 3U); /* ref_frame_idx[i] */
        }
        /* frame_size_with_refs() */
        if (frameSzOver && !errRes) {
            for (u32 i = 0U; i < 7U; i++) {
                av1_put_bits(&w, 0U, 1U);  /* found_ref = 0 -> explicit frame_size() */
            }
        }
        if (frameSzOver) {
            av1_put_bits(&w, (width - 1U) & 0xFFFFU, 16U);
            av1_put_bits(&w, (height - 1U) & 0xFFFFU, 16U);
        }
        av1_put_bits(&w, useSuperres, 1U);
        if (useSuperres) {
            av1_put_bits(&w, (srDenom - 9U) & 7U, 3U);
        }
        av1_put_bits(&w, 0U, 1U);          /* render_and_frame_size_different = 0 */

        if (!forceIntMv) {
            highPrecMv = (cFlags >> 13) & 1U;
            av1_put_bits(&w, highPrecMv, 1U); /* allow_high_precision_mv */
        }
        /* read_interpolation_filter() */
        u32 interp = (u32)pp[0x25D];
        if (interp == 4U) {
            av1_put_bits(&w, 1U, 1U);      /* is_filter_switchable = 1 */
        } else {
            av1_put_bits(&w, 0U, 1U);      /* is_filter_switchable = 0 */
            av1_put_bits(&w, interp & 3U, 2U);
        }
        av1_put_bits(&w, (cFlags >> 14) & 1U, 1U); /* is_motion_mode_switchable */
        if (!errRes && ((cFlags >> 25) & 1U)) {
            av1_put_bits(&w, (cFlags >> 24) & 1U, 1U); /* use_ref_frame_mvs */
        }
    }

    if (!disCdfUpd) {
        av1_put_bits(&w, (cFlags >> 16) & 1U, 1U); /* disable_frame_end_update_cdf */
    }

    /* tile_info() */
    u32 colsLog2 = 0U, rowsLog2 = 0U;
    av1_emit_tile_info(&w, pp, codedW, height, use128, &colsLog2, &rowsLog2);

    /* quantization_params() (Section 5.9.12) */
    u32 baseQ = (u32)pp[0x241];
    s32 yDc   = (s32)(s8)pp[0x242];
    s32 uDc   = (s32)(s8)pp[0x243];
    s32 vDc   = (s32)(s8)pp[0x244];
    s32 uAc   = (s32)(s8)pp[0x245];
    s32 vAc   = (s32)(s8)pp[0x246];
    av1_put_bits(&w, baseQ, 8U);
    av1_put_delta_q(&w, yDc);
    if (!mono) {
        u32 diffUv = (uDc != vDc || uAc != vAc) ? 1U : 0U;
        av1_put_bits(&w, diffUv, 1U); /* separate_uv_delta_q = 1 in SeqHdr */
        av1_put_delta_q(&w, uDc);
        av1_put_delta_q(&w, uAc);
        if (diffUv) {
            av1_put_delta_q(&w, vDc);
            av1_put_delta_q(&w, vAc);
        }
    }
    u32 usingQm = (pp[0x247] < 16U) ? 1U : 0U;
    av1_put_bits(&w, usingQm, 1U);
    if (usingQm) {
        av1_put_bits(&w, (u32)pp[0x247] & 15U, 4U); /* qm_y */
        av1_put_bits(&w, (u32)pp[0x248] & 15U, 4U); /* qm_u */
        if (!mono) {
            av1_put_bits(&w, (u32)pp[0x249] & 15U, 4U); /* qm_v (separate_uv_delta_q=1) */
        }
    }

    /* segmentation_params() (Section 5.9.14) */
    u32 segFlags = (u32)pp[0x25E];
    u32 segEn    = segFlags & 1U;
    av1_put_bits(&w, segEn, 1U);
    if (segEn) {
        u32 segUpdData;
        if (primRef == 7U) {
            segUpdData = 1U;
        } else {
            u32 segUpdMap = (segFlags >> 1) & 1U;
            av1_put_bits(&w, segUpdMap, 1U);
            if (segUpdMap) {
                av1_put_bits(&w, (segFlags >> 3) & 1U, 1U); /* segmentation_temporal_update */
            }
            segUpdData = (segFlags >> 2) & 1U;
            av1_put_bits(&w, segUpdData, 1U);
        }
        if (segUpdData) {
            static const u8 kSegBits[8]   = { 8U, 6U, 6U, 6U, 6U, 3U, 0U, 0U };
            static const u8 kSegSigned[8] = { 1U, 1U, 1U, 1U, 1U, 0U, 0U, 0U };
            for (u32 i = 0U; i < 8U; i++) {
                u8 mask = pp[0x262 + i];
                for (u32 j = 0U; j < 8U; j++) {
                    u32 en = ((u32)mask >> j) & 1U;
                    av1_put_bits(&w, en, 1U);
                    if (en) {
                        s32 val = (s32)av1_rds16(pp + 0x26A + (i * 8U + j) * 2U);
                        u32 bits = (u32)kSegBits[j];
                        if (kSegSigned[j]) {
                            av1_put_su(&w, val, bits + 1U);
                        } else if (bits > 0U) {
                            av1_put_bits(&w, (u32)val, bits);
                        }
                    }
                }
            }
        }
    }

    /* Compute CodedLossless / AllLossless */
    u32 codedLossless = 1U;
    if (yDc != 0 || (!mono && (uDc != 0 || uAc != 0 || vDc != 0 || vAc != 0))) {
        codedLossless = 0U;
    } else if (!segEn) {
        codedLossless = (baseQ == 0U) ? 1U : 0U;
    } else {
        for (u32 i = 0U; i < 8U; i++) {
            s32 q = (s32)baseQ;
            if (pp[0x262 + i] & 1U) q += (s32)av1_rds16(pp + 0x26A + i * 16U);
            if (q > 0) { codedLossless = 0U; break; }
        }
    }
    u32 allLossless = (codedLossless && !useSuperres) ? 1U : 0U;

    /* delta_q_params() (Section 5.9.17) */
    u32 qFlags = (u32)pp[0x240];
    u32 dqPres = 0U;
    if (baseQ > 0U) {
        dqPres = qFlags & 1U;
        av1_put_bits(&w, dqPres, 1U);
    }
    if (dqPres) {
        av1_put_bits(&w, (qFlags >> 1) & 3U, 2U); /* delta_q_res */
    }

    /* delta_lf_params() (Section 5.9.18) */
    u32 lfFlags = (u32)pp[0x229];
    if (dqPres && !allowIntrabc) {
        u32 dlfPres = (lfFlags >> 3) & 1U;
        av1_put_bits(&w, dlfPres, 1U);
        if (dlfPres) {
            av1_put_bits(&w, (u32)pp[0x234] & 3U, 2U);  /* delta_lf_res */
            av1_put_bits(&w, (lfFlags >> 2) & 1U, 1U);  /* delta_lf_multi */
        }
    }

    /* loop_filter_params() (Section 5.9.11) */
    if (!codedLossless && !allowIntrabc) {
        u32 lf0 = (u32)pp[0x224] & 63U;
        u32 lf1 = (u32)pp[0x225] & 63U;
        av1_put_bits(&w, lf0, 6U);
        av1_put_bits(&w, lf1, 6U);
        if (!mono && (lf0 != 0U || lf1 != 0U)) {
            av1_put_bits(&w, (u32)pp[0x226] & 63U, 6U); /* filter_level_u */
            av1_put_bits(&w, (u32)pp[0x227] & 63U, 6U); /* filter_level_v */
        }
        av1_put_bits(&w, (u32)pp[0x228] & 7U, 3U);      /* sharpness_level */
        u32 lfDeltaEn = lfFlags & 1U;
        av1_put_bits(&w, lfDeltaEn, 1U);
        if (lfDeltaEn) {
            u32 lfDeltaUpd = (lfFlags >> 1) & 1U;
            av1_put_bits(&w, lfDeltaUpd, 1U);
            if (lfDeltaUpd) {
                for (u32 i = 0U; i < 8U; i++) {
                    av1_put_bits(&w, 1U, 1U);
                    av1_put_su(&w, (s32)(s8)pp[0x22A + i], 7U);
                }
                for (u32 i = 0U; i < 2U; i++) {
                    av1_put_bits(&w, 1U, 1U);
                    av1_put_su(&w, (s32)(s8)pp[0x232 + i], 7U);
                }
            }
        }
    }

    /* cdef_params() (Section 5.9.19) */
    if (!codedLossless && !allowIntrabc && ((cFlags >> 9) & 1U)) {
        u32 cdefFlags = (u32)pp[0x24C];
        u32 cdefBits  = (cdefFlags >> 2) & 3U;
        u32 nCdef     = 1U << cdefBits;
        av1_put_bits(&w, cdefFlags & 3U, 2U); /* cdef_damping_minus_3 */
        av1_put_bits(&w, cdefBits, 2U);       /* cdef_bits */
        for (u32 i = 0U; i < nCdef; i++) {
            u8 ys = pp[0x24D + i];
            av1_put_bits(&w, (u32)ys & 0x0FU, 4U);        /* primary (low 6 bits, 0..15) */
            av1_put_bits(&w, ((u32)ys >> 6) & 3U, 2U);    /* secondary (high 2 bits, 0..3) */
            if (!mono) {
                u8 uvs = pp[0x255 + i];
                av1_put_bits(&w, (u32)uvs & 0x0FU, 4U);
                av1_put_bits(&w, ((u32)uvs >> 6) & 3U, 2U);
            }
        }
    }

    /* lr_params() (Section 5.9.20) */
    if (!allLossless && !allowIntrabc && ((cFlags >> 10) & 1U)) {
        /* Inverse of DXVA remap: 0=NONE->0, 1=WIENER->2, 2=SGRPROJ->3, 3=SWITCHABLE->1 */
        static const u8 kInvLrType[4] = { 0U, 2U, 3U, 1U };
        u32 nPlanes = mono ? 1U : 3U;
        u32 usesLr = 0U, usesChromaLr = 0U;
        for (u32 p = 0U; p < nPlanes; p++) {
            u32 dt = (u32)pp[0x235 + p] & 3U;
            av1_put_bits(&w, (u32)kInvLrType[dt], 2U);
            if (dt != 0U) {
                usesLr = 1U;
                if (p > 0U) usesChromaLr = 1U;
            }
        }
        if (usesLr) {
            u32 log2Y  = (u32)av1_rd16(pp + 0x238);
            u32 log2U  = (u32)av1_rd16(pp + 0x23A);
            u32 log2V  = (u32)av1_rd16(pp + 0x23C);
            u32 log2Uv = (log2U >= 6U) ? log2U : log2V;
            if (log2Y < 6U && log2Uv >= 6U) {
                log2Y = (use128 && log2Uv < 7U) ? 7U : log2Uv;
            }
            u32 shift = (log2Y >= 6U) ? (log2Y - 6U) : 0U;
            if (use128) {
                av1_put_bits(&w, (shift >= 2U) ? 1U : 0U, 1U);
            } else {
                u32 b0 = (shift >= 1U) ? 1U : 0U;
                av1_put_bits(&w, b0, 1U);
                if (b0) av1_put_bits(&w, (shift >= 2U) ? 1U : 0U, 1U);
            }
            if (subX && subY && usesChromaLr) {
                av1_put_bits(&w, (log2Uv >= 6U && log2Y > log2Uv) ? 1U : 0U, 1U); /* lr_uv_shift */
            }
        }
    }

    /* read_tx_mode() (Section 5.9.21) */
    if (!codedLossless) {
        u32 txMode = (cFlags >> 22) & 3U;
        av1_put_bits(&w, (txMode == 2U) ? 1U : 0U, 1U); /* tx_mode_select */
    }

    /* frame_reference_mode() (Section 5.9.23) */
    u32 refSelect = 0U;
    if (!frameIsIntra) {
        refSelect = (cFlags >> 18) & 1U;
        av1_put_bits(&w, refSelect, 1U);
    }

    /* skip_mode_params() (Section 5.9.22) */
    u32 skipAllowed = 0U;
    if (!frameIsIntra && refSelect && enOh && st) {
        s32 fwdIdx = -1, bwdIdx = -1;
        u32 fwdHint = 0U, bwdHint = 0U;
        for (u32 i = 0U; i < 7U; i++) {
            u32 rh = (u32)st->refOh[vRefIdx[i] & 7U];
            if (av1_rel_dist(rh, curOh, ohBits) < 0) {
                if (fwdIdx < 0 || av1_rel_dist(rh, fwdHint, ohBits) > 0) {
                    fwdIdx = (s32)i;
                    fwdHint = rh;
                }
            } else if (av1_rel_dist(rh, curOh, ohBits) > 0) {
                if (bwdIdx < 0 || av1_rel_dist(rh, bwdHint, ohBits) < 0) {
                    bwdIdx = (s32)i;
                    bwdHint = rh;
                }
            }
        }
        if (fwdIdx >= 0 && bwdIdx >= 0) {
            skipAllowed = 1U;
        } else if (fwdIdx >= 0) {
            for (u32 i = 0U; i < 7U; i++) {
                u32 rh = (u32)st->refOh[vRefIdx[i] & 7U];
                if (av1_rel_dist(rh, fwdHint, ohBits) < 0) {
                    skipAllowed = 1U;
                    break;
                }
            }
        }
    }
    if (skipAllowed) {
        av1_put_bits(&w, (cFlags >> 19) & 1U, 1U); /* skip_mode_present */
    }

    /* allow_warped_motion (enable_warped_motion = 1 in SeqHdr) */
    if (!frameIsIntra && !errRes) {
        av1_put_bits(&w, (cFlags >> 4) & 1U, 1U);
    }

    /* reduced_tx_set */
    av1_put_bits(&w, (cFlags >> 20) & 1U, 1U);

    /* global_motion_params() (Section 5.9.24) */
    if (!frameIsIntra) {
        u32 usePrevGm = (!errRes && primRef < 7U && st != NULL) ? 1U : 0U;
        u32 prevSlot  = usePrevGm ? (u32)(vRefIdx[primRef] & 7U) : 0U;
        for (u32 r = 0U; r < 7U; r++) {
            const u8 *fr = pp + 0x120 + r * 0x24U;
            u32 gmFlags = (u32)fr[0x20];
            u32 wmtype  = (gmFlags >> 1) & 3U;
            if (wmtype == 0U) {
                av1_put_bits(&w, 0U, 1U); /* is_global = 0 (IDENTITY) */
            } else {
                av1_put_bits(&w, 1U, 1U); /* is_global = 1 */
                av1_put_bits(&w, (wmtype == 2U) ? 1U : 0U, 1U); /* is_rot_zoom */
                if (wmtype != 2U) {
                    av1_put_bits(&w, (wmtype == 1U) ? 1U : 0U, 1U); /* is_translation */
                }
                s32 p0 = usePrevGm ? st->gmParams[prevSlot][r][0] : 0;
                s32 p1 = usePrevGm ? st->gmParams[prevSlot][r][1] : 0;
                s32 p2 = usePrevGm ? st->gmParams[prevSlot][r][2] : (1 << 16);
                s32 p3 = usePrevGm ? st->gmParams[prevSlot][r][3] : 0;
                s32 p4 = usePrevGm ? st->gmParams[prevSlot][r][4] : 0;
                s32 p5 = usePrevGm ? st->gmParams[prevSlot][r][5] : (1 << 16);
                if (wmtype >= 2U) {
                    av1_put_global_param(&w, wmtype, 2U, av1_rds32(fr + 0x10), p2, highPrecMv);
                    av1_put_global_param(&w, wmtype, 3U, av1_rds32(fr + 0x14), p3, highPrecMv);
                    if (wmtype == 3U) {
                        av1_put_global_param(&w, wmtype, 4U, av1_rds32(fr + 0x18), p4, highPrecMv);
                        av1_put_global_param(&w, wmtype, 5U, av1_rds32(fr + 0x1C), p5, highPrecMv);
                    }
                }
                av1_put_global_param(&w, wmtype, 0U, av1_rds32(fr + 0x08), p0, highPrecMv);
                av1_put_global_param(&w, wmtype, 1U, av1_rds32(fr + 0x0C), p1, highPrecMv);
            }
        }
    }

    /* film_grain_params() (Section 5.9.30) */
    u32 fgPres = enableFilmGrain ? ((cFlags >> 11) & 1U) : 0U;
    if (fgPres && (emitShow || showable)) {
        av1_emit_film_grain(&w, pp, frameType, mono, subX, subY);
    }

    av1_put_trailing_bits(&w);
    return av1_finalize_obu_inplace(outBuf, maxOut, 0x1AU, &w);
}

/* Helper: locate DXVA_Tile_AV1 entry for raster index t = row * tileCols + col */
static const u8 *av1_find_tile_entry(const u8 *tilesBuf, u32 nNumTiles, u32 tileCols, u32 t) {
    u32 expRow = t / tileCols;
    u32 expCol = t % tileCols;
    if (t < nNumTiles) {
        const u8 *e = tilesBuf + t * 16U;
        if ((u32)av1_rd16(e + 0x08) == expRow && (u32)av1_rd16(e + 0x0A) == expCol) {
            return e;
        }
    }
    for (u32 i = 0U; i < nNumTiles; i++) {
        const u8 *e = tilesBuf + i * 16U;
        if ((u32)av1_rd16(e + 0x08) == expRow && (u32)av1_rd16(e + 0x0A) == expCol) {
            return e;
        }
    }
    return (t < nNumTiles) ? (tilesBuf + t * 16U) : NULL;
}

static u32 XlatAv1NeedsLookahead(const u8 *pp, const AV1_XLAT_STATE *st) {
    if (!pp || !st || !st->inited) return 0U;
    u32 cFlags    = av1_rd32(pp + 0x118);
    u32 fFlags    = (u32)pp[0x11C];
    u32 frameType = fFlags & 3U;
    u32 refUpdate = (cFlags >> 26) & 1U;
    if (frameType != 1U || !refUpdate) return 0U;
    if (XlatAv1IsKnownDroppedLeaf(pp, st)) return 0U;

    const u8 *dxvaMap = pp + 0x21C;
    u8 currTex = pp[0x010];

    /* Pass 0: non-live currTex already held in st->refTex[] */
    u32 currLive = 0U;
    for (u32 j = 0U; j < 8U; j++) {
        if (dxvaMap[j] == currTex) { currLive = 1U; break; }
    }
    if (!currLive) {
        for (u32 k = 0U; k < 8U; k++) {
            if (st->refTex[k] == currTex) return 0U;
        }
    }

    /* Pass 1: empty (0xFF) or dead slot not present in dxvaMap[0..7] */
    for (u32 k = 0U; k < 8U; k++) {
        u8 t = st->refTex[k];
        if (t == 0xFFU) return 0U;
        u32 live = 0U;
        for (u32 j = 0U; j < 8U; j++) {
            if (dxvaMap[j] == t) { live = 1U; break; }
        }
        if (!live) return 0U;
    }

    /* Pass 2: duplicate slot in st->refTex[0..7] */
    for (u32 k = 0U; k < 8U; k++) {
        for (u32 j = k + 1U; j < 8U; j++) {
            if (st->refTex[j] == st->refTex[k]) return 0U;
        }
    }

    /* All 8 virtual slots are distinct and live in dxvaMap[0..7] -> needs 1-frame exact lookahead! */
    return 1U;
}

static s32 XlatAv1ComputeExactRefresh(const u8 *heldPp, const u8 *nextPp, const AV1_XLAT_STATE *st) {
    if (!heldPp || !nextPp || !st) return -1;
    u32 nextFFlags    = (u32)nextPp[0x11C];
    u32 nextFrameType = nextFFlags & 3U;
    u32 nextShowFrame = (nextFFlags >> 2) & 1U;
    if (nextFrameType == 0U && nextShowFrame == 1U) {
        return 0;
    }

    u8 heldTex = heldPp[0x010];
    const u8 *nextMap = nextPp + 0x21C;

    u32 heldInNext = 0U;
    for (u32 j = 0U; j < 8U; j++) {
        if (nextMap[j] == heldTex) { heldInNext = 1U; break; }
    }
    if (!heldInNext) {
        return 0;
    }

    u32 mask = 0U;
    for (u32 k = 0U; k < 8U; k++) {
        u8 t = st->refTex[k];
        u32 liveInNext = 0U;
        for (u32 j = 0U; j < 8U; j++) {
            if (nextMap[j] == t) { liveInNext = 1U; break; }
        }
        if (!liveInNext) {
            mask |= (1U << k);
        }
    }
    return (mask != 0U) ? (s32)mask : -1;
}

/*
 * Synthesize a complete AV1 temporal unit (TD + [SeqHdr] + FrameHdr + TileGroup)
 * from DXVA_PicParams_AV1 + DXVA_Tile_AV1[] + raw tile buffer.
 * Returns total bytes written to outBuf, or 0 on error/overflow.
 */
static u32 XlatSynthAv1FrameEx(const u8 *pp, const u8 *tilesBuf, u32 nNumTiles,
                               u32 enableFilmGrain, u32 emitSeqHdr, u32 usePrivateDpb,
                               s32 overrideRefreshFlags,
                               AV1_XLAT_STATE *st,
                               const u8 *inBuf, u32 inLen, u8 *outBuf, u32 maxOut) {
    if (!pp || !tilesBuf || !inBuf || !outBuf || nNumTiles == 0U || maxOut < 16U) {
        return 0U;
    }

    u32 cFlags    = av1_rd32(pp + 0x118);
    u32 fFlags    = (u32)pp[0x11C];
    u32 frameType = fFlags & 3U;
    u32 showFrame = (fFlags >> 2) & 1U;
    u32 frameIsIntra = (frameType == 0U || frameType == 2U) ? 1U : 0U;
    u8  currTex   = pp[0x010];
    u8  curOh     = pp[0x11E];
    u32 refUpdate = (cFlags >> 26) & 1U;

    /* v187_v14 AV1-4: Reset virtual 8-slot DPB ONLY on init or KEY&&show — NOT on SWITCH_FRAME
     * (frameType == 3 is an INTER frame that resolves frame_refs[0..6] in Step 1 before Step 6
     * refreshes all 8 slots via refreshFlags = 0xFFU!). */
    if (st && (!st->inited || (frameType == 0U && showFrame))) {
        XlatAv1ResetState(st);
    }

    /* 0b. v187_v29: Self-learn whether encoder drops (SVT-AV1 rf=0) or keeps (libaom rf!=0) leaf B-frames */
    if (st) {
        if (st->prevLeafValid && frameType == 1U) {
            const u8 *chkMap = pp + 0x21C;
            u32 found = 0U;
            for (u32 j = 0U; j < 8U; j++) {
                if (chkMap[j] == st->prevLeafTex) { found = 1U; break; }
            }
            if (found) {
                if (st->leafKeepCnt < 60000U) st->leafKeepCnt++;
            } else {
                if (st->leafDropCnt < 60000U) st->leafDropCnt++;
            }
        }
        st->prevLeafValid = 0U;
    }

    /* 1. Resolve DXVA frame_refs[0..6] -> virtual AV1 slot indices vRefIdx[0..6] */
    u8 vRefIdx[7];
    const u8 *dxvaMap = pp + 0x21C;
    for (u32 r = 0U; r < 7U; r++) {
        u8 dIdx = pp[0x120 + r * 0x24U + 0x21U];
        if (!st || dIdx >= 8U) {
            vRefIdx[r] = (u8)(dIdx & 7U);
        } else {
            u8 targetTex = dxvaMap[dIdx];
            u8 vs = XlatAv1FindVirtualSlot(st, targetTex);
            if (vs < 8U) {
                vRefIdx[r] = vs;
            } else {
                if (frameType == 1U && targetTex != 0xFFU) {
                    st->av1RefMisses++;
                }
                vRefIdx[r] = (u8)(dIdx & 7U);
            }
        }
    }

    if (st && (frameType == 1U || frameType == 3U)) {
        st->refGoldMask |= (u8)(1U << (vRefIdx[3] & 7U));
    }

    /* 2. Determine refresh_frame_flags */
    u32 refreshFlags;
    if ((frameType == 0U && showFrame) || frameType == 3U) {
        refreshFlags = 0xFFU;
    } else if (overrideRefreshFlags >= 0) {
        refreshFlags = (u32)overrideRefreshFlags & 0xFFU;
    } else {
        refreshFlags = av1_pick_refresh_flags(pp, st, vRefIdx, currTex, refUpdate);
    }

    /* 3. Emit OBU_TEMPORAL_DELIMITER (0x12, 0x00) */
    u32 pos = 0U;
    outBuf[pos++] = 0x12U;
    outBuf[pos++] = 0x00U;

    /* 4. Emit OBU_SEQUENCE_HEADER strictly when requested by hash-gate (v187_v14 AV1-3a) */
    if (emitSeqHdr) {
        u32 seqLen = XlatSynthAv1SeqHdrObu(pp, enableFilmGrain, outBuf + pos, maxOut - pos);
        if (seqLen == 0U) return 0U;
        pos += seqLen;
    }

    /* 5. Emit OBU_FRAME_HEADER (uses pre-refresh st->refOh and st->gmParams) */
    u32 fhLen = av1_emit_frame_hdr_obu(pp, enableFilmGrain, st, vRefIdx, refreshFlags,
                                       outBuf + pos, maxOut - pos);
    if (fhLen == 0U) return 0U;
    pos += fhLen;

    /* 5b. Record compact per-frame DXVA_PicParams_AV1 diagnostics before Step 6 mutates st */
    if (st) {
        u32 gmNonIdMask = 0U;
        for (u32 r = 0U; r < 7U; r++) {
            if ((((u32)pp[0x120 + r * 0x24U + 0x20U] >> 1) & 3U) != 0U) {
                gmNonIdMask |= (1U << r);
            }
        }
        st->lastDiag[0] = (av1_rd32(pp + 0x000) << 16) | (av1_rd32(pp + 0x004) & 0xFFFFU);
        st->lastDiag[1] = cFlags;
        st->lastDiag[2] = (fFlags << 24) | (((u32)pp[0x11D] & 7U) << 16) | ((u32)curOh << 8) | (u32)pp[0x11F];
        st->lastDiag[3] = ((u32)pp[0x235] & 3U) |
                          (((u32)pp[0x236] & 3U) << 2) |
                          (((u32)pp[0x237] & 3U) << 4) |
                          (((u32)av1_rd16(pp + 0x238) & 15U) << 8) |
                          (((u32)av1_rd16(pp + 0x23A) & 15U) << 12) |
                          (((u32)av1_rd16(pp + 0x23C) & 15U) << 16) |
                          ((u32)pp[0x229] << 24);
        st->lastDiag[4] = (u32)pp[0x241] |
                          ((u32)pp[0x240] << 8) |
                          ((u32)pp[0x25E] << 16) |
                          ((u32)pp[0x24C] << 24);
        st->lastDiag[5] = (u32)pp[0x014] |
                          ((u32)pp[0x015] << 8) |
                          ((u32)pp[0x011] << 16) |
                          ((gmNonIdMask & 0x7FU) << 24) |
                          ((pp[0x247] < 16U ? 1U : 0U) << 31);
        st->lastDiag[6] = ((u32)av1_rd16(pp + 0x018) & 0xFFU) |
                          (((u32)av1_rd16(pp + 0x01A) & 0xFFU) << 8) |
                          (((u32)av1_rd16(pp + 0x098) & 0xFFU) << 16) |
                          (((u32)av1_rd16(pp + 0x09A) & 0xFFU) << 24);
        st->lastDiag[7] = ((refreshFlags & 0xFFU) << 24) |
                          (((u32)pp[0x25D] & 7U) << 21) |
                          ((u32)(vRefIdx[0] & 7U) << 0) |
                          ((u32)(vRefIdx[1] & 7U) << 3) |
                          ((u32)(vRefIdx[2] & 7U) << 6) |
                          ((u32)(vRefIdx[3] & 7U) << 9) |
                          ((u32)(vRefIdx[4] & 7U) << 12) |
                          ((u32)(vRefIdx[5] & 7U) << 15) |
                          ((u32)(vRefIdx[6] & 7U) << 18);
        st->lastDiag[8] = ((u32)currTex << 24) |
                          ((av1_rd32(tilesBuf + 0x00U) & 0xFFU) << 16) |
                          ((u32)pp[0x224] << 8) |
                          (u32)pp[0x225];
    }

    /* 5c. v187_v29: Record shown leaf B-frame candidate for next-frame dxvaMap check */
    if (st && XlatAv1IsLeafCandidate(pp, st)) {
        st->prevLeafTex   = currTex;
        st->prevLeafValid = 1U;
    }

    /* 6. Update virtual AV1 DPB state after frame header synthesis */
    if (st) {
        for (u32 k = 0U; k < 8U; k++) {
            if (st->refAge[k] < 255U) st->refAge[k]++;
        }
        if (refreshFlags == 0U) {
            /* Under Split-DPB/OPB (usePrivateDpb=1), FW's private HFI_BUFFER_DPB slot k is decoupled
             * from DpbIova[currTex] — NEVER clear st->refTex[k]! Only invalidate in unified DPB mode. */
            if (!usePrivateDpb) {
                for (u32 k = 0U; k < 8U; k++) {
                    if (st->refTex[k] == currTex) {
                        st->refTex[k] = 0xFFU;
                        st->refAge[k] = 255U;
                    }
                }
            }
        } else {
            for (u32 k = 0U; k < 8U; k++) {
                if (((refreshFlags >> k) & 1U) == 0U) continue;
                st->refTex[k] = currTex;
                st->refAge[k] = 0U;
                st->refOh[k]  = curOh;
                if (!showFrame)      st->refHiddenMask |= (u8)(1U << k);
                else                 st->refHiddenMask &= (u8)~(1U << k);
                if (frameType == 0U) st->refKeyMask    |= (u8)(1U << k);
                else                 st->refKeyMask    &= (u8)~(1U << k);
                st->refGoldMask &= (u8)~(1U << k);
                if (frameIsIntra) {
                    av1_set_identity_gm(st->gmParams[k]);
                } else {
                    for (u32 r = 0U; r < 7U; r++) {
                        const u8 *fr = pp + 0x120 + r * 0x24U;
                        u32 wmtype = ((u32)fr[0x20] >> 1) & 3U;
                        if (wmtype == 0U) {
                            st->gmParams[k][r][0] = 0;
                            st->gmParams[k][r][1] = 0;
                            st->gmParams[k][r][2] = 1 << 16;
                            st->gmParams[k][r][3] = 0;
                            st->gmParams[k][r][4] = 0;
                            st->gmParams[k][r][5] = 1 << 16;
                        } else if (wmtype == 1U) {
                            st->gmParams[k][r][0] = av1_rds32(fr + 0x08);
                            st->gmParams[k][r][1] = av1_rds32(fr + 0x0C);
                            st->gmParams[k][r][2] = 1 << 16;
                            st->gmParams[k][r][3] = 0;
                            st->gmParams[k][r][4] = 0;
                            st->gmParams[k][r][5] = 1 << 16;
                        } else if (wmtype == 2U) {
                            s32 m2 = av1_rds32(fr + 0x10);
                            s32 m3 = av1_rds32(fr + 0x14);
                            st->gmParams[k][r][0] = av1_rds32(fr + 0x08);
                            st->gmParams[k][r][1] = av1_rds32(fr + 0x0C);
                            st->gmParams[k][r][2] = m2;
                            st->gmParams[k][r][3] = m3;
                            st->gmParams[k][r][4] = -m3;
                            st->gmParams[k][r][5] = m2;
                        } else {
                            for (u32 j = 0U; j < 6U; j++) {
                                st->gmParams[k][r][j] = av1_rds32(fr + 0x08 + j * 4U);
                            }
                        }
                    }
                }
            }
        }
    }

    /* 7. Compute exact OBU_TILE_GROUP payload size and validate tile bounds */
    u32 tileCols = pp[0x014] ? (u32)pp[0x014] : 1U;
    u32 tileRows = pp[0x015] ? (u32)pp[0x015] : 1U;
    u32 expectedTiles = tileCols * tileRows;
    u32 count = (nNumTiles < expectedTiles) ? nNumTiles : expectedTiles;
    if (count == 0U) return 0U;

    u32 tgPayload = (expectedTiles > 1U) ? 1U : 0U; /* 0x00 tile_start_and_end_present=0 */
    for (u32 t = 0U; t < count; t++) {
        const u8 *te = av1_find_tile_entry(tilesBuf, nNumTiles, tileCols, t);
        if (!te) return 0U;
        u32 tOff  = av1_rd32(te + 0x00);
        u32 tSize = av1_rd32(te + 0x04);
        if (tSize == 0U || tOff > inLen || tSize > inLen - tOff) return 0U;
        if (t + 1U < count) tgPayload += 4U; /* 4-byte LE tile_size_minus_1 */
        if (tgPayload > maxOut - tSize) return 0U;
        tgPayload += tSize;
    }

    u32 tgLeb = av1_leb128_size(tgPayload);
    if (pos + 1U + tgLeb + tgPayload > maxOut) return 0U;

    /* 8. Emit OBU_TILE_GROUP (0x22 + LEB128 + [0x00] + tiles) */
    outBuf[pos++] = 0x22U;
    pos += av1_put_leb128(outBuf + pos, tgLeb, tgPayload);
    if (expectedTiles > 1U) {
        outBuf[pos++] = 0x00U; /* tile_start_and_end_present_flag = 0 + byte_alignment */
    }
    for (u32 t = 0U; t < count; t++) {
        const u8 *te = av1_find_tile_entry(tilesBuf, nNumTiles, tileCols, t);
        u32 tOff  = av1_rd32(te + 0x00);
        u32 tSize = av1_rd32(te + 0x04);
        if (t + 1U < count) {
            av1_wr32_le(outBuf + pos, tSize - 1U);
            pos += 4U;
        }
        xmemcpy(outBuf + pos, inBuf + tOff, tSize);
        pos += tSize;
    }

    return pos;
}

static inline u32 XlatSynthAv1Frame(const u8 *pp, const u8 *tilesBuf, u32 nNumTiles,
                                    u32 enableFilmGrain, u32 emitSeqHdr, u32 usePrivateDpb,
                                    AV1_XLAT_STATE *st,
                                    const u8 *inBuf, u32 inLen, u8 *outBuf, u32 maxOut) {
    return XlatSynthAv1FrameEx(pp, tilesBuf, nNumTiles, enableFilmGrain, emitSeqHdr,
                               usePrivateDpb, -1, st, inBuf, inLen, outBuf, maxOut);
}

#endif /* VPU_XLAT_AV1_H */
