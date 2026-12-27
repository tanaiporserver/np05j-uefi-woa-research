/*
 * vpu_xlat_hevc.h — Standalone Freestanding ARM64 HEVC Translator Helper
 * Included by vpu_c2_xlat.c after typedefs (u8, u16, u32, u64, s8, s32) and xmemset/xmemcpy.
 *
 * Provides:
 *   - XlatHevcCalcNonComvSize(): Iris35 HFI_BUFFER_NON_COMV_H265D formula
 *   - XlatSynthHevcVpsSpsPps():  ITU-T H.265 Annex-B VPS(32)+SPS(33)+PPS(34) from
 *                                DXVA_PicParams_HEVC (0xE8 B) + optional DXVA_Qmatrix_HEVC (0x3E8 B)
 *   - XlatRewriteHevcFrame():    Annex-B frame rewriter (strips incoming VPS/SPS/PPS, rewrites VCL
 *                                slice headers to pps_id=0 + inline ST/LT RPS, preserves CABAC)
 *
 * Freestanding guarantees:
 *   - ZERO floating-point/SIMD, ZERO static writable globals, ZERO libc calls
 *   - Caller-supplied buffers (streaming emulation prevention, stack frame <= 1024 B/fn)
 */
#ifndef VPU_XLAT_HEVC_H
#define VPU_XLAT_HEVC_H

static inline u16 hevc_rd16(const u8 *p) {
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}

static inline u32 hevc_rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline u32 hevc_ceil_log2(u32 v) {
    if (v <= 1U) return 0U;
    u32 n = 0U;
    u32 t = v - 1U;
    while (t > 0U) {
        n++;
        t >>= 1;
    }
    return n;
}

/* Streaming Annex-B RBSP bitstream writer (caller-supplied buffer, optional 0x03 EPB escaping) */
typedef struct {
    u8  *buf;
    u32  maxBytes;
    u32  bytePos;
    u32  bitPos;
    u8   curByte;
    u8   zeros;
    u8   escape;
    u8   overflow;
} HEVC_BS_WR;

typedef struct {
    const u8 *buf;
    u32       totalBits;
    u32       bitPos;
    u32       eof;
} HEVC_BS_RD;

static inline void hevc_wr_init(HEVC_BS_WR *w, u8 *buf, u32 maxBytes, u8 escape) {
    w->buf      = buf;
    w->maxBytes = maxBytes;
    w->bytePos  = 0U;
    w->bitPos   = 0U;
    w->curByte  = 0U;
    w->zeros    = 0U;
    w->escape   = escape;
    w->overflow = 0U;
}

static inline void hevc_wr_put_byte(HEVC_BS_WR *w, u8 b) {
    if (w->overflow) return;
    if (w->escape && w->zeros == 2U && b <= 3U) {
        if (w->bytePos >= w->maxBytes) {
            w->overflow = 1U;
            return;
        }
        w->buf[w->bytePos++] = 0x03U;
        w->zeros = 0U;
    }
    if (w->bytePos >= w->maxBytes) {
        w->overflow = 1U;
        return;
    }
    w->buf[w->bytePos++] = b;
    w->zeros = (b == 0U) ? (u8)(w->zeros + 1U) : 0U;
}

static void hevc_wr_bits(HEVC_BS_WR *w, u32 val, u32 nbits) {
    while (nbits > 0U && !w->overflow) {
        nbits--;
        u32 bit = (val >> nbits) & 1U;
        u32 shift = 7U - (w->bitPos & 7U);
        w->curByte |= (u8)(bit << shift);
        w->bitPos++;
        if ((w->bitPos & 7U) == 0U) {
            hevc_wr_put_byte(w, w->curByte);
            w->curByte = 0U;
        }
    }
}

static void hevc_wr_ue(HEVC_BS_WR *w, u32 v) {
    if (v == 0xFFFFFFFFU) {
        w->overflow = 1U;
        return;
    }
    u32 code = v + 1U;
    u32 z = 0U;
    for (u32 tmp = code; tmp > 1U; tmp >>= 1) z++;
    if (z > 0U) hevc_wr_bits(w, 0U, z);
    hevc_wr_bits(w, code, z + 1U);
}

static __attribute__((noinline)) void hevc_wr_se(HEVC_BS_WR *w, s32 v) {
    u32 code = (v > 0) ? (((u32)v << 1) - 1U) : ((0U - (u32)v) << 1);
    hevc_wr_ue(w, code);
}

/* Writes rbsp_trailing_bits() / byte_alignment(): '1' followed by '0's to byte boundary.
 * Always leaves (bitPos & 7) == 0 and zeros == 0. */
static __attribute__((noinline)) void hevc_wr_byte_align(HEVC_BS_WR *w) {
    hevc_wr_bits(w, 1U, 1U);
    u32 rem = (8U - (w->bitPos & 7U)) & 7U;
    if (rem > 0U) hevc_wr_bits(w, 0U, rem);
}

static inline void hevc_rd_init(HEVC_BS_RD *r, const u8 *buf, u32 totalBits) {
    r->buf       = buf;
    r->totalBits = totalBits;
    r->bitPos    = 0U;
    r->eof       = 0U;
}

static __attribute__((noinline)) u32 hevc_rd_bits(HEVC_BS_RD *r, u32 nbits) {
    if (nbits == 0U) return 0U;
    if (nbits > 32U || r->eof || nbits > r->totalBits - r->bitPos) {
        r->eof = 1U;
        return 0U;
    }
    u32 v = 0U;
    for (u32 i = 0U; i < nbits; i++) {
        u32 bp = r->bitPos++;
        u32 bit = ((u32)r->buf[bp >> 3] >> (7U - (bp & 7U))) & 1U;
        v = (v << 1) | bit;
    }
    return v;
}

static inline void hevc_rd_skip(HEVC_BS_RD *r, u32 nbits) {
    if (r->eof || nbits > r->totalBits - r->bitPos) {
        r->eof    = 1U;
        r->bitPos = r->totalBits;
        return;
    }
    r->bitPos += nbits;
}

static __attribute__((noinline)) u32 hevc_rd_ue(HEVC_BS_RD *r) {
    u32 z = 0U;
    while (!r->eof && z < 31U && hevc_rd_bits(r, 1U) == 0U) z++;
    if (r->eof || z >= 31U) {
        r->eof = 1U;
        return 0U;
    }
    if (z == 0U) return 0U;
    u32 suf = hevc_rd_bits(r, z);
    return ((1U << z) - 1U) + suf;
}

static s32 hevc_rd_se(HEVC_BS_RD *r) {
    u32 c = hevc_rd_ue(r);
    if (c & 1U) return (s32)((c + 1U) >> 1);
    return -(s32)(c >> 1);
}

static inline void hevc_rd_byte_align(HEVC_BS_RD *r) {
    (void)hevc_rd_bits(r, 1U);
    u32 rem = (8U - (r->bitPos & 7U)) & 7U;
    if (rem > 0U) hevc_rd_skip(r, rem);
}

static __attribute__((noinline)) u32 hevc_copy_bits(HEVC_BS_RD *r, HEVC_BS_WR *w, u32 nbits) {
    u32 v = hevc_rd_bits(r, nbits);
    hevc_wr_bits(w, v, nbits);
    return v;
}

static __attribute__((noinline)) u32 hevc_copy_ue(HEVC_BS_RD *r, HEVC_BS_WR *w) {
    u32 v = hevc_rd_ue(r);
    hevc_wr_ue(w, v);
    return v;
}

static __attribute__((noinline)) s32 hevc_copy_se(HEVC_BS_RD *r, HEVC_BS_WR *w) {
    s32 v = hevc_rd_se(r);
    hevc_wr_se(w, v);
    return v;
}

/* =========================================================================
 * 1. Iris35 HFI_BUFFER_NON_COMV_H265D size calculation
 * ========================================================================= */
static u32 XlatHevcCalcNonComvSize(u32 w, u32 h) {
    u32 aw64 = (w + 63U) & ~63U;
    u32 ah64 = (h + 63U) & ~63U;
    u32 n16  = (aw64 >> 4) * (ah64 >> 4);
    u32 s    = (n16 * 32U + 255U) & ~255U;
    if (s > 1201U) s = 1201U;
    u32 bse  = 2U * s * 64U;
    u32 vpp  = 2U * ((s + 3U) & ~3U) * 256U;
    if (vpp > 0x100000U) vpp = 0x100000U;
    return (((bse + 255U) & ~255U) + ((vpp + 255U) & ~255U) +
            ((4U * n16 + 255U) & ~255U) + 0x1EC00U + 255U) & ~255U;
}

/* =========================================================================
 * 2. Synthesize Annex-B VPS(32) + SPS(33) + PPS(34) from DXVA_PicParams_HEVC
 * ========================================================================= */
static u32 hevc_begin_nal(HEVC_BS_WR *w, u8 *out, u32 maxOut, u8 hdr0, u8 hdr1) {
    if (maxOut < 6U) {
        hevc_wr_init(w, out, 0U, 1U);
        w->overflow = 1U;
        return 0U;
    }
    out[0] = 0x00U;
    out[1] = 0x00U;
    out[2] = 0x00U;
    out[3] = 0x01U;
    out[4] = hdr0;
    out[5] = hdr1;
    hevc_wr_init(w, out + 6U, maxOut - 6U, 1U);
    return 6U;
}

static void hevc_put_ptl(HEVC_BS_WR *w, u32 profileIdc, u32 levelIdc) {
    hevc_wr_bits(w, 0U, 2U);                        /* general_profile_space */
    hevc_wr_bits(w, 0U, 1U);                        /* general_tier_flag (Main) */
    hevc_wr_bits(w, profileIdc, 5U);                /* 1=Main, 2=Main10 */
    hevc_wr_bits(w, (1U << (31U - profileIdc)), 32U); /* general_profile_compatibility_flag */
    hevc_wr_bits(w, 1U, 1U);                        /* general_progressive_source_flag */
    hevc_wr_bits(w, 0U, 1U);                        /* general_interlaced_source_flag */
    hevc_wr_bits(w, 0U, 1U);                        /* general_non_packed_constraint_flag */
    hevc_wr_bits(w, 1U, 1U);                        /* general_frame_only_constraint_flag */
    hevc_wr_bits(w, 0U, 22U);                       /* general_reserved_zero_44bits hi */
    hevc_wr_bits(w, 0U, 22U);                       /* general_reserved_zero_44bits lo */
    hevc_wr_bits(w, levelIdc, 8U);                  /* 153=L5.1, 186=L6.2 */
}

/* ITU-T H.265 7.3.4 scaling_list_data() from DXVA_Qmatrix_HEVC (0x3E8 B, diagonal scan order) */
static __attribute__((noinline)) void hevc_put_scaling_list_data(HEVC_BS_WR *w, const u8 *qm) {
    for (u32 sizeId = 0U; sizeId < 4U; sizeId++) {
        u32 step    = (sizeId == 3U) ? 3U : 1U;
        u32 coefNum = (sizeId == 0U) ? 16U : 64U;
        for (u32 matrixId = 0U; matrixId < 6U; matrixId += step) {
            hevc_wr_bits(w, 1U, 1U); /* scaling_list_pred_mode_flag = 1 (explicit) */
            u32 nextCoef = 8U;
            const u8 *listPtr;
            if (sizeId == 0U) {
                listPtr = qm + 0x000U + matrixId * 16U;
            } else if (sizeId == 1U) {
                listPtr = qm + 0x060U + matrixId * 64U;
            } else if (sizeId == 2U) {
                listPtr = qm + 0x1E0U + matrixId * 64U;
                u32 dc = qm[0x3E0U + matrixId];
                if (dc == 0U) dc = 1U;
                hevc_wr_se(w, (s32)dc - 8);
                nextCoef = dc;
            } else {
                u32 idx = (matrixId == 0U) ? 0U : 1U;
                listPtr = qm + 0x360U + idx * 64U;
                u32 dc = qm[0x3E6U + idx];
                if (dc == 0U) dc = 1U;
                hevc_wr_se(w, (s32)dc - 8);
                nextCoef = dc;
            }
            for (u32 i = 0U; i < coefNum && !w->overflow; i++) {
                u32 target = listPtr[i];
                if (target == 0U) target = 1U;
                s32 delta = (s32)target - (s32)nextCoef;
                if (delta > 127) delta -= 256;
                else if (delta < -128) delta += 256;
                hevc_wr_se(w, delta);
                nextCoef = target;
            }
        }
    }
}

static u32 XlatSynthHevcVpsSpsPps(const u8 *pp, const u8 *qmatrix, u32 dispW, u32 dispH, u8 *outBuf, u32 maxOut) {
    if (!pp || !outBuf || maxOut < 24U) return 0U;

    u16 wMinCb     = hevc_rd16(pp + 0x00U);
    u16 hMinCb     = hevc_rd16(pp + 0x02U);
    u16 fmtFl      = hevc_rd16(pp + 0x04U);
    u32 chroma     = fmtFl & 3U;
    u32 sepCol     = (fmtFl >> 2) & 1U;
    u32 bdL        = (fmtFl >> 3) & 7U;
    u32 bdC        = (fmtFl >> 6) & 7U;
    u32 log2Poc    = (fmtFl >> 9) & 0xFU;
    u32 noReorder  = (fmtFl >> 13) & 1U;
    u32 maxDec     = (u32)pp[0x07U] & 0xFU;
    u32 maxReorder = noReorder ? 0U : maxDec;
    u32 log2Cb     = (u32)pp[0x08U] & 3U;
    u32 diffCb     = (u32)pp[0x09U] & 3U;
    u32 log2Tb     = (u32)pp[0x0AU] & 3U;
    u32 diffTb     = (u32)pp[0x0BU] & 3U;
    u32 maxDepI    = (u32)pp[0x0CU] & 7U;
    u32 maxDepA    = (u32)pp[0x0DU] & 7U;
    u32 numL0      = (u32)pp[0x10U] & 0xFU;
    u32 numL1      = (u32)pp[0x11U] & 0xFU;
    s32 initQp     = (s32)(s8)pp[0x12U];
    u32 toolFl     = hevc_rd32(pp + 0x18U);
    u32 picFl      = hevc_rd32(pp + 0x1CU);
    s32 cbQp       = (s32)(s8)pp[0x20U];
    s32 crQp       = (s32)(s8)pp[0x21U];
    u32 nTileC     = (u32)pp[0x22U];
    u32 nTileR     = (u32)pp[0x23U];
    u32 diffCuQ    = (u32)pp[0x74U] & 3U;
    s32 betaD2     = (s32)(s8)pp[0x75U];
    s32 tcD2       = (s32)(s8)pp[0x76U];
    u32 parMrg     = (u32)pp[0x77U] & 7U;

    u32 picW       = (u32)wMinCb << (log2Cb + 3U);
    u32 picH       = (u32)hMinCb << (log2Cb + 3U);
    u32 profIdc    = (bdL >= 2U || bdC >= 2U) ? 2U : 1U;
    u32 levelIdc   = ((u64)picW * (u64)picH > (u64)(4096U * 2304U)) ? 186U : 153U;

    HEVC_BS_WR w;
    u32 pos = 0U;

    /* --- VPS (NAL type 32, H.265 7.3.2.1) --- */
    pos += hevc_begin_nal(&w, outBuf + pos, maxOut - pos, (u8)(32U << 1), 0x01U);
    hevc_wr_bits(&w, 0U, 4U);        /* vps_video_parameter_set_id */
    hevc_wr_bits(&w, 3U, 2U);        /* vps_base_layer_internal/available_flag */
    hevc_wr_bits(&w, 0U, 6U);        /* vps_max_layers_minus1 */
    hevc_wr_bits(&w, 0U, 3U);        /* vps_max_sub_layers_minus1 */
    hevc_wr_bits(&w, 1U, 1U);        /* vps_temporal_id_nesting_flag */
    hevc_wr_bits(&w, 0xFFFFU, 16U);  /* vps_reserved_0xffff_16bits */
    hevc_put_ptl(&w, profIdc, levelIdc);
    hevc_wr_bits(&w, 0U, 1U);        /* vps_sub_layer_ordering_info_present_flag */
    hevc_wr_ue(&w, maxDec);          /* vps_max_dec_pic_buffering_minus1[0] */
    hevc_wr_ue(&w, maxReorder);      /* vps_max_num_reorder_pics[0] */
    hevc_wr_ue(&w, 0U);              /* vps_max_latency_increase_plus1[0] */
    hevc_wr_bits(&w, 0U, 6U);        /* vps_max_layer_id */
    hevc_wr_ue(&w, 0U);              /* vps_num_layer_sets_minus1 */
    hevc_wr_bits(&w, 0U, 1U);        /* vps_timing_info_present_flag */
    hevc_wr_bits(&w, 0U, 1U);        /* vps_extension_flag */
    hevc_wr_byte_align(&w);
    if (w.overflow) return 0U;
    pos += w.bytePos;

    /* --- SPS (NAL type 33, H.265 7.3.2.2.1) --- */
    pos += hevc_begin_nal(&w, outBuf + pos, maxOut - pos, (u8)(33U << 1), 0x01U);
    hevc_wr_bits(&w, 0U, 4U);        /* sps_video_parameter_set_id */
    hevc_wr_bits(&w, 0U, 3U);        /* sps_max_sub_layers_minus1 */
    hevc_wr_bits(&w, 1U, 1U);        /* sps_temporal_id_nesting_flag */
    hevc_put_ptl(&w, profIdc, levelIdc);
    hevc_wr_ue(&w, 0U);              /* sps_seq_parameter_set_id */
    hevc_wr_ue(&w, chroma);
    if (chroma == 3U) hevc_wr_bits(&w, sepCol, 1U);
    hevc_wr_ue(&w, picW);
    hevc_wr_ue(&w, picH);
    {
        u32 subW = (chroma == 1U || chroma == 2U) ? 2U : 1U;
        u32 subH = (chroma == 1U) ? 2U : 1U;
        u32 needCrop = ((dispW > 0U && dispW < picW) || (dispH > 0U && dispH < picH)) ? 1U : 0U;
        hevc_wr_bits(&w, needCrop, 1U);  /* conformance_window_flag */
        if (needCrop) {
            u32 winR = (dispW > 0U && dispW < picW) ? ((picW - dispW) / subW) : 0U;
            u32 winB = (dispH > 0U && dispH < picH) ? ((picH - dispH) / subH) : 0U;
            hevc_wr_ue(&w, 0U);          /* conf_win_left_offset */
            hevc_wr_ue(&w, winR);        /* conf_win_right_offset */
            hevc_wr_ue(&w, 0U);          /* conf_win_top_offset */
            hevc_wr_ue(&w, winB);        /* conf_win_bottom_offset */
        }
    }
    hevc_wr_ue(&w, bdL);
    hevc_wr_ue(&w, bdC);
    hevc_wr_ue(&w, log2Poc);
    hevc_wr_bits(&w, 0U, 1U);        /* sps_sub_layer_ordering_info_present_flag */
    hevc_wr_ue(&w, maxDec);          /* sps_max_dec_pic_buffering_minus1[0] */
    hevc_wr_ue(&w, maxReorder);      /* sps_max_num_reorder_pics[0] */
    hevc_wr_ue(&w, 0U);              /* sps_max_latency_increase_plus1[0] */
    hevc_wr_ue(&w, log2Cb);
    hevc_wr_ue(&w, diffCb);
    hevc_wr_ue(&w, log2Tb);
    hevc_wr_ue(&w, diffTb);
    hevc_wr_ue(&w, maxDepI);
    hevc_wr_ue(&w, maxDepA);
    u32 scalingEn = toolFl & 1U;
    hevc_wr_bits(&w, scalingEn, 1U); /* scaling_list_enabled_flag */
    if (scalingEn) {
        if (qmatrix) {
            hevc_wr_bits(&w, 1U, 1U); /* sps_scaling_list_data_present_flag */
            hevc_put_scaling_list_data(&w, qmatrix);
        } else {
            hevc_wr_bits(&w, 0U, 1U); /* spec default scaling lists */
        }
    }
    hevc_wr_bits(&w, (toolFl >> 1) & 1U, 1U);  /* amp_enabled_flag */
    hevc_wr_bits(&w, (toolFl >> 2) & 1U, 1U);  /* sample_adaptive_offset_enabled_flag */
    u32 pcmEn = (toolFl >> 3) & 1U;
    hevc_wr_bits(&w, pcmEn, 1U);               /* pcm_enabled_flag */
    if (pcmEn) {
        hevc_wr_bits(&w, (toolFl >> 4) & 0xFU, 4U);  /* pcm_sample_bit_depth_luma_minus1 */
        hevc_wr_bits(&w, (toolFl >> 8) & 0xFU, 4U);  /* pcm_sample_bit_depth_chroma_minus1 */
        hevc_wr_ue(&w, (toolFl >> 12) & 3U);         /* log2_min_pcm_luma_cb_size_minus3 */
        hevc_wr_ue(&w, (toolFl >> 14) & 3U);         /* log2_diff_max_min_pcm_luma_cb_size */
        hevc_wr_bits(&w, (toolFl >> 16) & 1U, 1U);   /* pcm_loop_filter_disabled_flag */
    }
    hevc_wr_ue(&w, 0U);                        /* num_short_term_ref_pic_sets = 0 */
    u32 ltRefPres = (toolFl >> 17) & 1U;
    hevc_wr_bits(&w, ltRefPres, 1U);           /* long_term_ref_pics_present_flag */
    if (ltRefPres) {
        hevc_wr_ue(&w, 0U);                    /* num_long_term_ref_pics_sps = 0 */
    }
    hevc_wr_bits(&w, (toolFl >> 18) & 1U, 1U); /* sps_temporal_mvp_enabled_flag */
    hevc_wr_bits(&w, (toolFl >> 19) & 1U, 1U); /* strong_intra_smoothing_enabled_flag */
    hevc_wr_bits(&w, 0U, 1U);                  /* vui_parameters_present_flag */
    hevc_wr_bits(&w, 0U, 1U);                  /* sps_extension_present_flag */
    hevc_wr_byte_align(&w);
    if (w.overflow) return 0U;
    pos += w.bytePos;

    /* --- PPS (NAL type 34, H.265 7.3.2.3.1) --- */
    pos += hevc_begin_nal(&w, outBuf + pos, maxOut - pos, (u8)(34U << 1), 0x01U);
    hevc_wr_ue(&w, 0U);                        /* pps_pic_parameter_set_id */
    hevc_wr_ue(&w, 0U);                        /* pps_seq_parameter_set_id */
    hevc_wr_bits(&w, (toolFl >> 20) & 1U, 1U); /* dependent_slice_segments_enabled_flag */
    hevc_wr_bits(&w, (toolFl >> 21) & 1U, 1U); /* output_flag_present_flag */
    hevc_wr_bits(&w, (toolFl >> 22) & 7U, 3U); /* num_extra_slice_header_bits */
    hevc_wr_bits(&w, (toolFl >> 25) & 1U, 1U); /* sign_data_hiding_enabled_flag */
    hevc_wr_bits(&w, (toolFl >> 26) & 1U, 1U); /* cabac_init_present_flag */
    hevc_wr_ue(&w, numL0);
    hevc_wr_ue(&w, numL1);
    hevc_wr_se(&w, initQp);
    hevc_wr_bits(&w, (picFl >> 0) & 1U, 1U);   /* constrained_intra_pred_flag */
    hevc_wr_bits(&w, (picFl >> 1) & 1U, 1U);   /* transform_skip_enabled_flag */
    u32 cuQpDelta = (picFl >> 2) & 1U;
    hevc_wr_bits(&w, cuQpDelta, 1U);
    if (cuQpDelta) hevc_wr_ue(&w, diffCuQ);
    hevc_wr_se(&w, cbQp);
    hevc_wr_se(&w, crQp);
    hevc_wr_bits(&w, (picFl >> 3) & 1U, 1U);   /* pps_slice_chroma_qp_offsets_present_flag */
    hevc_wr_bits(&w, (picFl >> 4) & 1U, 1U);   /* weighted_pred_flag */
    hevc_wr_bits(&w, (picFl >> 5) & 1U, 1U);   /* weighted_bipred_flag */
    hevc_wr_bits(&w, (picFl >> 6) & 1U, 1U);   /* transquant_bypass_enabled_flag */
    u32 tilesEn = (picFl >> 7) & 1U;
    hevc_wr_bits(&w, tilesEn, 1U);
    hevc_wr_bits(&w, (picFl >> 8) & 1U, 1U);   /* entropy_coding_sync_enabled_flag */
    if (tilesEn) {
        u32 uni = (picFl >> 9) & 1U;
        u32 tc  = nTileC;
        u32 tr  = nTileR;
        if (!uni && tc > 19U) tc = 19U;
        if (!uni && tr > 21U) tr = 21U;
        hevc_wr_ue(&w, tc);
        hevc_wr_ue(&w, tr);
        hevc_wr_bits(&w, uni, 1U);
        if (!uni) {
            for (u32 i = 0U; i < tc; i++)
                hevc_wr_ue(&w, hevc_rd16(pp + 0x24U + i * 2U));
            for (u32 i = 0U; i < tr; i++)
                hevc_wr_ue(&w, hevc_rd16(pp + 0x4AU + i * 2U));
        }
        hevc_wr_bits(&w, (picFl >> 10) & 1U, 1U); /* loop_filter_across_tiles_enabled_flag */
    }
    hevc_wr_bits(&w, (picFl >> 11) & 1U, 1U);  /* pps_loop_filter_across_slices_enabled_flag */
    hevc_wr_bits(&w, 1U, 1U);                  /* deblocking_filter_control_present_flag */
    hevc_wr_bits(&w, (picFl >> 12) & 1U, 1U);  /* deblocking_filter_override_enabled_flag */
    u32 dbfDis = (picFl >> 13) & 1U;
    hevc_wr_bits(&w, dbfDis, 1U);              /* pps_deblocking_filter_disabled_flag */
    if (!dbfDis) {
        hevc_wr_se(&w, betaD2);
        hevc_wr_se(&w, tcD2);
    }
    hevc_wr_bits(&w, 0U, 1U);                  /* pps_scaling_list_data_present_flag */
    hevc_wr_bits(&w, (picFl >> 14) & 1U, 1U);  /* lists_modification_present_flag */
    hevc_wr_ue(&w, parMrg);                    /* log2_parallel_merge_level_minus2 */
    hevc_wr_bits(&w, (picFl >> 15) & 1U, 1U);  /* slice_segment_header_extension_present_flag */
    hevc_wr_bits(&w, 0U, 1U);                  /* pps_extension_present_flag */
    hevc_wr_byte_align(&w);
    if (w.overflow) return 0U;
    pos += w.bytePos;

    return pos;
}

/* =========================================================================
 * 3. Frame Annex-B Scanner + Slice Header Rewriter
 * ========================================================================= */

/* Unescape up to maxRbsp RBSP bytes from NAL payload pay[0..payLen). */
static u32 hevc_unescape_prefix(const u8 *pay, u32 payLen, u8 *rbsp, u32 maxRbsp) {
    u32 raw = 0U, out = 0U;
    u8 zeros = 0U;
    while (raw < payLen && out < maxRbsp) {
        u8 b = pay[raw++];
        if (zeros == 2U && b == 0x03U) {
            zeros = 0U;
            continue;
        }
        rbsp[out++] = b;
        zeros = (b == 0U) ? (u8)(zeros + 1U) : 0U;
    }
    return out;
}

/* Map an RBSP byte count back to the exact byte offset in escaped payload pay[0..payLen).
 * Also returns trailing 0x00 count in *outZeros right before the returned raw offset. */
static u32 hevc_rbsp_to_raw_pos(const u8 *pay, u32 payLen, u32 rbspBytes, u8 *outZeros) {
    u32 raw = 0U, cnt = 0U;
    u8 zeros = 0U;
    while (raw < payLen && cnt < rbspBytes) {
        u8 b = pay[raw++];
        if (zeros == 2U && b == 0x03U) {
            zeros = 0U;
            continue;
        }
        cnt++;
        zeros = (b == 0U) ? (u8)(zeros + 1U) : 0U;
    }
    if (outZeros) *outZeros = zeros;
    return raw;
}

/* Skip input short-term RPS in slice_segment_header() (after short_term_ref_pic_set_sps_flag). */
static void hevc_skip_in_st_rps(HEVC_BS_RD *rd, const u8 *pp, u32 stRpsSpsFlag) {
    u32 numStRps      = (u32)pp[0x0EU];
    u32 numDeltaRef   = (u32)pp[0x13U]; /* ucNumDeltaPocsOfRefRpsIdx */
    u32 wNumBitsStRps = (u32)hevc_rd16(pp + 0x14U);

    if (stRpsSpsFlag) {
        if (numStRps > 1U) hevc_rd_skip(rd, hevc_ceil_log2(numStRps));
        return;
    }

    /* Inline st_ref_pic_set(numStRps) (H.265 7.3.7).
     * Parsing RBSP directly is immune to Microsoft-vs-FFmpeg EPB-counting differences
     * in wNumBitsForShortTermRPSInSlice, with wNumBitsStRps fallback if ucNumDeltaPocsOfRefRpsIdx
     * was omitted by a synthetic caller. */
    u32 interPred = (numStRps != 0U) ? hevc_rd_bits(rd, 1U) : 0U;
    if (interPred) {
        if (numDeltaRef == 0U && wNumBitsStRps > 1U) {
            hevc_rd_skip(rd, wNumBitsStRps - 1U);
            return;
        }
        (void)hevc_rd_ue(rd);        /* delta_idx_minus1 */
        (void)hevc_rd_bits(rd, 1U);  /* delta_rps_sign */
        (void)hevc_rd_ue(rd);        /* abs_delta_rps_minus1 */
        for (u32 j = 0U; j <= numDeltaRef && !rd->eof; j++) {
            u32 used = hevc_rd_bits(rd, 1U);
            if (!used) (void)hevc_rd_bits(rd, 1U);
        }
    } else {
        u32 nNeg = hevc_rd_ue(rd);
        u32 nPos = hevc_rd_ue(rd);
        for (u32 i = 0U; i < nNeg && !rd->eof; i++) {
            (void)hevc_rd_ue(rd);
            (void)hevc_rd_bits(rd, 1U);
        }
        for (u32 i = 0U; i < nPos && !rd->eof; i++) {
            (void)hevc_rd_ue(rd);
            (void)hevc_rd_bits(rd, 1U);
        }
    }
}

/* Emit inline st_ref_pic_set(0) with short_term_ref_pic_set_sps_flag = 0 from DXVA_PicParams_HEVC.
 * Returns count of short-term references used by current picture (for NumPicTotalCurr). */
static __attribute__((noinline)) u32 hevc_emit_st_rps(HEVC_BS_WR *wr, const u8 *pp) {
    s32       currPoc  = (s32)hevc_rd32(pp + 0x78U);
    const u8 *refList  = pp + 0x7CU;
    const u8 *pocRaw   = pp + 0x8CU;
    const u8 *stBefore = pp + 0xC8U;
    const u8 *stAfter  = pp + 0xD0U;

    u32 negD[15], posD[15];
    u8  negU[15], posU[15];
    u32 nNeg = 0U, nPos = 0U;

    for (u32 i = 0U; i < 15U; i++) {
        u8 entry = refList[i];
        if ((entry & 0x7FU) == 0x7FU || (entry & 0x80U) != 0U) continue;
        u8 used = 0U;
        for (u32 k = 0U; k < 8U; k++) {
            if (stBefore[k] == (u8)i || stAfter[k] == (u8)i) {
                used = 1U;
                break;
            }
        }
        s32 poc = (s32)hevc_rd32(pocRaw + i * 4U);
        if (poc < currPoc) {
            u32 ad = (u32)currPoc - (u32)poc;
            /* Insertion sort ascending by absDelta (descending POC) */
            u32 j = nNeg;
            while (j > 0U && negD[j - 1U] > ad) {
                negD[j] = negD[j - 1U];
                negU[j] = negU[j - 1U];
                j--;
            }
            if (j > 0U && negD[j - 1U] == ad) {
                negU[j - 1U] |= used;
            } else {
                negD[j] = ad;
                negU[j] = used;
                nNeg++;
            }
        } else if (poc > currPoc) {
            u32 ad = (u32)poc - (u32)currPoc;
            /* Insertion sort ascending by delta (ascending POC) */
            u32 j = nPos;
            while (j > 0U && posD[j - 1U] > ad) {
                posD[j] = posD[j - 1U];
                posU[j] = posU[j - 1U];
                j--;
            }
            if (j > 0U && posD[j - 1U] == ad) {
                posU[j - 1U] |= used;
            } else {
                posD[j] = ad;
                posU[j] = used;
                nPos++;
            }
        }
    }

    hevc_wr_bits(wr, 0U, 1U); /* short_term_ref_pic_set_sps_flag = 0 */
    hevc_wr_ue(wr, nNeg);
    hevc_wr_ue(wr, nPos);

    u32 usedCnt = 0U;
    u32 prev = 0U;
    for (u32 i = 0U; i < nNeg; i++) {
        u32 step = negD[i] - prev;
        hevc_wr_ue(wr, step - 1U);
        hevc_wr_bits(wr, negU[i], 1U);
        if (negU[i]) usedCnt++;
        prev = negD[i];
    }
    prev = 0U;
    for (u32 i = 0U; i < nPos; i++) {
        u32 step = posD[i] - prev;
        hevc_wr_ue(wr, step - 1U);
        hevc_wr_bits(wr, posU[i], 1U);
        if (posU[i]) usedCnt++;
        prev = posD[i];
    }
    return usedCnt;
}

/* Copy or inline-rewrite long-term RPS (H.265 7.3.6.1).
 * Returns count of long-term references used by current picture (for NumPicTotalCurr). */
static __attribute__((noinline)) u32 hevc_rewrite_lt_rps(HEVC_BS_RD *rd, HEVC_BS_WR *wr, const u8 *pp, u32 pocLsbBits) {
    u32 numLtSps = (u32)pp[0x0FU];
    u32 usedCnt  = 0U;

    if (numLtSps == 0U) {
        /* Both original and synthesized SPS have num_long_term_ref_pics_sps == 0: copy verbatim */
        u32 numLtPics = hevc_copy_ue(rd, wr);
        for (u32 i = 0U; i < numLtPics && !rd->eof && !wr->overflow; i++) {
            (void)hevc_copy_bits(rd, wr, pocLsbBits);
            u32 used = hevc_copy_bits(rd, wr, 1U);
            if (used) usedCnt++;
            u32 dMsbPres = hevc_copy_bits(rd, wr, 1U);
            if (dMsbPres) (void)hevc_copy_ue(rd, wr);
        }
        return usedCnt;
    }

    /* Skip original SPS-indexed + slice LT entries */
    u32 inNumLtSps  = hevc_rd_ue(rd);
    u32 inNumLtPics = hevc_rd_ue(rd);
    u32 ltIdxBits   = (numLtSps > 1U) ? hevc_ceil_log2(numLtSps) : 0U;
    u32 inTotal     = inNumLtSps + inNumLtPics;
    for (u32 i = 0U; i < inTotal && !rd->eof; i++) {
        if (i < inNumLtSps) {
            if (ltIdxBits > 0U) hevc_rd_skip(rd, ltIdxBits);
        } else {
            hevc_rd_skip(rd, pocLsbBits + 1U);
        }
        u32 dMsbPres = hevc_rd_bits(rd, 1U);
        if (dMsbPres) (void)hevc_rd_ue(rd);
    }

    /* Emit inline LT refs from DXVA_PicParams_HEVC (synthesized SPS has num_long_term_ref_pics_sps = 0) */
    s32       currPoc = (s32)hevc_rd32(pp + 0x78U);
    const u8 *refList = pp + 0x7CU;
    const u8 *pocRaw  = pp + 0x8CU;
    const u8 *ltCurr  = pp + 0xD8U;
    u32       lsbMask = (1U << pocLsbBits) - 1U;
    s32       currMsb = currPoc - (s32)((u32)currPoc & lsbMask);

    u32 ltLsb[15], ltMsbCyc[15];
    u8  ltUsed[15];
    u32 nLt = 0U;
    for (u32 i = 0U; i < 15U; i++) {
        u8 entry = refList[i];
        if ((entry & 0x7FU) == 0x7FU || (entry & 0x80U) == 0U) continue;
        u8 used = 0U;
        for (u32 k = 0U; k < 8U; k++) {
            if (ltCurr[k] == (u8)i) {
                used = 1U;
                break;
            }
        }
        s32 poc    = (s32)hevc_rd32(pocRaw + i * 4U);
        u32 lsb    = (u32)poc & lsbMask;
        s32 pocMsb = poc - (s32)lsb;
        s32 diff   = (currMsb - pocMsb) >> pocLsbBits;
        ltLsb[nLt]    = lsb;
        ltMsbCyc[nLt] = (diff >= 0) ? (u32)diff : 0U;
        ltUsed[nLt]   = used;
        nLt++;
    }

    hevc_wr_ue(wr, nLt);
    for (u32 i = 0U; i < nLt && !wr->overflow; i++) {
        hevc_wr_bits(wr, ltLsb[i], pocLsbBits);
        hevc_wr_bits(wr, ltUsed[i], 1U);
        if (ltUsed[i]) usedCnt++;
        u32 prevCyc = (i > 0U && ltLsb[i] == ltLsb[i - 1U]) ? ltMsbCyc[i - 1U] : 0U;
        if (ltMsbCyc[i] != 0U || (i > 0U && ltLsb[i] == ltLsb[i - 1U])) {
            u32 delta = (ltMsbCyc[i] >= prevCyc) ? (ltMsbCyc[i] - prevCyc) : 0U;
            hevc_wr_bits(wr, 1U, 1U);
            hevc_wr_ue(wr, delta);
        } else {
            hevc_wr_bits(wr, 0U, 1U);
        }
    }
    return usedCnt;
}

/* Copy ITU-T H.265 7.3.6.3 pred_weight_table() */
static __attribute__((noinline)) void hevc_copy_pred_weight_table(HEVC_BS_RD *rd, HEVC_BS_WR *wr,
                                        u32 sliceType, u32 chromaArrayType,
                                        u32 numL0Act, u32 numL1Act) {
    (void)hevc_copy_ue(rd, wr); /* luma_log2_weight_denom */
    if (chromaArrayType != 0U) (void)hevc_copy_se(rd, wr); /* delta_chroma_log2_weight_denom */

    u32 n0 = (numL0Act < 15U) ? (numL0Act + 1U) : 15U;
    u32 lw0 = 0U, cw0 = 0U;
    for (u32 i = 0U; i < n0; i++)
        if (hevc_copy_bits(rd, wr, 1U)) lw0 |= (1U << i);
    if (chromaArrayType != 0U) {
        for (u32 i = 0U; i < n0; i++)
            if (hevc_copy_bits(rd, wr, 1U)) cw0 |= (1U << i);
    }
    for (u32 i = 0U; i < n0 && !rd->eof && !wr->overflow; i++) {
        if (lw0 & (1U << i)) {
            (void)hevc_copy_se(rd, wr);
            (void)hevc_copy_se(rd, wr);
        }
        if (cw0 & (1U << i)) {
            (void)hevc_copy_se(rd, wr);
            (void)hevc_copy_se(rd, wr);
            (void)hevc_copy_se(rd, wr);
            (void)hevc_copy_se(rd, wr);
        }
    }

    if (sliceType == 0U) { /* B slice */
        u32 n1 = (numL1Act < 15U) ? (numL1Act + 1U) : 15U;
        u32 lw1 = 0U, cw1 = 0U;
        for (u32 i = 0U; i < n1; i++)
            if (hevc_copy_bits(rd, wr, 1U)) lw1 |= (1U << i);
        if (chromaArrayType != 0U) {
            for (u32 i = 0U; i < n1; i++)
                if (hevc_copy_bits(rd, wr, 1U)) cw1 |= (1U << i);
        }
        for (u32 i = 0U; i < n1 && !rd->eof && !wr->overflow; i++) {
            if (lw1 & (1U << i)) {
                (void)hevc_copy_se(rd, wr);
                (void)hevc_copy_se(rd, wr);
            }
            if (cw1 & (1U << i)) {
                (void)hevc_copy_se(rd, wr);
                (void)hevc_copy_se(rd, wr);
                (void)hevc_copy_se(rd, wr);
                (void)hevc_copy_se(rd, wr);
            }
        }
    }
}

/* Rewrite one VCL slice NAL unit (pay = escaped bytes after 2-byte NAL header).
 * Emits 00 00 00 01 + 2-byte NAL header + rewritten header + raw escaped CABAC tail. */
static __attribute__((noinline)) u32 hevc_rewrite_slice_nal(const u8 *pp, u8 hdr0, u8 hdr1,
                                  const u8 *pay, u32 payLen,
                                  u8 *outBuf, u32 maxOut,
                                  u8 *rbsp, u32 rbspCap) {
    if (!rbsp || rbspCap < 512U) return 0U;
    u32 rbspLen = hevc_unescape_prefix(pay, payLen, rbsp, rbspCap);
    if (rbspLen == 0U) return 0U;

    u32 nalType = ((u32)hdr0 >> 1) & 0x3FU;
    /* Synthesized VPS/SPS declares max_sub_layers_minus1 = 0 -> clamp nuh_temporal_id_plus1 = 1 */
    u8 outHdr1 = (u8)((hdr1 & 0xF8U) | 0x01U);

    HEVC_BS_RD rd;
    HEVC_BS_WR wr;
    hevc_rd_init(&rd, rbsp, rbspLen * 8U);
    u32 hdrBytes = hevc_begin_nal(&wr, outBuf, maxOut, hdr0, outHdr1);
    if (wr.overflow) return 0U;

    u16 wMinCb  = hevc_rd16(pp + 0x00U);
    u16 hMinCb  = hevc_rd16(pp + 0x02U);
    u16 fmtFl   = hevc_rd16(pp + 0x04U);
    u32 chroma  = fmtFl & 3U;
    u32 sepCol  = (fmtFl >> 2) & 1U;
    u32 log2Poc = (fmtFl >> 9) & 0xFU;
    u32 log2Cb  = (u32)pp[0x08U] & 3U;
    u32 diffCb  = (u32)pp[0x09U] & 3U;
    u32 numL0Df = (u32)pp[0x10U] & 0xFU;
    u32 numL1Df = (u32)pp[0x11U] & 0xFU;
    u32 toolFl  = hevc_rd32(pp + 0x18U);
    u32 picFl   = hevc_rd32(pp + 0x1CU);

    u32 saoEn    = (toolFl >> 2) & 1U;
    u32 ltPres   = (toolFl >> 17) & 1U;
    u32 tmvpEn   = (toolFl >> 18) & 1U;
    u32 depSlEn  = (toolFl >> 20) & 1U;
    u32 outFlPr  = (toolFl >> 21) & 1U;
    u32 extraHdr = (toolFl >> 22) & 7U;
    u32 cabacPr  = (toolFl >> 26) & 1U;

    u32 slChQpPr = (picFl >> 3) & 1U;
    u32 wpFlag   = (picFl >> 4) & 1U;
    u32 wbpFlag  = (picFl >> 5) & 1U;
    u32 tilesEn  = (picFl >> 7) & 1U;
    u32 wppEn    = (picFl >> 8) & 1U;
    u32 lfAcSl   = (picFl >> 11) & 1U;
    u32 dbfOvEn  = (picFl >> 12) & 1U;
    u32 dbfDis   = (picFl >> 13) & 1U;
    u32 listMod  = (picFl >> 14) & 1U;
    u32 shExtPr  = (picFl >> 15) & 1U;

    u32 log2Ctb         = log2Cb + 3U + diffCb;
    u32 picW            = (u32)wMinCb << (log2Cb + 3U);
    u32 picH            = (u32)hMinCb << (log2Cb + 3U);
    u32 ctbSz           = 1U << log2Ctb;
    u32 picSizeInCtbsY  = ((picW + ctbSz - 1U) >> log2Ctb) * ((picH + ctbSz - 1U) >> log2Ctb);
    u32 chromaArrayType = (sepCol && chroma == 3U) ? 0U : chroma;

    /* --- H.265 7.3.6.1 slice_segment_header() --- */
    u32 firstSlice = hevc_copy_bits(&rd, &wr, 1U);
    if (nalType >= 16U && nalType <= 23U) {
        (void)hevc_copy_bits(&rd, &wr, 1U); /* no_output_of_prior_pics_flag */
    }
    (void)hevc_rd_ue(&rd); /* slice_pic_parameter_set_id -> forced to 0 */
    hevc_wr_ue(&wr, 0U);

    u32 depSlice = 0U;
    if (!firstSlice) {
        if (depSlEn) depSlice = hevc_copy_bits(&rd, &wr, 1U);
        u32 addrBits = hevc_ceil_log2(picSizeInCtbsY);
        if (addrBits > 0U) (void)hevc_copy_bits(&rd, &wr, addrBits);
    }

    if (!depSlice) {
        if (extraHdr > 0U) (void)hevc_copy_bits(&rd, &wr, extraHdr);
        u32 sliceType = hevc_copy_ue(&rd, &wr); /* 0=B, 1=P, 2=I */
        if (outFlPr) (void)hevc_copy_bits(&rd, &wr, 1U);
        if (sepCol && chroma == 3U) (void)hevc_copy_bits(&rd, &wr, 2U);

        u32 numPicTotalCurr = 0U;
        u32 sliceTmvpEn     = 0U;
        if (nalType != 19U && nalType != 20U) {
            u32 pocLsbBits = log2Poc + 4U;
            (void)hevc_copy_bits(&rd, &wr, pocLsbBits);

            u32 stRpsSpsFlag = hevc_rd_bits(&rd, 1U);
            hevc_skip_in_st_rps(&rd, pp, stRpsSpsFlag);
            numPicTotalCurr += hevc_emit_st_rps(&wr, pp);

            if (ltPres) {
                numPicTotalCurr += hevc_rewrite_lt_rps(&rd, &wr, pp, pocLsbBits);
            }
            if (tmvpEn) {
                sliceTmvpEn = hevc_copy_bits(&rd, &wr, 1U);
            }
        }

        /* Fast path when bit shift mod 8 == 0 AND trailing-zero EPB state matches */
        if (!rd.eof && !wr.overflow && (((wr.bitPos - rd.bitPos) & 7U) == 0U)) {
            u32 rem = (8U - (rd.bitPos & 7U)) & 7U;
            u32 nextRbspByte = (rd.bitPos + rem) >> 3;
            u8  inZeros = 0U;
            u32 rawPos  = hevc_rbsp_to_raw_pos(pay, payLen, nextRbspByte, &inZeros);
            u8  canFast = 0U;
            if (rem == 0U) {
                canFast = (wr.zeros == inZeros) ? 1U : 0U;
            } else if ((rd.bitPos >> 3) < rbspLen) {
                u8 tailMask = (u8)((1U << rem) - 1U);
                u8 newByte  = (u8)(wr.curByte | (rbsp[rd.bitPos >> 3] & tailMask));
                u8 outZeros = (newByte == 0U) ? (u8)((wr.zeros == 2U) ? 1U : (wr.zeros + 1U)) : 0U;
                canFast = (outZeros == inZeros) ? 1U : 0U;
            }
            if (canFast && rawPos <= payLen) {
                if (rem > 0U) (void)hevc_copy_bits(&rd, &wr, rem);
                u32 tailLen = payLen - rawPos;
                if (wr.overflow || hdrBytes + wr.bytePos + tailLen > maxOut) return 0U;
                if (tailLen > 0U) xmemcpy(outBuf + hdrBytes + wr.bytePos, pay + rawPos, tailLen);
                return hdrBytes + wr.bytePos + tailLen;
            }
        }

        /* Full slice_segment_header() finish through byte_alignment() */
        u32 sliceSaoLuma   = 0U;
        u32 sliceSaoChroma = 0U;
        if (saoEn) {
            sliceSaoLuma = hevc_copy_bits(&rd, &wr, 1U);
            if (chromaArrayType != 0U) sliceSaoChroma = hevc_copy_bits(&rd, &wr, 1U);
        }

        if (sliceType == 0U || sliceType == 1U) { /* B or P slice */
            u32 numL0Act = numL0Df;
            u32 numL1Act = numL1Df;
            u32 numRefOv = hevc_copy_bits(&rd, &wr, 1U);
            if (numRefOv) {
                numL0Act = hevc_copy_ue(&rd, &wr);
                if (sliceType == 0U) numL1Act = hevc_copy_ue(&rd, &wr);
            }
            if (listMod && numPicTotalCurr > 1U) {
                u32 entryBits = hevc_ceil_log2(numPicTotalCurr);
                if (hevc_copy_bits(&rd, &wr, 1U)) {
                    for (u32 i = 0U; i <= numL0Act && !rd.eof && !wr.overflow; i++)
                        (void)hevc_copy_bits(&rd, &wr, entryBits);
                }
                if (sliceType == 0U && hevc_copy_bits(&rd, &wr, 1U)) {
                    for (u32 i = 0U; i <= numL1Act && !rd.eof && !wr.overflow; i++)
                        (void)hevc_copy_bits(&rd, &wr, entryBits);
                }
            }
            if (sliceType == 0U) (void)hevc_copy_bits(&rd, &wr, 1U); /* mvd_l1_zero_flag */
            if (cabacPr) (void)hevc_copy_bits(&rd, &wr, 1U);         /* cabac_init_flag */
            if (sliceTmvpEn) {
                u32 collL0 = (sliceType == 0U) ? hevc_copy_bits(&rd, &wr, 1U) : 1U;
                if ((collL0 && numL0Act > 0U) || (!collL0 && numL1Act > 0U)) {
                    (void)hevc_copy_ue(&rd, &wr); /* collocated_ref_idx */
                }
            }
            if ((wpFlag && sliceType == 1U) || (wbpFlag && sliceType == 0U)) {
                hevc_copy_pred_weight_table(&rd, &wr, sliceType, chromaArrayType, numL0Act, numL1Act);
            }
            (void)hevc_copy_ue(&rd, &wr); /* five_minus_max_num_merge_cand */
        }

        (void)hevc_copy_se(&rd, &wr); /* slice_qp_delta */
        if (slChQpPr) {
            (void)hevc_copy_se(&rd, &wr); /* slice_cb_qp_offset */
            (void)hevc_copy_se(&rd, &wr); /* slice_cr_qp_offset */
        }

        u32 sliceDbfDis = dbfDis;
        u32 dbfOv       = dbfOvEn ? hevc_copy_bits(&rd, &wr, 1U) : 0U;
        if (dbfOv) {
            sliceDbfDis = hevc_copy_bits(&rd, &wr, 1U);
            if (!sliceDbfDis) {
                (void)hevc_copy_se(&rd, &wr); /* slice_beta_offset_div2 */
                (void)hevc_copy_se(&rd, &wr); /* slice_tc_offset_div2 */
            }
        }
        if (lfAcSl && (sliceSaoLuma || sliceSaoChroma || !sliceDbfDis)) {
            (void)hevc_copy_bits(&rd, &wr, 1U); /* slice_loop_filter_across_slices_enabled_flag */
        }
        if (tilesEn || wppEn) {
            u32 numEntry = hevc_copy_ue(&rd, &wr);
            if (numEntry > 0U) {
                u32 offLenM1 = hevc_copy_ue(&rd, &wr);
                u32 offBits  = (offLenM1 < 32U) ? (offLenM1 + 1U) : 32U;
                for (u32 i = 0U; i < numEntry && !rd.eof && !wr.overflow; i++) {
                    (void)hevc_copy_bits(&rd, &wr, offBits);
                }
            }
        }
        if (shExtPr) {
            u32 extLen = hevc_copy_ue(&rd, &wr);
            for (u32 i = 0U; i < extLen && !rd.eof && !wr.overflow; i++) {
                (void)hevc_copy_bits(&rd, &wr, 8U);
            }
        }
    }

    /* End of slice_segment_header(): byte_alignment() guarantees zeros == 0 on both sides */
    hevc_rd_byte_align(&rd);
    hevc_wr_byte_align(&wr);
    if (rd.eof || wr.overflow) return 0U;

    u8  inZeros = 0U;
    u32 rawPos  = hevc_rbsp_to_raw_pos(pay, payLen, rd.bitPos >> 3, &inZeros);
    if (rawPos > payLen) return 0U;

    u32 tailLen = payLen - rawPos;
    if (hdrBytes + wr.bytePos + tailLen > maxOut) return 0U;
    if (tailLen > 0U) xmemcpy(outBuf + hdrBytes + wr.bytePos, pay + rawPos, tailLen);
    return hdrBytes + wr.bytePos + tailLen;
}

/* 64-bit SWAR zero-byte scanner: skips 8 non-zero bytes/iter in CABAC payload (0 FP/SIMD, alignment-safe) */
static inline u32 hevc_find_zero_byte(const u8 *buf, u32 pos, u32 limit) {
    while (pos < limit && (((uintptr_t)(buf + pos) & 7U) != 0U)) {
        if (buf[pos] == 0U) return pos;
        pos++;
    }
    while (pos + 8U <= limit) {
        u64 w = *(const u64 *)(buf + pos);
        if (((w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL) != 0ULL) {
            break;
        }
        pos += 8U;
    }
    while (pos < limit) {
        if (buf[pos] == 0U) return pos;
        pos++;
    }
    return limit;
}

/* Scan all Annex-B NAL units in inBuf[0..inLen), drop VPS/SPS/PPS, copy non-VCL verbatim,
 * and rewrite every VCL slice NAL (0 <= nalType <= 21). */
static u32 XlatRewriteHevcFrame(const u8 *pp, const u8 *inBuf, u32 inLen,
                                u8 *outBuf, u32 maxOut,
                                u8 *rbspScratch, u32 rbspCap) {
    if (!pp || !inBuf || !outBuf || inLen < 5U || maxOut < 6U) return 0U;

    u32 pos    = 0U;
    u32 outPos = 0U;

    while (pos + 3U <= inLen) {
        /* Find next Annex-B start code (00 00 01 or 00 00 00 01) */
        u32 scLen = 0U;
        while (pos + 3U <= inLen) {
            pos = hevc_find_zero_byte(inBuf, pos, inLen - 2U);
            if (pos + 3U > inLen) break;
            if (inBuf[pos + 1U] == 0x00U) {
                if (inBuf[pos + 2U] == 0x01U) {
                    scLen = 3U;
                    break;
                }
                if (pos + 4U <= inLen && inBuf[pos + 2U] == 0x00U && inBuf[pos + 3U] == 0x01U) {
                    scLen = 4U;
                    break;
                }
            }
            pos++;
        }
        if (scLen == 0U) break;

        u32 nalStart = pos + scLen;
        /* Scan forward to next start code using 64-bit SWAR zero skip */
        u32 scan = nalStart;
        u32 nalEnd = inLen;
        u32 nextPos = inLen;
        while (scan + 3U <= inLen) {
            scan = hevc_find_zero_byte(inBuf, scan, inLen - 2U);
            if (scan + 3U > inLen) break;
            if (inBuf[scan + 1U] == 0x00U && inBuf[scan + 2U] == 0x01U) {
                if (scan > nalStart && inBuf[scan - 1U] == 0x00U) {
                    nalEnd  = scan - 1U;
                    nextPos = scan - 1U;
                } else {
                    nalEnd  = scan;
                    nextPos = scan;
                }
                break;
            }
            scan++;
        }

        if (nalEnd >= nalStart + 2U) {
            u8  hdr0    = inBuf[nalStart];
            u8  hdr1    = inBuf[nalStart + 1U];
            u32 nalType = ((u32)hdr0 >> 1) & 0x3FU;
            u32 nalLen  = nalEnd - nalStart;

            if (nalType == 32U || nalType == 33U || nalType == 34U) {
                /* Drop incoming VPS / SPS / PPS */
            } else if (nalType <= 21U) {
                u32 written = hevc_rewrite_slice_nal(
                    pp, hdr0, hdr1,
                    inBuf + nalStart + 2U, nalLen - 2U,
                    outBuf + outPos, maxOut - outPos,
                    rbspScratch, rbspCap);
                if (written == 0U) return 0U;
                outPos += written;
            } else {
                /* Copy non-VCL NAL (SEI, AUD, etc.) verbatim with 4-byte start code */
                if (outPos + 4U + nalLen > maxOut) return 0U;
                outBuf[outPos++] = 0x00U;
                outBuf[outPos++] = 0x00U;
                outBuf[outPos++] = 0x00U;
                outBuf[outPos++] = 0x01U;
                xmemcpy(outBuf + outPos, inBuf + nalStart, nalLen);
                outPos += nalLen;
            }
        }

        pos = nextPos;
    }

    return outPos;
}

#endif /* VPU_XLAT_HEVC_H */
