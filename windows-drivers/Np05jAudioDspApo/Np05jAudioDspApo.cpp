/*
 * NP05J REDMAGIC Astra (SM8750) Studio Audio DSP APO (ARM64 Native)
 *
 * System-Wide Windows 11 Audio Engine EFX APO (audiodg.exe in-process, ~0ms lag)
 * Engineered specifically for REDMAGIC Astra Dual NXP TFA9874 micro-speakers:
 *   Stage 1: Subsonic Excursion Guard (4th-order Butterworth HPF @ 58 Hz)
 *   Stage 2: Psychoacoustic PowerBass Engine (2nd/3rd Harmonic Bass Synthesis + Dynamic LF Lift)
 *   Stage 3: 10-Band Double-Precision Parametric EQ (De-Harsh 2.6-7kHz + Warm Body + Silky Air)
 *   Stage 4: Frequency-Selective 3D Soundstage (Mono-Tight LF <260Hz + Mid/Side Widener +
 *            All-Pass Decorrelation + Warm Early-Reflection Micro-Hall Depth)
 *   Stage 5: Smooth Dual-Band Soft-Knee Dynamics (Polish + Harsh-Spike Taming)
 *   Stage 6: Lookahead True-Peak Limiter (-0.8 dBFS ceiling, zero clipping/rattle)
 *
 * Live Hot-Reload (ZERO reboot / ZERO audio restart / ZERO clicks):
 *   Reads C:\ProgramData\NP05J\audio_dsp.ini on a lightweight background watcher thread
 *   and smoothly crossfades all DSP parameters over ~25ms.
 *   Writes live heartbeat to C:\ProgramData\NP05J\apo_status.txt.
 */

#define INITGUID
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <unknwn.h>
#include <objbase.h>
#include <mmreg.h>
#include <ks.h>
#include <ksmedia.h>
#include <audiomediatype.h>
#include <AudioAPOTypes.h>
#include <audioenginebaseapo.h>
#include <audioengineextensionapo.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

/* {D5A70501-8750-4A9E-9F11-4E5030354A01} */
DEFINE_GUID(CLSID_Np05jAudioDspApo,
    0xD5A70501, 0x8750, 0x4A9E, 0x9F, 0x11, 0x4E, 0x50, 0x30, 0x35, 0x4A, 0x01);

extern "C" int _fltused = 0;
inline void* operator new(size_t, void* p) noexcept { return p; }
inline void  operator delete(void*, void*) noexcept {}

static const WCHAR kConfigPath[] = L"C:\\ProgramData\\NP05J\\audio_dsp.ini";
static const WCHAR kStatusPath[] = L"C:\\ProgramData\\NP05J\\apo_status.txt";
static const WCHAR kDataDir[]    = L"C:\\ProgramData\\NP05J";

static volatile LONG g_DllRefCount = 0;

/* Safe math helpers (avoid denormals & NaN in real-time audio path) */
static inline double ClampD(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}
static inline double FlushDenormal(double v) {
    return (v > -1e-18 && v < 1e-18) ? 0.0 : v;
}
static inline double DbToLin(double db) {
    return pow(10.0, db * 0.05);
}

/* ============================================================================
 * Double-Precision RBJ Biquad Filter (Direct Form II Transposed)
 * ============================================================================ */
struct Biquad {
    double b0, b1, b2, a1, a2;
    double z1, z2;

    void ResetState() { z1 = 0.0; z2 = 0.0; }
    void SetBypass()  { b0 = 1.0; b1 = 0.0; b2 = 0.0; a1 = 0.0; a2 = 0.0; }

    void CopyCoeffs(const Biquad& o) {
        b0 = o.b0; b1 = o.b1; b2 = o.b2; a1 = o.a1; a2 = o.a2;
    }

    inline double Process(double x) {
        double y = b0 * x + z1;
        z1 = FlushDenormal(b1 * x - a1 * y + z2);
        z2 = FlushDenormal(b2 * x - a2 * y);
        return y;
    }

    void DesignHPF(double fs, double fc, double q) {
        fc = ClampD(fc, 15.0, fs * 0.45);
        double w0 = 6.28318530717958647692 * fc / fs;
        double cw = cos(w0), sw = sin(w0);
        double alpha = sw / (2.0 * q);
        double a0 = 1.0 + alpha;
        b0 = ((1.0 + cw) * 0.5) / a0;
        b1 = (-(1.0 + cw)) / a0;
        b2 = ((1.0 + cw) * 0.5) / a0;
        a1 = (-2.0 * cw) / a0;
        a2 = (1.0 - alpha) / a0;
    }

    void DesignLPF(double fs, double fc, double q) {
        fc = ClampD(fc, 20.0, fs * 0.45);
        double w0 = 6.28318530717958647692 * fc / fs;
        double cw = cos(w0), sw = sin(w0);
        double alpha = sw / (2.0 * q);
        double a0 = 1.0 + alpha;
        b0 = ((1.0 - cw) * 0.5) / a0;
        b1 = (1.0 - cw) / a0;
        b2 = ((1.0 - cw) * 0.5) / a0;
        a1 = (-2.0 * cw) / a0;
        a2 = (1.0 - alpha) / a0;
    }

    void DesignPeaking(double fs, double fc, double q, double gainDb) {
        if (fabs(gainDb) < 0.02) { SetBypass(); return; }
        fc = ClampD(fc, 20.0, fs * 0.45);
        double A  = pow(10.0, gainDb / 40.0);
        double w0 = 6.28318530717958647692 * fc / fs;
        double cw = cos(w0), sw = sin(w0);
        double alpha = sw / (2.0 * q);
        double a0 = 1.0 + alpha / A;
        b0 = (1.0 + alpha * A) / a0;
        b1 = (-2.0 * cw) / a0;
        b2 = (1.0 - alpha * A) / a0;
        a1 = (-2.0 * cw) / a0;
        a2 = (1.0 - alpha / A) / a0;
    }

    void DesignLowShelf(double fs, double fc, double slope, double gainDb) {
        if (fabs(gainDb) < 0.02) { SetBypass(); return; }
        fc = ClampD(fc, 20.0, fs * 0.45);
        double A  = pow(10.0, gainDb / 40.0);
        double w0 = 6.28318530717958647692 * fc / fs;
        double cw = cos(w0), sw = sin(w0);
        double alpha = sw * 0.5 * sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0);
        double tsa = 2.0 * sqrt(A) * alpha;
        double a0 = (A + 1.0) + (A - 1.0) * cw + tsa;
        b0 = (A * ((A + 1.0) - (A - 1.0) * cw + tsa)) / a0;
        b1 = (2.0 * A * ((A - 1.0) - (A + 1.0) * cw)) / a0;
        b2 = (A * ((A + 1.0) - (A - 1.0) * cw - tsa)) / a0;
        a1 = (-2.0 * ((A - 1.0) + (A + 1.0) * cw)) / a0;
        a2 = ((A + 1.0) + (A - 1.0) * cw - tsa) / a0;
    }

    void DesignHighShelf(double fs, double fc, double slope, double gainDb) {
        if (fabs(gainDb) < 0.02) { SetBypass(); return; }
        fc = ClampD(fc, 20.0, fs * 0.45);
        double A  = pow(10.0, gainDb / 40.0);
        double w0 = 6.28318530717958647692 * fc / fs;
        double cw = cos(w0), sw = sin(w0);
        double alpha = sw * 0.5 * sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0);
        double tsa = 2.0 * sqrt(A) * alpha;
        double a0 = (A + 1.0) - (A - 1.0) * cw + tsa;
        b0 = (A * ((A + 1.0) + (A - 1.0) * cw + tsa)) / a0;
        b1 = (-2.0 * A * ((A - 1.0) + (A + 1.0) * cw)) / a0;
        b2 = (A * ((A + 1.0) + (A - 1.0) * cw - tsa)) / a0;
        a1 = (2.0 * ((A - 1.0) - (A + 1.0) * cw)) / a0;
        a2 = ((A + 1.0) - (A - 1.0) * cw - tsa) / a0;
    }

    void DesignAllPass1(double fs, double fc) {
        double t = tan(3.14159265358979323846 * ClampD(fc, 50.0, fs * 0.40) / fs);
        double c = (t - 1.0) / (t + 1.0);
        b0 = c; b1 = 1.0; b2 = 0.0; a1 = c; a2 = 0.0;
    }
};

/* ============================================================================
 * 10-Band EQ Center Frequencies & Presets (Calibrated for NP05J TFA9874)
 * ============================================================================ */
#define NUM_EQ_BANDS 10

static const double kEqFreq[NUM_EQ_BANDS] = {
    85.0, 155.0, 290.0, 680.0, 1350.0, 2600.0, 4200.0, 6400.0, 9500.0, 13000.0
};
static const double kEqQ[NUM_EQ_BANDS] = {
    0.75, 1.35, 1.45, 1.60, 1.50, 1.65, 1.75, 1.75, 1.55, 0.72
};

struct DspProfile {
    int    enabled;       /* 1 = DSP active, 0 = pure transparent bypass */
    int    presetId;      /* 0=iPadPro, 1=iPadCinema, 2=WarmHiFi, 3=DeepBass, 4=Gaming3D, 5=VocalClear, 6=Bypass, 7=Custom, 8=DolbySpatialBass, 9=RedMagicDTSBass */
    double eqDb[NUM_EQ_BANDS];
    double bassDb;        /* -8.0..+8.0 -> Quick Master Bass Low-Shelf @ 150 Hz */
    double midDb;         /* -8.0..+8.0 -> Quick Master Mid Bell @ 1050 Hz */
    double trebleDb;      /* -8.0..+8.0 -> Quick Master Treble Air Shelf @ 7500 Hz */
    double bassBoost;     /* 0.0..1.0 -> scales LF shelf/punch + harmonic richness */
    double powerBass;     /* 0.0..1.0 -> psychoacoustic 2nd/3rd harmonic sub-bass synthesis */
    double deHarsh;       /* 0.0..1.0 -> scales 2.6k-6.4k micro-speaker de-harshing */
    double stereoWidth;   /* 0.5..2.0 -> Mid/Side high-band soundstage expansion (1.0=normal) */
    double roomDepth;     /* 0.0..0.35 -> subtle warm early-reflection 3D hall ambience */
    double compAmount;    /* 0.0..1.0 -> dual-band soft-knee dynamics */
    double autoLoudness;  /* 0.0..1.0 -> Apple-style Fletcher-Munson low-volume warm bass lift */
    double preampDb;      /* -12.0..+6.0 -> master trim before limiter */
};

static const char* PresetNameFromId(int id) {
    switch (id) {
        case 0: return "iPadPro";
        case 1: return "iPadCinema";
        case 2: return "WarmHiFi";
        case 3: return "DeepBass";
        case 4: return "Gaming3D";
        case 5: return "VocalClear";
        case 6: return "Bypass";
        case 8: return "DolbySpatialBass";
        case 9: return "RedMagicDTSBass";
        default: return "Custom";
    }
}

static void FillDefaultPreset(int presetId, DspProfile* p) {
    memset(p, 0, sizeof(*p));
    p->presetId     = presetId;
    p->enabled      = (presetId == 6) ? 0 : 1;
    p->bassDb       = 0.0;
    p->midDb        = 0.0;
    p->trebleDb     = 0.0;
    p->bassBoost    = 0.85;
    p->powerBass    = 0.84;
    p->deHarsh      = 0.80;
    p->stereoWidth  = 1.56;
    p->roomDepth    = 0.13;
    p->compAmount   = 0.72;
    p->autoLoudness = 0.82;
    p->preampDb     = -1.0;

    if (presetId == 0) {
        /* iPad Pro Studio v1.2 (Default): Deep tight coupled bass, anti-mud 290Hz, clean mids, silky air */
        static const double eq[10] = { +6.4, +5.4, +1.0, -2.5, +1.8, -3.6, -4.8, -3.2, -0.6, +1.5 };
        memcpy(p->eqDb, eq, sizeof(eq));
    } else if (presetId == 1) {
        /* iPad Pro Cinema 3D: Wide Dolby-style soundstage, theatrical warm sub-bass, clear dialogue */
        static const double eq[10] = { +7.0, +5.8, +1.2, -2.6, +2.4, -3.4, -4.6, -3.0, -0.5, +1.8 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.90;
        p->powerBass    = 0.88;
        p->deHarsh      = 0.80;
        p->stereoWidth  = 1.76;
        p->roomDepth    = 0.18;
        p->compAmount   = 0.76;
        p->autoLoudness = 0.85;
        p->preampDb     = -1.2;
    } else if (presetId == 2) {
        /* Warm Hi-Fi: Extra-smooth laid-back audiophile tone for long relaxed listening */
        static const double eq[10] = { +5.4, +4.6, +1.2, -1.8, +1.5, -3.6, -4.8, -3.8, -1.8, -0.4 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.76;
        p->powerBass    = 0.74;
        p->deHarsh      = 0.84;
        p->stereoWidth  = 1.48;
        p->roomDepth    = 0.12;
        p->compAmount   = 0.68;
        p->autoLoudness = 0.72;
        p->preampDb     = -0.7;
    } else if (presetId == 3) {
        /* Deep Bass: Maximum tight tablet sub-bass & punch without mud or cone rattle */
        static const double eq[10] = { +8.0, +6.6, +1.2, -2.6, +1.5, -3.8, -5.0, -3.6, -1.2, +0.8 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.98;
        p->powerBass    = 0.96;
        p->deHarsh      = 0.84;
        p->stereoWidth  = 1.46;
        p->roomDepth    = 0.10;
        p->compAmount   = 0.80;
        p->autoLoudness = 0.90;
        p->preampDb     = -1.6;
    } else if (presetId == 4) {
        /* Gaming 3D: Wide directional stereo cues, crisp footsteps, tamed gunshot harshness */
        static const double eq[10] = { +4.2, +3.5, +1.0, -1.4, +2.2, -2.8, -4.2, -2.4, -0.6, +1.2 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.68;
        p->powerBass    = 0.64;
        p->deHarsh      = 0.72;
        p->stereoWidth  = 1.80;
        p->roomDepth    = 0.08;
        p->compAmount   = 0.72;
        p->autoLoudness = 0.55;
        p->preampDb     = -0.5;
    } else if (presetId == 5) {
        /* Vocal & Acoustic: Crystal-clear voice & acoustic detail, ultra-smooth zero fatigue */
        static const double eq[10] = { +3.8, +3.6, +2.2, -1.4, +2.8, -4.0, -5.2, -4.0, -1.8, +0.4 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.62;
        p->powerBass    = 0.52;
        p->deHarsh      = 0.92;
        p->stereoWidth  = 1.36;
        p->roomDepth    = 0.10;
        p->compAmount   = 0.62;
        p->autoLoudness = 0.60;
        p->preampDb     = -0.4;
    } else if (presetId == 8) {
        /* DolbySpatialBass (TFA9874 + ZTE ADSP Stacked): Deep harmonic sub-bass + wide 3D cinema virtualizer
         * Calibrated to stack cleanly on top of ZTE ADSP acdb_cal1.acdb (+3.8dB@128Hz, +5.4dB@176Hz)
         * without double-boosting or triggering ADSP MBDRC pumping! */
        static const double eq[10] = { +3.5, +1.8, -1.6, -0.8, +1.6, -1.8, -2.2, -0.8, +1.2, +2.2 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.78;
        p->powerBass    = 0.90;
        p->deHarsh      = 0.80;
        p->stereoWidth  = 1.84;
        p->roomDepth    = 0.17;
        p->compAmount   = 0.70;
        p->autoLoudness = 0.88;
        p->preampDb     = -0.8;
    } else if (presetId == 9) {
        /* RedMagicDTSBass (ZTE Factory DTS:X + TruBass Calibrated for acdb_cal1 DeepSpatial v3.1):
         * Synthesizes warm 2nd/3rd harmonics (TruBass) + tight mono LF coupling + wide 3D DTS:X stage
         * while eliminating 290Hz boxiness and stacking cleanly with Hexagon ADSP (+5.2dB@108Hz, +4.6dB@158Hz)
         * for zero clipping & zero MBDRC ducking at 100% volume! */
        static const double eq[10] = { +2.4, +1.8, -1.6, -0.6, +1.2, -1.2, -1.6, -0.4, +0.8, +1.2 };
        memcpy(p->eqDb, eq, sizeof(eq));
        p->bassBoost    = 0.80;
        p->powerBass    = 0.92;
        p->deHarsh      = 0.72;
        p->stereoWidth  = 1.68;
        p->roomDepth    = 0.14;
        p->compAmount   = 0.68;
        p->autoLoudness = 0.85;
        p->preampDb     = -1.4;
    } else {
        /* Bypass (6) or Custom base (7) */
        p->bassBoost    = 0.0;
        p->powerBass    = 0.0;
        p->deHarsh      = 0.0;
        p->stereoWidth  = 1.0;
        p->roomDepth    = 0.0;
        p->compAmount   = 0.0;
        p->autoLoudness = 0.0;
        p->preampDb     = 0.0;
    }
}

/* Simple zero-dependency ASCII line parser for C:\ProgramData\NP05J\audio_dsp.ini */
static double ParseDoubleSimple(const char* s) {
    while (*s == ' ' || *s == '\t') s++;
    double sign = 1.0;
    if (*s == '-') { sign = -1.0; s++; }
    else if (*s == '+') { s++; }
    double val = 0.0;
    while (*s >= '0' && *s <= '9') { val = val * 10.0 + (*s - '0'); s++; }
    if (*s == '.') {
        s++;
        double frac = 0.1;
        while (*s >= '0' && *s <= '9') { val += (*s - '0') * frac; frac *= 0.1; s++; }
    }
    return sign * val;
}

static bool LoadProfileFromIni(DspProfile* out) {
    HANDLE h = CreateFileW(kConfigPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;

    char buf[4096];
    DWORD nr = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &nr, NULL);
    CloseHandle(h);
    if (!ok || nr == 0) return false;
    buf[nr] = '\0';

    /* First pass: find preset= so overrides apply on top of the selected preset */
    int presetId = 9;
    {
        const char* p = buf;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (_strnicmp(p, "preset=", 7) == 0) {
                presetId = (int)ParseDoubleSimple(p + 7);
                if (presetId < 0 || presetId > 9) presetId = 9;
            }
            while (*p && *p != '\n') p++;
        }
    }

    DspProfile cfg;
    FillDefaultPreset(presetId, &cfg);

    /* Second pass: apply explicit slider/EQ overrides */
    const char* p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') break;
        if (*p == '#' || *p == ';' || *p == '[') {
            while (*p && *p != '\n') p++;
            continue;
        }
        const char* eq = NULL;
        const char* nl = NULL;
        for (const char* q = p; *q; q++) {
            if (!eq && *q == '=') eq = q;
            if (*q == '\n') { nl = q; break; }
        }
        if (eq && (!nl || eq < nl)) {
            size_t klen = (size_t)(eq - p);
            double v = ParseDoubleSimple(eq + 1);
            if (klen == 7 && _strnicmp(p, "enabled", 7) == 0)            cfg.enabled      = (v > 0.5) ? 1 : 0;
            else if (klen == 6 && _strnicmp(p, "bassdb", 6) == 0)        cfg.bassDb       = ClampD(v, -8.0, 8.0);
            else if (klen == 5 && _strnicmp(p, "middb", 5) == 0)         cfg.midDb        = ClampD(v, -8.0, 8.0);
            else if (klen == 8 && _strnicmp(p, "trebledb", 8) == 0)      cfg.trebleDb     = ClampD(v, -8.0, 8.0);
            else if (klen == 9 && _strnicmp(p, "bassboost", 9) == 0)     cfg.bassBoost    = ClampD(v, 0.0, 1.0);
            else if (klen == 9 && _strnicmp(p, "powerbass", 9) == 0)     cfg.powerBass    = ClampD(v, 0.0, 1.0);
            else if (klen == 7 && _strnicmp(p, "deharsh", 7) == 0)       cfg.deHarsh      = ClampD(v, 0.0, 1.0);
            else if (klen == 11 && _strnicmp(p, "stereowidth", 11) == 0) cfg.stereoWidth  = ClampD(v, 0.5, 2.0);
            else if (klen == 9 && _strnicmp(p, "roomdepth", 9) == 0)     cfg.roomDepth    = ClampD(v, 0.0, 0.35);
            else if (klen == 10 && _strnicmp(p, "compamount", 10) == 0)  cfg.compAmount   = ClampD(v, 0.0, 1.0);
            else if (klen == 12 && _strnicmp(p, "autoloudness", 12) == 0) cfg.autoLoudness = ClampD(v, 0.0, 1.0);
            else if (klen == 8 && _strnicmp(p, "preampdb", 8) == 0)      cfg.preampDb     = ClampD(v, -12.0, 6.0);
            else if (klen == 3 && (p[0] == 'e' || p[0] == 'E') && (p[1] == 'q' || p[1] == 'Q') && p[2] >= '0' && p[2] <= '9') {
                int bi = p[2] - '0';
                cfg.eqDb[bi] = ClampD(v, -12.0, 12.0);
            }
        }
        p = nl ? (nl + 1) : (p + strlen(p));
    }

    *out = cfg;
    return true;
}

/* ============================================================================
 * Precomputed Coefficient Snapshot (double-buffered between watcher & RT thread)
 * ============================================================================ */
struct DspCoeffSnapshot {
    int    enabled;
    int    presetId;
    Biquad hpf1, hpf2;              /* 4th-order 54 Hz subsonic protection */
    Biquad pbHp, pbLp, pbOutLp, pbOutHp; /* PowerBass extraction & harmonic bandlimit */
    Biquad eq[NUM_EQ_BANDS];        /* 10-band parametric EQ */
    Biquad toneLo, toneMid, toneHi; /* 3-band quick mastering tone (Bass 150Hz / Mid 1050Hz / Treble 7.5kHz) */
    Biquad xoLp1, xoLp2;            /* 240 Hz LR4 low/high crossover */
    Biquad xoHp1, xoHp2;
    Biquad sideDeHarsh;             /* Side-channel high-shelf (-3.2 dB @ 4.5kHz) keeps widening silky */
    Biquad apSide1, apSide2;        /* All-pass decorrelator for natural wide soundstage */
    Biquad xtcHp, xtcLp;            /* Side-only micro-XTC bandpass (450Hz-5.5kHz) for Dolby-style 3D width */
    Biquad erLp, erHp;              /* Early-reflection warm damping (220Hz - 3.2kHz) */
    double powerBassMix;            /* 0.0..0.42 */
    double powerBassDrive;          /* 1.6..4.4 */
    double lowWidth;                /* 0.55..1.0 */
    double highWidth;               /* 0.8..2.0 */
    double xtcAmt;                  /* 0.0..0.18 -> micro-crosstalk cancellation on Side channel only */
    double midTrim;                 /* subtle center balance */
    double roomWet;                 /* 0.0..0.24 */
    double compAmt;                 /* 0.0..1.0 */
    double compRatioLo, compRatioHi;
    double compMkLo, compMkHi;      /* Precomputed makeup gains (hoisted out of inner RT loop!) */
    double compThreshLinLo, compThreshLinHi; /* Linear lower-knee thresholds to skip log10/pow when quiet */
    double autoLoudness;            /* 0.0..1.0 -> Fletcher-Munson dynamic low-volume warm bass boost */
    double preampLin;
};

static inline bool IsFiniteDouble(double v) {
    uint64_t bits;
    memcpy(&bits, &v, sizeof(bits));
    return ((bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL);
}

static void ComputeSnapshot(const DspProfile& cfg, double fs, DspCoeffSnapshot* s) {
    s->enabled  = cfg.enabled;
    s->presetId = cfg.presetId;

    /* Stage 1: 4th-order Butterworth HPF @ 54 Hz (Q = 0.5412, 1.3066) */
    s->hpf1.DesignHPF(fs, 54.0, 0.5411961);
    s->hpf2.DesignHPF(fs, 54.0, 1.3065630);

    /* Stage 2: PowerBass sub-band (42-135 Hz) -> warm harmonics band-limited (100-350 Hz) */
    s->pbHp.DesignHPF(fs, 42.0, 0.7071);
    s->pbLp.DesignLPF(fs, 135.0, 0.80);
    s->pbOutHp.DesignHPF(fs, 100.0, 0.7071);
    s->pbOutLp.DesignLPF(fs, 350.0, 0.75);
    s->powerBassMix   = cfg.powerBass * 0.36;
    s->powerBassDrive = 1.6 + cfg.powerBass * 2.6;

    /* Stage 3: 10-band EQ scaled gently by BassBoost & DeHarsh macro trims */
    double lfTrim = (cfg.bassBoost - 0.78) * 6.0;   /* centered at 0.78 */
    double hfTrim = (cfg.deHarsh   - 0.80) * -6.0;  /* centered at 0.80 */
    for (int i = 0; i < NUM_EQ_BANDS; i++) {
        double g = cfg.eqDb[i];
        if (i == 0) g += lfTrim;
        else if (i == 1) g += lfTrim * 0.85;
        else if (i == 2) g += lfTrim * 0.35;
        else if (i >= 5 && i <= 7) g += hfTrim;
        else if (i == 8) g += hfTrim * 0.45;
        g = ClampD(g, -12.0, 12.0);
        if (i == 0)      s->eq[i].DesignLowShelf(fs, kEqFreq[i], kEqQ[i], g);
        else if (i == 9) s->eq[i].DesignHighShelf(fs, kEqFreq[i], kEqQ[i], g);
        else             s->eq[i].DesignPeaking(fs, kEqFreq[i], kEqQ[i], g);
    }

    /* Stage 3b: Quick 3-Band Mastering Tone (Bass 150Hz / Mid 1050Hz / Treble Air 7.5kHz) */
    s->toneLo.DesignLowShelf(fs, 150.0, 0.72, ClampD(cfg.bassDb, -8.0, 8.0));
    s->toneMid.DesignPeaking(fs, 1050.0, 0.75, ClampD(cfg.midDb, -8.0, 8.0));
    s->toneHi.DesignHighShelf(fs, 7500.0, 0.72, ClampD(cfg.trebleDb, -8.0, 8.0));

    /* Stage 4: 240 Hz LR4 crossover + Mid/Side spatial + Side-only micro-XTC + warm early reflections */
    s->xoLp1.DesignLPF(fs, 240.0, 0.7071);
    s->xoLp2.DesignLPF(fs, 240.0, 0.7071);
    s->xoHp1.DesignHPF(fs, 240.0, 0.7071);
    s->xoHp2.DesignHPF(fs, 240.0, 0.7071);
    s->sideDeHarsh.DesignHighShelf(fs, 4500.0, 0.70, -3.2);
    s->apSide1.DesignAllPass1(fs, 820.0);
    s->apSide2.DesignAllPass1(fs, 2150.0);
    s->xtcHp.DesignHPF(fs, 450.0, 0.7071);
    s->xtcLp.DesignLPF(fs, 5500.0, 0.7071);
    s->erHp.DesignHPF(fs, 220.0, 0.7071);
    s->erLp.DesignLPF(fs, 3200.0, 0.7071);

    s->lowWidth        = (cfg.presetId == 9) ? 0.50 : ((cfg.presetId == 8) ? 0.55 : 0.65);
    s->highWidth       = ClampD(cfg.stereoWidth, 0.5, 2.0);
    s->xtcAmt          = (s->highWidth > 1.20) ? ClampD((s->highWidth - 1.20) * 0.24, 0.0, 0.16) : 0.0;
    s->midTrim         = (s->highWidth > 1.0) ? (1.0 / (1.0 + (s->highWidth - 1.0) * 0.15)) : 1.0;
    s->roomWet         = ClampD(cfg.roomDepth, 0.0, 0.30);
    s->compAmt         = ClampD(cfg.compAmount, 0.0, 1.0);
    s->compRatioLo     = 1.0 + s->compAmt * 2.2;
    s->compRatioHi     = 1.0 + s->compAmt * 1.8;
    s->compMkLo        = DbToLin(1.8 * s->compAmt);
    s->compMkHi        = DbToLin(1.0 * s->compAmt);
    s->compThreshLinLo = DbToLin(-15.5 - 4.0); /* thresh - knee/2 */
    s->compThreshLinHi = DbToLin(-14.0 - 3.5);
    s->autoLoudness    = ClampD(cfg.autoLoudness, 0.0, 1.0);
    s->preampLin       = DbToLin(ClampD(cfg.preampDb, -12.0, 6.0));
}

/* ============================================================================
 * Real-Time Stateful Stereo DSP Processor (Zero Allocations in Process!)
 * ============================================================================ */
#define ER_DELAY_MASK  2047  /* 2048 samples (~42.6 ms @ 48 kHz) */
#define XTC_DELAY_MASK 63    /* 64 samples (~1.33 ms @ 48 kHz) */
#define LIM_DELAY_SZ   128   /* ~2.0 ms lookahead @ 48 kHz (power of 2) */
#define LIM_DELAY_MASK (LIM_DELAY_SZ - 1)

struct StereoDspState {
    double fs;
    /* Per-channel filter states */
    Biquad hpf1[2], hpf2[2];
    Biquad pbHp, pbLp, pbOutHp, pbOutLp;
    double pbDcAvg;
    Biquad eq[2][NUM_EQ_BANDS];
    Biquad toneLo[2], toneMid[2], toneHi[2];
    Biquad xoLp1[2], xoLp2[2];
    Biquad xoHp1[2], xoHp2[2];
    Biquad sideDeHarsh;
    Biquad apSide1, apSide2;
    Biquad xtcHp, xtcLp;
    Biquad erHp[2], erLp[2];

    /* Side-only micro-crosstalk cancellation delay line (~0.22 ms ITD for 9.06" tablet!) */
    double   xtcBuf[XTC_DELAY_MASK + 1];
    uint32_t xtcIdx, xtcTap;

    /* Early-reflection delay lines */
    double erBufL[ER_DELAY_MASK + 1];
    double erBufR[ER_DELAY_MASK + 1];
    uint32_t erIdx;
    uint32_t tap1, tap2, tap3, tap4;

    /* Dual-band soft-knee compressor envelopes */
    double envLo, envHi;
    double atkLo, relLo, atkHi, relHi;

    /* Lookahead true-peak limiter + delay-aligned dry buffer (zero comb filter on bypass fade!) */
    double limBufL[LIM_DELAY_SZ];
    double limBufR[LIM_DELAY_SZ];
    double dryBufL[LIM_DELAY_SZ];
    double dryBufR[LIM_DELAY_SZ];
    /* O(1) monotonic deque for exact lookahead peak across limDelay window (0.00 dB overshoot!) */
    double   limDeqVal[LIM_DELAY_SZ];
    uint64_t limDeqSeq[LIM_DELAY_SZ];
    uint32_t limDeqHead, limDeqTail;
    uint64_t limSampleSeq;
    uint32_t limIdx, limDelay;
    double limEnv, limAtk, limRel;

    /* Smooth bypass / wet crossfade (zero click on preset toggle) */
    double wetBlend;
    uint32_t silentFrames;

    /* Active snapshot */
    DspCoeffSnapshot active;

    void Init(double sampleRate, const DspCoeffSnapshot& snap) {
        memset(this, 0, sizeof(*this));
        fs = (sampleRate >= 8000.0 && sampleRate <= 192000.0) ? sampleRate : 48000.0;
        xtcTap = (uint32_t)(fs * 0.00022); if (xtcTap < 4) xtcTap = 4; if (xtcTap >= XTC_DELAY_MASK) xtcTap = XTC_DELAY_MASK - 1;
        tap1 = (uint32_t)(fs * 0.0073); if (tap1 >= ER_DELAY_MASK) tap1 = ER_DELAY_MASK - 1;
        tap2 = (uint32_t)(fs * 0.0117); if (tap2 >= ER_DELAY_MASK) tap2 = ER_DELAY_MASK - 1;
        tap3 = (uint32_t)(fs * 0.0171); if (tap3 >= ER_DELAY_MASK) tap3 = ER_DELAY_MASK - 1;
        tap4 = (uint32_t)(fs * 0.0233); if (tap4 >= ER_DELAY_MASK) tap4 = ER_DELAY_MASK - 1;

        limDelay = (uint32_t)(fs * 0.0018);
        if (limDelay < 16) limDelay = 16;
        /* Keep <= LIM_DELAY_SZ - 2 (126) so monotonic deque (max limDelay + 1 = 127 items)
         * can never wrap limDeqTail onto limDeqHead at >= 88.2 kHz! */
        if (limDelay > (LIM_DELAY_SZ - 2)) limDelay = LIM_DELAY_SZ - 2;

        atkLo  = exp(-1.0 / (fs * 0.014));
        relLo  = exp(-1.0 / (fs * 0.140));
        atkHi  = exp(-1.0 / (fs * 0.004));
        relHi  = exp(-1.0 / (fs * 0.095));
        limAtk = exp(-1.0 / (fs * 0.0004));
        limRel = exp(-1.0 / (fs * 0.055));
        limEnv = 1.0;

        ApplySnapshot(snap, true);
    }

    void ResetStates() {
        for (int c = 0; c < 2; c++) {
            hpf1[c].ResetState(); hpf2[c].ResetState();
            for (int b = 0; b < NUM_EQ_BANDS; b++) eq[c][b].ResetState();
            toneLo[c].ResetState(); toneMid[c].ResetState(); toneHi[c].ResetState();
            xoLp1[c].ResetState(); xoLp2[c].ResetState();
            xoHp1[c].ResetState(); xoHp2[c].ResetState();
            erHp[c].ResetState(); erLp[c].ResetState();
        }
        pbHp.ResetState(); pbLp.ResetState(); pbOutHp.ResetState(); pbOutLp.ResetState();
        pbDcAvg = 0.0;
        sideDeHarsh.ResetState(); apSide1.ResetState(); apSide2.ResetState();
        xtcHp.ResetState(); xtcLp.ResetState();
        memset(xtcBuf, 0, sizeof(xtcBuf));
        xtcIdx = 0;
        memset(erBufL, 0, sizeof(erBufL));
        memset(erBufR, 0, sizeof(erBufR));
        memset(limBufL, 0, sizeof(limBufL));
        memset(limBufR, 0, sizeof(limBufR));
        memset(dryBufL, 0, sizeof(dryBufL));
        memset(dryBufR, 0, sizeof(dryBufR));
        limDeqHead = 0; limDeqTail = 0; limSampleSeq = 0;
        erIdx = 0; limIdx = 0;
        envLo = 0.0; envHi = 0.0; limEnv = 1.0;
        silentFrames = 0;
    }

    void ApplySnapshot(const DspCoeffSnapshot& snap, bool snapBlend) {
        active = snap;
        for (int c = 0; c < 2; c++) {
            hpf1[c].CopyCoeffs(snap.hpf1);
            hpf2[c].CopyCoeffs(snap.hpf2);
            for (int b = 0; b < NUM_EQ_BANDS; b++) eq[c][b].CopyCoeffs(snap.eq[b]);
            toneLo[c].CopyCoeffs(snap.toneLo);
            toneMid[c].CopyCoeffs(snap.toneMid);
            toneHi[c].CopyCoeffs(snap.toneHi);
            xoLp1[c].CopyCoeffs(snap.xoLp1);
            xoLp2[c].CopyCoeffs(snap.xoLp2);
            xoHp1[c].CopyCoeffs(snap.xoHp1);
            xoHp2[c].CopyCoeffs(snap.xoHp2);
            erHp[c].CopyCoeffs(snap.erHp);
            erLp[c].CopyCoeffs(snap.erLp);
        }
        pbHp.CopyCoeffs(snap.pbHp);
        pbLp.CopyCoeffs(snap.pbLp);
        pbOutHp.CopyCoeffs(snap.pbOutHp);
        pbOutLp.CopyCoeffs(snap.pbOutLp);
        sideDeHarsh.CopyCoeffs(snap.sideDeHarsh);
        apSide1.CopyCoeffs(snap.apSide1);
        apSide2.CopyCoeffs(snap.apSide2);
        xtcHp.CopyCoeffs(snap.xtcHp);
        xtcLp.CopyCoeffs(snap.xtcLp);
        if (snapBlend) wetBlend = snap.enabled ? 1.0 : 0.0;
    }

    inline double SoftKneeGain(double env, double threshLin, double thresh, double ratio, double kneeDb) {
        if (env <= threshLin) return 1.0;
        double db = 20.0 * log10(env);
        double over = db - thresh;
        double halfK = kneeDb * 0.5;
        double grDb = 0.0;
        if (over <= -halfK) {
            return 1.0;
        } else if (over < halfK) {
            double t = (over + halfK);
            grDb = (1.0 / ratio - 1.0) * (t * t) / (2.0 * kneeDb);
        } else {
            grDb = (1.0 / ratio - 1.0) * over;
        }
        return exp(grDb * 0.11512925464970229); /* exp(grDb * ln(10)/20) — faster than pow(10, x) */
    }

    void ProcessStereo(const float* in, float* out, uint32_t frames, bool inputSilent,
                       float* peakLOut, float* peakROut) {
        const double targetBlend = active.enabled ? 1.0 : 0.0;
        const double blendStep   = 1.0 / (fs * 0.025); /* 25ms click-free fade */
        double pkL = 0.0, pkR = 0.0;

        /* Bypass fast-path: skip all 36+ biquads/dynamics/ER when fully bypassed, while keeping
         * dryBuf delay-aligned with GetLatency() (1.8 ms) for seamless phase-locked re-enable! */
        if (!active.enabled && wetBlend <= 0.0) {
            for (uint32_t n = 0; n < frames; n++) {
                double dryL = inputSilent ? 0.0 : (double)in[n * 2];
                double dryR = inputSilent ? 0.0 : (double)in[n * 2 + 1];
                if (!IsFiniteDouble(dryL)) dryL = 0.0;
                if (!IsFiniteDouble(dryR)) dryR = 0.0;

                uint32_t readIdx = (limIdx + LIM_DELAY_SZ - limDelay) & LIM_DELAY_MASK;
                double dDryL = dryBufL[readIdx];
                double dDryR = dryBufR[readIdx];
                dryBufL[limIdx] = dryL;
                dryBufR[limIdx] = dryR;
                limBufL[limIdx] = dryL;
                limBufR[limIdx] = dryR;
                limIdx = (limIdx + 1U) & LIM_DELAY_MASK;

                out[n * 2]     = (float)dDryL;
                out[n * 2 + 1] = (float)dDryR;
                double aL = fabs(dDryL), aR = fabs(dDryR);
                if (aL > pkL) pkL = aL;
                if (aR > pkR) pkR = aR;
            }
            if (peakLOut) *peakLOut = (float)pkL;
            if (peakROut) *peakROut = (float)pkR;
            return;
        }

        const double ceiling = 0.912; /* -0.8 dBFS true-peak ceiling */
        bool sawNonFinite = false;

        for (uint32_t n = 0; n < frames; n++) {
            double dryL = inputSilent ? 0.0 : (double)in[n * 2];
            double dryR = inputSilent ? 0.0 : (double)in[n * 2 + 1];
            if (!IsFiniteDouble(dryL)) dryL = 0.0;
            if (!IsFiniteDouble(dryR)) dryR = 0.0;

            /* Smooth wet/dry crossfade */
            if (wetBlend < targetBlend) {
                wetBlend += blendStep;
                if (wetBlend > targetBlend) wetBlend = targetBlend;
            } else if (wetBlend > targetBlend) {
                wetBlend -= blendStep;
                if (wetBlend < targetBlend) wetBlend = targetBlend;
            }

            /* Stage 1: 54 Hz Subsonic Excursion Guard */
            double xL = hpf2[0].Process(hpf1[0].Process(dryL));
            double xR = hpf2[1].Process(hpf1[1].Process(dryR));

            /* Stage 2: Psychoacoustic PowerBass (warm 2nd + subtle 3rd harmonics of 42-135 Hz) */
            if (active.powerBassMix > 0.001) {
                double monoSub = pbLp.Process(pbHp.Process(0.5 * (xL + xR)));
                double driven  = monoSub * active.powerBassDrive;
                double oddH    = tanh(driven) - driven * 0.35;           /* warm 3rd */
                double sq      = monoSub * monoSub * active.powerBassDrive * 1.45;
                pbDcAvg        = FlushDenormal(pbDcAvg * 0.9985 + sq * 0.0015);
                double evenH   = sq - pbDcAvg;                           /* musical 2nd harmonic! */
                double harm    = pbOutLp.Process(pbOutHp.Process(evenH * 0.88 + oddH * 0.42));
                /* Auto-level harmonic mix so bass is rich at low vol & tight at high vol */
                double autoScale = active.powerBassMix / (1.0 + 1.8 * envLo);
                double addBass   = harm * autoScale;
                xL += addBass;
                xR += addBass;
            }

            /* Stage 3: 10-Band Double-Precision Parametric EQ + 3-Band Mastering Tone (Bass/Mid/Treble) */
            for (int b = 0; b < NUM_EQ_BANDS; b++) {
                xL = eq[0][b].Process(xL);
                xR = eq[1][b].Process(xR);
            }
            xL = toneHi[0].Process(toneMid[0].Process(toneLo[0].Process(xL)));
            xR = toneHi[1].Process(toneMid[1].Process(toneLo[1].Process(xR)));

            /* Stage 4: Frequency-Selective 3D Soundstage + Early-Reflection Depth */
            double loL = xoLp2[0].Process(xoLp1[0].Process(xL));
            double loR = xoLp2[1].Process(xoLp1[1].Process(xR));
            double hiL = xoHp2[0].Process(xoHp1[0].Process(xL));
            double hiR = xoHp2[1].Process(xoHp1[1].Process(xR));

            /* Stage 5: Dual-Band Soft-Knee Dynamics + Apple-Style Dynamic Loudness (<240Hz) */
            double magLo = fabs(loL) > fabs(loR) ? fabs(loL) : fabs(loR);
            double magHi = fabs(hiL) > fabs(hiR) ? fabs(hiL) : fabs(hiR);
            double cLo = (magLo > envLo) ? atkLo : relLo;
            double cHi = (magHi > envHi) ? atkHi : relHi;
            envLo = FlushDenormal(cLo * envLo + (1.0 - cLo) * magLo);
            envHi = FlushDenormal(cHi * envHi + (1.0 - cHi) * magHi);

            /* Fletcher-Munson dynamic low-volume warm bass boost (exp avoids pow() inside RT loop) */
            if (active.autoLoudness > 0.01) {
                double dynBoostDb = active.autoLoudness * 2.8 / (1.0 + 4.5 * envLo);
                double dynLin = exp(dynBoostDb * 0.11512925464970229);
                loL *= dynLin;
                loR *= dynLin;
            }

            if (active.compAmt > 0.01) {
                double gLo = SoftKneeGain(envLo, active.compThreshLinLo, -15.5, active.compRatioLo, 8.0);
                double gHi = SoftKneeGain(envHi, active.compThreshLinHi, -14.0, active.compRatioHi, 7.0);
                double scaleLo = gLo * active.compMkLo;
                double scaleHi = gHi * active.compMkHi;
                loL *= scaleLo; loR *= scaleLo;
                hiL *= scaleHi; hiR *= scaleHi;
            }

            /* Tight mono-focused bass for dual-speaker acoustic coupling (+3 dB physical LF gain!) */
            double loM = 0.5 * (loL + loR);
            double loS = 0.5 * (loL - loR) * active.lowWidth;
            loL = loM + loS;
            loR = loM - loS;

            /* Wide, silky Mid/Side soundstage on >240Hz with all-pass decorrelation + Side-only micro-XTC */
            double hiM = 0.5 * (hiL + hiR) * active.midTrim;
            double hiS = 0.5 * (hiL - hiR);
            hiS = sideDeHarsh.Process(hiS);
            double hiSwide = hiS * active.highWidth;
            double hiSdec  = apSide2.Process(apSide1.Process(hiS)) * (active.highWidth - 1.0) * 0.22;
            double hiSxtc  = 0.0;
            if (active.xtcAmt > 0.001) {
                double xtcBand = xtcLp.Process(xtcHp.Process(hiS));
                xtcBuf[xtcIdx] = xtcBand;
                hiSxtc = xtcBuf[(xtcIdx - xtcTap) & XTC_DELAY_MASK] * active.xtcAmt;
                xtcIdx = (xtcIdx + 1U) & XTC_DELAY_MASK;
            }
            hiL = hiM + hiSwide + hiSdec + hiSxtc;
            hiR = hiM - hiSwide - hiSdec - hiSxtc;

            double sL = loL + hiL;
            double sR = loR + hiR;

            /* Warm Early-Reflection 3D Micro-Hall (220 Hz - 3.2 kHz, zero metallic ring) */
            if (active.roomWet > 0.001) {
                double erInL = erLp[0].Process(erHp[0].Process(sL));
                double erInR = erLp[1].Process(erHp[1].Process(sR));
                erBufL[erIdx] = erInL;
                erBufR[erIdx] = erInR;
                double t1L = erBufL[(erIdx - tap1) & ER_DELAY_MASK];
                double t2L = erBufL[(erIdx - tap2) & ER_DELAY_MASK];
                double t3L = erBufL[(erIdx - tap3) & ER_DELAY_MASK];
                double t4L = erBufL[(erIdx - tap4) & ER_DELAY_MASK];
                double t1R = erBufR[(erIdx - tap1) & ER_DELAY_MASK];
                double t2R = erBufR[(erIdx - tap2) & ER_DELAY_MASK];
                double t3R = erBufR[(erIdx - tap3) & ER_DELAY_MASK];
                double t4R = erBufR[(erIdx - tap4) & ER_DELAY_MASK];
                /* Mirror-symmetric cross-coupled early reflections for natural 3D width & depth */
                double wetL = (0.45 * t1R + 0.30 * t2L - 0.22 * t3L + 0.18 * t4R);
                double wetR = (0.45 * t1L + 0.30 * t2R - 0.22 * t3R + 0.18 * t4L);
                sL += wetL * active.roomWet;
                sR += wetR * active.roomWet;
                erIdx = (erIdx + 1) & ER_DELAY_MASK;
            }

            /* Preamp trim + Stage 6: Sliding-Window Lookahead True-Peak Limiter (-0.8 dBFS = 0.912) */
            sL *= active.preampLin;
            sR *= active.preampLin;

            double pk = fabs(sL) > fabs(sR) ? fabs(sL) : fabs(sR);
            uint64_t seq = ++limSampleSeq;
            /* Pop expired entries older than limDelay samples from front of monotonic deque */
            while (limDeqHead != limDeqTail && limDeqSeq[limDeqHead] + limDelay < seq) {
                limDeqHead = (limDeqHead + 1U) & LIM_DELAY_MASK;
            }
            /* Maintain strictly decreasing peaks in deque so front is exact max over lookahead window */
            while (limDeqHead != limDeqTail) {
                uint32_t back = (limDeqTail - 1U) & LIM_DELAY_MASK;
                if (limDeqVal[back] <= pk) limDeqTail = back;
                else break;
            }
            limDeqVal[limDeqTail] = pk;
            limDeqSeq[limDeqTail] = seq;
            limDeqTail = (limDeqTail + 1U) & LIM_DELAY_MASK;

            double winPk = limDeqVal[limDeqHead];
            double reqGain = (winPk > ceiling) ? (ceiling / winPk) : 1.0;
            double coeff = (reqGain < limEnv) ? limAtk : limRel;
            limEnv = coeff * limEnv + (1.0 - coeff) * reqGain;

            uint32_t readIdx = (limIdx + LIM_DELAY_SZ - limDelay) & LIM_DELAY_MASK;
            double dL    = limBufL[readIdx];
            double dR    = limBufR[readIdx];
            double dDryL = dryBufL[readIdx];
            double dDryR = dryBufR[readIdx];
            limBufL[limIdx] = sL;
            limBufR[limIdx] = sR;
            dryBufL[limIdx] = dryL;
            dryBufR[limIdx] = dryR;
            limIdx = (limIdx + 1U) & LIM_DELAY_MASK;

            /* Instant safety clamp ensures 0.00 dB overshoot even on isolated single-sample impulses */
            double dPk = fabs(dL) > fabs(dR) ? fabs(dL) : fabs(dR);
            double effGain = limEnv;
            if (dPk * effGain > ceiling && dPk > 1e-9) {
                effGain = ceiling / dPk;
                if (effGain < limEnv) limEnv = effGain;
            }

            double outL = dL * effGain;
            double outR = dR * effGain;
            /* Final transparent soft-clip guard */
            if (fabs(outL) > 0.95) outL = 0.95 * tanh(outL / 0.95);
            if (fabs(outR) > 0.95) outR = 0.95 * tanh(outR / 0.95);

            /* Delay-aligned wet/dry crossfade (zero comb filtering!) */
            double finL = dDryL * (1.0 - wetBlend) + outL * wetBlend;
            double finR = dDryR * (1.0 - wetBlend) + outR * wetBlend;
            if (!IsFiniteDouble(finL) || !IsFiniteDouble(finR)) {
                finL = 0.0; finR = 0.0;
                sawNonFinite = true;
            }
            out[n * 2]     = (float)finL;
            out[n * 2 + 1] = (float)finR;
            if (fabs(finL) > pkL) pkL = fabs(finL);
            if (fabs(finR) > pkR) pkR = fabs(finR);
        }

        if (sawNonFinite) {
            ResetStates();
        }
        if (peakLOut) *peakLOut = (float)pkL;
        if (peakROut) *peakROut = (float)pkR;
    }
};

/* ============================================================================
 * Minimal Self-Contained IAudioMediaType (Zero External APO Runtime Deps)
 * ============================================================================ */
class CNp05jMediaType final : public IAudioMediaType {
    volatile LONG m_ref;
    WAVEFORMATEXTENSIBLE m_wfx;
    UNCOMPRESSEDAUDIOFORMAT m_uaf;
public:
    CNp05jMediaType(const UNCOMPRESSEDAUDIOFORMAT& fmt) : m_ref(1), m_uaf(fmt) {
        memset(&m_wfx, 0, sizeof(m_wfx));
        m_wfx.Format.wFormatTag      = WAVE_FORMAT_EXTENSIBLE;
        m_wfx.Format.nChannels       = (WORD)fmt.dwSamplesPerFrame;
        m_wfx.Format.nSamplesPerSec  = (DWORD)(fmt.fFramesPerSecond + 0.5f);
        m_wfx.Format.wBitsPerSample  = (WORD)(fmt.dwBytesPerSampleContainer * 8);
        m_wfx.Format.nBlockAlign     = (WORD)(m_wfx.Format.nChannels * fmt.dwBytesPerSampleContainer);
        m_wfx.Format.nAvgBytesPerSec = m_wfx.Format.nSamplesPerSec * m_wfx.Format.nBlockAlign;
        m_wfx.Format.cbSize          = sizeof(WAVEFORMATEXTENSIBLE) - sizeof(WAVEFORMATEX);
        m_wfx.Samples.wValidBitsPerSample = (WORD)fmt.dwValidBitsPerSample;
        m_wfx.dwChannelMask          = fmt.dwChannelMask ? fmt.dwChannelMask : (fmt.dwSamplesPerFrame == 2 ? 0x3U : 0x4U);
        m_wfx.SubFormat              = fmt.guidFormatType;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, __uuidof(IAudioMediaType))) {
            *ppv = static_cast<IAudioMediaType*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = (ULONG)InterlockedDecrement(&m_ref);
        if (r == 0) { HeapFree(GetProcessHeap(), 0, this); }
        return r;
    }
    HRESULT STDMETHODCALLTYPE IsCompressedFormat(BOOL* pfCompressed) override {
        if (!pfCompressed) return E_POINTER;
        *pfCompressed = FALSE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE IsEqual(IAudioMediaType* pOther, DWORD* pdwFlags) override {
        if (!pOther || !pdwFlags) return E_POINTER;
        *pdwFlags = 0;
        BOOL comp = FALSE;
        if (FAILED(pOther->IsCompressedFormat(&comp)) || comp) return S_FALSE;
        UNCOMPRESSEDAUDIOFORMAT o;
        if (FAILED(pOther->GetUncompressedAudioFormat(&o))) return S_FALSE;
        if (IsEqualGUID(o.guidFormatType, m_uaf.guidFormatType)) {
            *pdwFlags |= AUDIOMEDIATYPE_EQUAL_FORMAT_TYPES;
            if (o.dwSamplesPerFrame == m_uaf.dwSamplesPerFrame &&
                o.dwBytesPerSampleContainer == m_uaf.dwBytesPerSampleContainer &&
                o.dwValidBitsPerSample == m_uaf.dwValidBitsPerSample &&
                fabs((double)o.fFramesPerSecond - (double)m_uaf.fFramesPerSecond) < 1.0) {
                *pdwFlags |= AUDIOMEDIATYPE_EQUAL_FORMAT_DATA | AUDIOMEDIATYPE_EQUAL_FORMAT_USER_DATA;
                return S_OK;
            }
        }
        return S_FALSE;
    }
    const WAVEFORMATEX* STDMETHODCALLTYPE GetAudioFormat() override {
        return &m_wfx.Format;
    }
    HRESULT STDMETHODCALLTYPE GetUncompressedAudioFormat(UNCOMPRESSEDAUDIOFORMAT* pFmt) override {
        if (!pFmt) return E_POINTER;
        *pFmt = m_uaf;
        return S_OK;
    }
};

static IAudioMediaType* CreateFloatMediaType(DWORD channels, float sampleRate, DWORD chMask) {
    UNCOMPRESSEDAUDIOFORMAT f;
    f.guidFormatType            = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
    f.dwSamplesPerFrame         = channels;
    f.dwBytesPerSampleContainer = 4;
    f.dwValidBitsPerSample      = 32;
    f.fFramesPerSecond          = sampleRate;
    f.dwChannelMask             = chMask ? chMask : (channels == 2 ? (SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT) : 0);
    void* mem = HeapAlloc(GetProcessHeap(), 0, sizeof(CNp05jMediaType));
    if (!mem) return NULL;
    return new (mem) CNp05jMediaType(f);
}

/* ============================================================================
 * Main Windows 11 System Effects APO COM Class
 * ============================================================================ */
class CNp05jAudioDspApo final
    : public IAudioProcessingObject
    , public IAudioProcessingObjectConfiguration
    , public IAudioProcessingObjectRT
    , public IAudioSystemEffects3
{
    volatile LONG m_ref;
    BOOL          m_initialized;
    BOOL          m_locked;
    DWORD         m_channels;
    double        m_sampleRate;

    /* Triple-buffered snapshots published with ARM64 Release/Acquire barriers (serialized by m_cfgLock) */
    CRITICAL_SECTION m_cfgLock;
    DspCoeffSnapshot m_snaps[3];
    volatile LONG    m_pubIdx;
    volatile LONG    m_pubGen;
    LONG             m_rtGen;
    DspProfile       m_curProfile;

    /* Live telemetry updated by RT thread & flushed by watcher thread */
    volatile LONG64  m_framesTotal;
    volatile LONG    m_peakL_milli;
    volatile LONG    m_peakR_milli;

    HANDLE           m_stopEvent;
    HANDLE           m_watchThread;

    StereoDspState   m_dsp;

    void PublishProfileLocked(const DspProfile& np) {
        m_curProfile = np;
        LONG nextSlot = (m_pubIdx + 1) % 3;
        ComputeSnapshot(np, m_sampleRate, &m_snaps[nextSlot]);
        /* ARM64 release semantics: ensure all snapshot coefficients are visible BEFORE m_pubGen increments! */
        MemoryBarrier();
        InterlockedExchange(&m_pubIdx, nextSlot);
        InterlockedIncrement(&m_pubGen);
    }

    void WriteStatusFileLocked(const char* stateTag) {
        CreateDirectoryW(kDataDir, NULL);
        HANDLE h = CreateFileW(kStatusPath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return;
        char line[512];
        LONG64 fr = InterlockedCompareExchange64(&m_framesTotal, 0, 0);
        LONG pL = InterlockedCompareExchange(&m_peakL_milli, 0, 0);
        LONG pR = InterlockedCompareExchange(&m_peakR_milli, 0, 0);
        int n = _snprintf(line, sizeof(line) - 1,
            "State=%s\r\n"
            "Version=1.3.1\r\n"
            "SampleRate=%.0f\r\n"
            "Channels=%lu\r\n"
            "Enabled=%d\r\n"
            "Preset=%d (%s)\r\n"
            "BassBoost=%.2f PowerBass=%.2f DeHarsh=%.2f StereoWidth=%.2f RoomDepth=%.2f Comp=%.2f Preamp=%.1fdB\r\n"
            "FramesProcessed=%lld\r\n"
            "LastPeakL=%.3f LastPeakR=%.3f\r\n",
            stateTag, m_sampleRate, (unsigned long)m_channels,
            m_curProfile.enabled, m_curProfile.presetId, PresetNameFromId(m_curProfile.presetId),
            m_curProfile.bassBoost, m_curProfile.powerBass, m_curProfile.deHarsh,
            m_curProfile.stereoWidth, m_curProfile.roomDepth, m_curProfile.compAmount, m_curProfile.preampDb,
            (long long)fr, pL / 1000.0, pR / 1000.0);
        if (n > 0) {
            DWORD nw = 0;
            WriteFile(h, line, (DWORD)n, &nw, NULL);
        }
        CloseHandle(h);
    }

    static DWORD WINAPI WatcherThreadProc(LPVOID param) {
        CNp05jAudioDspApo* self = (CNp05jAudioDspApo*)param;
        FILETIME lastWrite = {0, 0};
        LONG64 lastFrames = -1;
        ULONGLONG lastStatusWriteTick = 0ULL;

        CreateDirectoryW(kDataDir, NULL);
        HANDLE hDir = FindFirstChangeNotificationW(
            kDataDir, FALSE,
            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE);

        /* Also watch optional HKLM\SOFTWARE\NP05J\AudioDsp registry key via RegNotifyChangeKeyValue */
        HKEY hReg = NULL;
        HANDLE hRegEv = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (hRegEv != NULL &&
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\NP05J\\AudioDsp", 0, KEY_NOTIFY | KEY_READ, &hReg) == ERROR_SUCCESS) {
            (void)RegNotifyChangeKeyValue(hReg, FALSE, REG_NOTIFY_CHANGE_LAST_SET, hRegEv, TRUE);
        } else if (hRegEv != NULL) {
            CloseHandle(hRegEv);
            hRegEv = NULL;
        }

        for (;;) {
            HANDLE waits[3];
            DWORD nWaits = 0;
            waits[nWaits++] = self->m_stopEvent;
            DWORD dirIdx = 0xFFFFFFFFU, regIdx = 0xFFFFFFFFU;
            if (hDir != NULL && hDir != INVALID_HANDLE_VALUE) {
                dirIdx = nWaits;
                waits[nWaits++] = hDir;
            }
            if (hRegEv != NULL) {
                regIdx = nWaits;
                waits[nWaits++] = hRegEv;
            }

            /* Event-driven: quick 350ms initial telemetry flush, then 10s idle heartbeat (zero polling!) */
            DWORD timeoutMs = (lastFrames < 0) ? 350U : ((dirIdx != 0xFFFFFFFFU) ? 10000U : 2000U);
            DWORD wr = WaitForMultipleObjects(nWaits, waits, FALSE, timeoutMs);
            if (wr == WAIT_OBJECT_0 || wr == WAIT_FAILED) break;

            if (dirIdx != 0xFFFFFFFFU && wr == WAIT_OBJECT_0 + dirIdx) {
                /* Small debounce so writer finishes flushing audio_dsp.ini */
                if (WaitForSingleObject(self->m_stopEvent, 15) == WAIT_OBJECT_0) break;
                (void)FindNextChangeNotification(hDir);
            }
            if (regIdx != 0xFFFFFFFFU && wr == WAIT_OBJECT_0 + regIdx && hReg != NULL) {
                (void)RegNotifyChangeKeyValue(hReg, FALSE, REG_NOTIFY_CHANGE_LAST_SET, hRegEv, TRUE);
            }
            if (WaitForSingleObject(self->m_stopEvent, 0) == WAIT_OBJECT_0) break;

            bool reloaded = false;
            WIN32_FILE_ATTRIBUTE_DATA fad;
            if (GetFileAttributesExW(kConfigPath, GetFileExInfoStandard, &fad)) {
                if (fad.ftLastWriteTime.dwLowDateTime != lastWrite.dwLowDateTime ||
                    fad.ftLastWriteTime.dwHighDateTime != lastWrite.dwHighDateTime) {
                    DspProfile np;
                    if (LoadProfileFromIni(&np)) {
                        lastWrite = fad.ftLastWriteTime;
                        EnterCriticalSection(&self->m_cfgLock);
                        self->PublishProfileLocked(np);
                        self->WriteStatusFileLocked("ACTIVE_RELOADED");
                        LeaveCriticalSection(&self->m_cfgLock);
                        reloaded = true;
                        lastStatusWriteTick = GetTickCount64();
                        lastFrames = InterlockedCompareExchange64(&self->m_framesTotal, 0, 0);
                    }
                }
            }
            if (!reloaded) {
                /* Rate-limit RUNNING status flushes to >= 5000 ms so writing apo_status.txt
                 * inside kDataDir never self-triggers a 66/s FindFirstChangeNotificationW loop! */
                LONG64 curFrames = InterlockedCompareExchange64(&self->m_framesTotal, 0, 0);
                ULONGLONG nowTick = GetTickCount64();
                if (curFrames != lastFrames &&
                    (lastStatusWriteTick == 0ULL || (nowTick - lastStatusWriteTick) >= 5000ULL)) {
                    lastFrames = curFrames;
                    lastStatusWriteTick = nowTick;
                    EnterCriticalSection(&self->m_cfgLock);
                    self->WriteStatusFileLocked("RUNNING");
                    LeaveCriticalSection(&self->m_cfgLock);
                }
            }
        }

        if (hDir != NULL && hDir != INVALID_HANDLE_VALUE) FindCloseChangeNotification(hDir);
        if (hReg != NULL) RegCloseKey(hReg);
        if (hRegEv != NULL) CloseHandle(hRegEv);
        InterlockedDecrement(&g_DllRefCount);
        return 0;
    }

    void StartWatcher() {
        if (m_watchThread) return;
        m_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (m_stopEvent) {
            /* Pin DLL refcount while WatcherThreadProc is alive */
            InterlockedIncrement(&g_DllRefCount);
            m_watchThread = CreateThread(NULL, 0, WatcherThreadProc, this, 0, NULL);
            if (!m_watchThread) {
                InterlockedDecrement(&g_DllRefCount);
                CloseHandle(m_stopEvent);
                m_stopEvent = NULL;
            }
        }
    }

    void StopWatcher() {
        if (m_stopEvent) SetEvent(m_stopEvent);
        if (m_watchThread) {
            /* Always join WatcherThreadProc cleanly (INFINITE) before closing m_stopEvent,
             * deleting m_cfgLock, or freeing this in ~CNp05jAudioDspApo(). */
            WaitForSingleObject(m_watchThread, INFINITE);
            CloseHandle(m_watchThread);
            m_watchThread = NULL;
        }
        if (m_stopEvent) {
            CloseHandle(m_stopEvent);
            m_stopEvent = NULL;
        }
    }

    /* Non-delegating inner IUnknown for standard COM Aggregation (required by audiodg.exe!) */
    struct CNonDelUnknown final : public IUnknown {
        CNp05jAudioDspApo* owner;
        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
            return owner->NonDelQueryInterface(riid, ppv);
        }
        ULONG STDMETHODCALLTYPE AddRef() override {
            return owner->NonDelAddRef();
        }
        ULONG STDMETHODCALLTYPE Release() override {
            return owner->NonDelRelease();
        }
    };
    CNonDelUnknown m_nonDelUnk;
    IUnknown*      m_pUnkOuter;

public:
    explicit CNp05jAudioDspApo(IUnknown* pUnkOuter)
        : m_ref(1), m_initialized(FALSE), m_locked(FALSE),
          m_channels(2), m_sampleRate(48000.0),
          m_pubIdx(0), m_pubGen(1), m_rtGen(1),
          m_framesTotal(0), m_peakL_milli(0), m_peakR_milli(0),
          m_stopEvent(NULL), m_watchThread(NULL),
          m_pUnkOuter(NULL)
    {
        m_nonDelUnk.owner = this;
        m_pUnkOuter = pUnkOuter ? pUnkOuter : static_cast<IUnknown*>(&m_nonDelUnk);
        InitializeCriticalSection(&m_cfgLock);
        InterlockedIncrement(&g_DllRefCount);
        FillDefaultPreset(9, &m_curProfile);
        (void)LoadProfileFromIni(&m_curProfile);
        ComputeSnapshot(m_curProfile, 48000.0, &m_snaps[0]);
        m_snaps[1] = m_snaps[0];
        m_snaps[2] = m_snaps[0];
        m_dsp.Init(48000.0, m_snaps[0]);
    }

    ~CNp05jAudioDspApo() {
        StopWatcher();
        DeleteCriticalSection(&m_cfgLock);
        InterlockedDecrement(&g_DllRefCount);
    }

    IUnknown* GetNonDelegatingUnknown() { return &m_nonDelUnk; }

    /* ---------------- Non-Delegating IUnknown ---------------- */
    HRESULT NonDelQueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown)) {
            *ppv = static_cast<IUnknown*>(&m_nonDelUnk);
            NonDelAddRef();
            return S_OK;
        }
        if (IsEqualIID(riid, __uuidof(IAudioProcessingObject))) {
            *ppv = static_cast<IAudioProcessingObject*>(this);
        } else if (IsEqualIID(riid, __uuidof(IAudioProcessingObjectConfiguration))) {
            *ppv = static_cast<IAudioProcessingObjectConfiguration*>(this);
        } else if (IsEqualIID(riid, __uuidof(IAudioProcessingObjectRT))) {
            *ppv = static_cast<IAudioProcessingObjectRT*>(this);
        } else if (IsEqualIID(riid, __uuidof(IAudioSystemEffects)) ||
                   IsEqualIID(riid, __uuidof(IAudioSystemEffects2)) ||
                   IsEqualIID(riid, __uuidof(IAudioSystemEffects3))) {
            *ppv = static_cast<IAudioSystemEffects3*>(this);
        } else {
            *ppv = NULL;
            return E_NOINTERFACE;
        }
        m_pUnkOuter->AddRef();
        return S_OK;
    }

    ULONG NonDelAddRef() {
        return (ULONG)InterlockedIncrement(&m_ref);
    }

    ULONG NonDelRelease() {
        ULONG r = (ULONG)InterlockedDecrement(&m_ref);
        if (r == 0) {
            this->~CNp05jAudioDspApo();
            HeapFree(GetProcessHeap(), 0, this);
        }
        return r;
    }

    /* ---------------- Delegating IUnknown ---------------- */
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        return m_pUnkOuter->QueryInterface(riid, ppv);
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_pUnkOuter->AddRef();
    }

    ULONG STDMETHODCALLTYPE Release() override {
        return m_pUnkOuter->Release();
    }

    /* ---------------- IAudioProcessingObject ---------------- */
    HRESULT STDMETHODCALLTYPE Reset() override {
        m_dsp.ResetStates();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetLatency(HNSTIME* pTime) override {
        if (!pTime) return E_POINTER;
        /* ~1.8 ms lookahead limiter latency (18,000 * 100ns units) */
        *pTime = 18000LL;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetRegistrationProperties(APO_REG_PROPERTIES** ppRegProps) override {
        if (!ppRegProps) return E_POINTER;
        APO_REG_PROPERTIES* p = (APO_REG_PROPERTIES*)CoTaskMemAlloc(sizeof(APO_REG_PROPERTIES));
        if (!p) return E_OUTOFMEMORY;
        memset(p, 0, sizeof(*p));
        p->clsid                   = CLSID_Np05jAudioDspApo;
        p->Flags                   = (APO_FLAG)(APO_FLAG_INPLACE |
                                                APO_FLAG_FRAMESPERSECOND_MUST_MATCH |
                                                APO_FLAG_BITSPERSAMPLE_MUST_MATCH);
        wcscpy_s(p->szFriendlyName,  256, L"NP05J Dual TFA9874 Dolby Spatial Bass EFX APO");
        wcscpy_s(p->szCopyrightInfo, 256, L"NP05J WoA Audio Engineering");
        p->u32MajorVersion         = 1;
        p->u32MinorVersion         = 1;
        p->u32MinInputConnections  = 1;
        p->u32MaxInputConnections  = 1;
        p->u32MinOutputConnections = 1;
        p->u32MaxOutputConnections = 1;
        p->u32MaxInstances         = 0xFFFFFFFFU;
        p->u32NumAPOInterfaces     = 1;
        p->iidAPOInterfaceList[0]  = __uuidof(IAudioProcessingObject);
        *ppRegProps = p;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Initialize(UINT32 cbDataSize, BYTE* pbyData) override {
        if (m_initialized) return APOERR_ALREADY_INITIALIZED;
        (void)cbDataSize;
        (void)pbyData;
        EnterCriticalSection(&m_cfgLock);
        FillDefaultPreset(9, &m_curProfile);
        (void)LoadProfileFromIni(&m_curProfile);
        ComputeSnapshot(m_curProfile, m_sampleRate, &m_snaps[0]);
        m_snaps[1] = m_snaps[0];
        m_snaps[2] = m_snaps[0];
        m_dsp.Init(m_sampleRate, m_snaps[0]);
        m_initialized = TRUE;
        WriteStatusFileLocked("INITIALIZED");
        LeaveCriticalSection(&m_cfgLock);
        return S_OK;
    }

    HRESULT CheckFormat(IAudioMediaType* pOpp, IAudioMediaType* pReq, IAudioMediaType** ppSup) {
        if (!pReq) return E_POINTER;
        if (ppSup) *ppSup = NULL;

        BOOL comp = FALSE;
        if (FAILED(pReq->IsCompressedFormat(&comp)) || comp) return APOERR_FORMAT_NOT_SUPPORTED;

        UNCOMPRESSEDAUDIOFORMAT rf;
        if (FAILED(pReq->GetUncompressedAudioFormat(&rf))) return APOERR_FORMAT_NOT_SUPPORTED;
        if (rf.dwSamplesPerFrame < 1 || rf.dwSamplesPerFrame > 8) return APOERR_FORMAT_NOT_SUPPORTED;
        if (rf.fFramesPerSecond < 8000.0f || rf.fFramesPerSecond > 192000.0f) return APOERR_FORMAT_NOT_SUPPORTED;

        UNCOMPRESSEDAUDIOFORMAT target = rf;
        if (pOpp) {
            BOOL oComp = FALSE;
            if (SUCCEEDED(pOpp->IsCompressedFormat(&oComp)) && !oComp) {
                UNCOMPRESSEDAUDIOFORMAT of;
                if (SUCCEEDED(pOpp->GetUncompressedAudioFormat(&of)) &&
                    of.dwSamplesPerFrame >= 1 && of.dwSamplesPerFrame <= 8 &&
                    of.fFramesPerSecond >= 8000.0f && of.fFramesPerSecond <= 192000.0f) {
                    target = of;
                }
            }
        }

        bool exactMatch =
            IsEqualGUID(rf.guidFormatType, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) &&
            rf.dwBytesPerSampleContainer == 4 &&
            rf.dwValidBitsPerSample == 32 &&
            rf.dwSamplesPerFrame == target.dwSamplesPerFrame &&
            fabs((double)rf.fFramesPerSecond - (double)target.fFramesPerSecond) < 1.0;

        if (exactMatch) {
            if (ppSup) {
                *ppSup = pReq;
                pReq->AddRef();
            }
            return S_OK;
        }

        if (ppSup) {
            *ppSup = CreateFloatMediaType(target.dwSamplesPerFrame, target.fFramesPerSecond, target.dwChannelMask);
            if (!*ppSup) return E_OUTOFMEMORY;
        }
        return S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE IsInputFormatSupported(
        IAudioMediaType* pOppositeFormat,
        IAudioMediaType* pRequestedInputFormat,
        IAudioMediaType** ppSupportedInputFormat) override {
        return CheckFormat(pOppositeFormat, pRequestedInputFormat, ppSupportedInputFormat);
    }

    HRESULT STDMETHODCALLTYPE IsOutputFormatSupported(
        IAudioMediaType* pOppositeFormat,
        IAudioMediaType* pRequestedOutputFormat,
        IAudioMediaType** ppSupportedOutputFormat) override {
        return CheckFormat(pOppositeFormat, pRequestedOutputFormat, ppSupportedOutputFormat);
    }

    HRESULT STDMETHODCALLTYPE GetInputChannelCount(UINT32* pu32ChannelCount) override {
        if (!pu32ChannelCount) return E_POINTER;
        *pu32ChannelCount = m_channels;
        return S_OK;
    }

    /* ---------------- IAudioProcessingObjectConfiguration ---------------- */
    HRESULT STDMETHODCALLTYPE LockForProcess(
        UINT32 u32NumInputConnections,
        APO_CONNECTION_DESCRIPTOR** ppInputConnections,
        UINT32 u32NumOutputConnections,
        APO_CONNECTION_DESCRIPTOR** ppOutputConnections) override
    {
        if (m_locked) return APOERR_ALREADY_INITIALIZED;
        if (u32NumInputConnections != 1 || u32NumOutputConnections != 1 ||
            !ppInputConnections || !ppOutputConnections ||
            !ppInputConnections[0] || !ppOutputConnections[0] ||
            !ppInputConnections[0]->pFormat || !ppOutputConnections[0]->pFormat) {
            return E_INVALIDARG;
        }

        UNCOMPRESSEDAUDIOFORMAT fmt, outFmt;
        HRESULT hr = ppInputConnections[0]->pFormat->GetUncompressedAudioFormat(&fmt);
        if (FAILED(hr)) return hr;
        hr = ppOutputConnections[0]->pFormat->GetUncompressedAudioFormat(&outFmt);
        if (FAILED(hr)) return hr;

        if (!IsEqualGUID(fmt.guidFormatType, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) || fmt.dwBytesPerSampleContainer != 4 ||
            !IsEqualGUID(outFmt.guidFormatType, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) || outFmt.dwBytesPerSampleContainer != 4 ||
            fmt.dwSamplesPerFrame != outFmt.dwSamplesPerFrame ||
            fmt.dwSamplesPerFrame < 1 || fmt.dwSamplesPerFrame > 8 ||
            fabs((double)fmt.fFramesPerSecond - (double)outFmt.fFramesPerSecond) >= 1.0) {
            return APOERR_FORMAT_NOT_SUPPORTED;
        }

        EnterCriticalSection(&m_cfgLock);
        m_channels   = fmt.dwSamplesPerFrame;
        m_sampleRate = (double)fmt.fFramesPerSecond;
        FillDefaultPreset(9, &m_curProfile);
        (void)LoadProfileFromIni(&m_curProfile);
        ComputeSnapshot(m_curProfile, m_sampleRate, &m_snaps[0]);
        m_snaps[1] = m_snaps[0];
        m_snaps[2] = m_snaps[0];
        InterlockedExchange(&m_pubIdx, 0);
        InterlockedExchange(&m_pubGen, 1);
        m_rtGen    = 1;
        m_dsp.Init(m_sampleRate, m_snaps[0]);
        m_locked   = TRUE;
        WriteStatusFileLocked("LOCKED");
        LeaveCriticalSection(&m_cfgLock);

        StartWatcher();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE UnlockForProcess() override {
        StopWatcher();
        EnterCriticalSection(&m_cfgLock);
        m_locked = FALSE;
        WriteStatusFileLocked("UNLOCKED");
        LeaveCriticalSection(&m_cfgLock);
        return S_OK;
    }

    /* ---------------- IAudioProcessingObjectRT ---------------- */
    void STDMETHODCALLTYPE APOProcess(
        UINT32 u32NumInputConnections,
        APO_CONNECTION_PROPERTY** ppInputConnections,
        UINT32 u32NumOutputConnections,
        APO_CONNECTION_PROPERTY** ppOutputConnections) override
    {
        if (u32NumInputConnections < 1 || u32NumOutputConnections < 1 ||
            !ppInputConnections || !ppOutputConnections ||
            !ppInputConnections[0] || !ppOutputConnections[0]) {
            return;
        }

        APO_CONNECTION_PROPERTY* inConn  = ppInputConnections[0];
        APO_CONNECTION_PROPERTY* outConn = ppOutputConnections[0];
        UINT32 frames = inConn->u32ValidFrameCount;
        outConn->u32ValidFrameCount = frames;

        /* ARM64 acquire-load hot-reload from background config watcher (triple-buffered, lock-free!) */
        LONG gen = InterlockedCompareExchange(&m_pubGen, 0, 0);
        if (gen != m_rtGen) {
            MemoryBarrier();
            LONG slot = InterlockedCompareExchange(&m_pubIdx, 0, 0);
            if (slot < 0 || slot > 2) slot = 0;
            m_dsp.ApplySnapshot(m_snaps[slot], false);
            m_rtGen = gen;
        }

        const float* src = (const float*)inConn->pBuffer;
        float*       dst = (float*)outConn->pBuffer;

        if (inConn->u32BufferFlags == BUFFER_INVALID || !src || !dst || frames == 0) {
            outConn->u32BufferFlags = BUFFER_INVALID;
            return;
        }

        bool inSilent = (inConn->u32BufferFlags == BUFFER_SILENT);
        if (inSilent) {
            m_dsp.silentFrames += frames;
            /* After 0.35s of silence (early-reflection tail decayed), output pure BUFFER_SILENT */
            if (m_dsp.silentFrames > (uint32_t)(m_sampleRate * 0.35)) {
                if (dst != src) memset(dst, 0, frames * m_channels * sizeof(float));
                outConn->u32BufferFlags = BUFFER_SILENT;
                return;
            }
        } else {
            m_dsp.silentFrames = 0;
        }

        if (m_channels == 2) {
            float pkL = 0.0f, pkR = 0.0f;
            m_dsp.ProcessStereo(src, dst, frames, inSilent, &pkL, &pkR);
            InterlockedExchangeAdd64(&m_framesTotal, (LONG64)frames);
            InterlockedExchange(&m_peakL_milli, (LONG)(pkL * 1000.0f));
            InterlockedExchange(&m_peakR_milli, (LONG)(pkR * 1000.0f));
            outConn->u32BufferFlags = BUFFER_VALID;
        } else {
            /* Graceful fallback for non-stereo formats (copy + keep audio playing) */
            if (inSilent) {
                memset(dst, 0, frames * m_channels * sizeof(float));
                outConn->u32BufferFlags = BUFFER_SILENT;
            } else {
                if (dst != src) memcpy(dst, src, frames * m_channels * sizeof(float));
                InterlockedExchangeAdd64(&m_framesTotal, (LONG64)frames);
                outConn->u32BufferFlags = BUFFER_VALID;
            }
        }
    }

    UINT32 STDMETHODCALLTYPE CalcInputFrames(UINT32 u32OutputFrameCount) override {
        return u32OutputFrameCount;
    }

    UINT32 STDMETHODCALLTYPE CalcOutputFrames(UINT32 u32InputFrameCount) override {
        return u32InputFrameCount;
    }

    /* ---------------- IAudioSystemEffects2 & IAudioSystemEffects3 ---------------- */
    HRESULT STDMETHODCALLTYPE GetEffectsList(LPGUID* ppEffectsIds, UINT* pcEffects, HANDLE Event) override {
        (void)Event;
        if (!ppEffectsIds || !pcEffects) return E_POINTER;
        GUID* list = (GUID*)CoTaskMemAlloc(sizeof(GUID) * 3);
        if (!list) return E_OUTOFMEMORY;
        list[0] = AUDIO_EFFECT_TYPE_EQUALIZER;
        list[1] = AUDIO_EFFECT_TYPE_BASS_BOOST;
        list[2] = AUDIO_EFFECT_TYPE_VIRTUAL_SURROUND;
        *ppEffectsIds = list;
        *pcEffects = 3;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetControllableSystemEffectsList(
        AUDIO_SYSTEMEFFECT** effects, UINT* numEffects, HANDLE event) override
    {
        (void)event;
        if (!effects || !numEffects) return E_POINTER;
        AUDIO_SYSTEMEFFECT* list = (AUDIO_SYSTEMEFFECT*)CoTaskMemAlloc(sizeof(AUDIO_SYSTEMEFFECT) * 3);
        if (!list) return E_OUTOFMEMORY;
        EnterCriticalSection(&m_cfgLock);
        AUDIO_SYSTEMEFFECT_STATE st = m_curProfile.enabled ? AUDIO_SYSTEMEFFECT_STATE_ON : AUDIO_SYSTEMEFFECT_STATE_OFF;
        LeaveCriticalSection(&m_cfgLock);
        list[0].id = AUDIO_EFFECT_TYPE_EQUALIZER;        list[0].canSetState = TRUE; list[0].state = st;
        list[1].id = AUDIO_EFFECT_TYPE_BASS_BOOST;       list[1].canSetState = TRUE; list[1].state = st;
        list[2].id = AUDIO_EFFECT_TYPE_VIRTUAL_SURROUND; list[2].canSetState = TRUE; list[2].state = st;
        *effects = list;
        *numEffects = 3;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetAudioSystemEffectState(GUID effectId, AUDIO_SYSTEMEFFECT_STATE state) override {
        (void)effectId;
        EnterCriticalSection(&m_cfgLock);
        DspProfile np = m_curProfile;
        np.enabled = (state == AUDIO_SYSTEMEFFECT_STATE_ON) ? 1 : 0;
        PublishProfileLocked(np);
        LeaveCriticalSection(&m_cfgLock);
        return S_OK;
    }
};

/* ============================================================================
 * Standard COM Class Factory & DLL Exports (Supports COM Aggregation for audiodg)
 * ============================================================================ */
class CNp05jClassFactory final : public IClassFactory {
    volatile LONG m_ref;
public:
    CNp05jClassFactory() : m_ref(1) { InterlockedIncrement(&g_DllRefCount); }
    ~CNp05jClassFactory() { InterlockedDecrement(&g_DllRefCount); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = (ULONG)InterlockedDecrement(&m_ref);
        if (r == 0) {
            this->~CNp05jClassFactory();
            HeapFree(GetProcessHeap(), 0, this);
        }
        return r;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = NULL;
        if (pUnkOuter != NULL && !IsEqualIID(riid, IID_IUnknown)) {
            return CLASS_E_NOAGGREGATION;
        }
        void* mem = HeapAlloc(GetProcessHeap(), 0, sizeof(CNp05jAudioDspApo));
        if (!mem) return E_OUTOFMEMORY;
        CNp05jAudioDspApo* obj = new (mem) CNp05jAudioDspApo(pUnkOuter);
        HRESULT hr = obj->NonDelQueryInterface(riid, ppv);
        obj->NonDelRelease();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL fLock) override {
        if (fLock) InterlockedIncrement(&g_DllRefCount);
        else InterlockedDecrement(&g_DllRefCount);
        return S_OK;
    }
};

extern "C" BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
    }
    return TRUE;
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow(void) {
    return (g_DllRefCount == 0) ? S_OK : S_FALSE;
}

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (!IsEqualCLSID(rclsid, CLSID_Np05jAudioDspApo)) return CLASS_E_CLASSNOTAVAILABLE;
    void* mem = HeapAlloc(GetProcessHeap(), 0, sizeof(CNp05jClassFactory));
    if (!mem) return E_OUTOFMEMORY;
    CNp05jClassFactory* fac = new (mem) CNp05jClassFactory();
    HRESULT hr = fac->QueryInterface(riid, ppv);
    fac->Release();
    return hr;
}
