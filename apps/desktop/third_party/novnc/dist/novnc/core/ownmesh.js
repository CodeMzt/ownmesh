/*
 * OwnMesh first-party additions for the pinned noVNC 1.7.0 narrow patch.
 * This file is part of the modified noVNC source and is licensed under MPL-2.0
 * (see LICENSE.txt). Patch scope: canonical SetPixelFormat, allowlisted SetEncodings,
 * Continuous Updates suppression, RGB decoding for shifts 16/8/0, URL redaction, and
 * request-based update pacing. See apps/desktop/third_party/novnc/README.md.
 */

// Fixed canonical guard pixel format: 32 bpp, depth 24, little-endian, true-colour,
// maxima 255, red shift 16, green shift 8, blue shift 0, alpha ignored.
export const OWNMESH_CANONICAL_PIXEL_FORMAT = Object.freeze({
    bitsPerPixel: 32,
    depth: 24,
    bigEndian: false,
    trueColour: true,
    redMax: 255,
    greenMax: 255,
    blueMax: 255,
    redShift: 16,
    greenShift: 8,
    blueShift: 0,
});

// Guard-allowed lossless encodings and pseudo-encodings, in offer order.
// Raw (0), CopyRect (1), Hextile (5), Tight (7) with filter types 0-4 only,
// DesktopSize (-223), ExtendedDesktopSize (-308), Fence (-312).
export const OWNMESH_ALLOWED_ENCODINGS = Object.freeze([0, 1, 5, 7, -223, -308, -312]);
// noVNC's existing extended clipboard pseudo-encoding (0xc0a1e5ce), offered ONLY when the
// session grants remote=control && clipboard=true.
export const OWNMESH_EXTENDED_CLIPBOARD = 0xc0a1e5ce | 0;
export const OWNMESH_CONTINUOUS_UPDATES = -313;
// Requested update cadence per quality preset (incremental FramebufferUpdateRequest/s).
export const OWNMESH_REQUEST_PACING = Object.freeze({
    smooth: 60,
    balanced: 30,
    low: 15,
});

/**
 * Exact 20-byte canonical SetPixelFormat client message (RFB 3.8):
 * type 0, three zero padding bytes, 32 bpp, depth 24, little-endian (0), true-colour (1),
 * red/green/blue maxima 255, shifts 16/8/0, three zero padding bytes.
 */
export function canonicalSetPixelFormatBytes() {
    return new Uint8Array([
        0, 0, 0, 0,             // message-type 0 + 3 zero padding bytes
        32, 24, 0, 1,           // bpp, depth, little-endian, true-colour
        0, 255, 0, 255, 0, 255, // red-max, green-max, blue-max
        16, 8, 0,               // red-shift 16, green-shift 8, blue-shift 0
        0, 0, 0,                // PIXEL_FORMAT padding
    ]);
}

export function sendSetPixelFormat(sock) {
    sock.sQpushBytes(canonicalSetPixelFormatBytes());
    sock.flush();
}

export function allowedEncodings({ clipboardGranted = false } = {}) {
    const encs = OWNMESH_ALLOWED_ENCODINGS.slice();
    if (clipboardGranted) {
        encs.push(OWNMESH_EXTENDED_CLIPBOARD);
    }
    return encs;
}

export function isAllowedEncoding(encoding, { clipboardGranted = false } = {}) {
    return OWNMESH_ALLOWED_ENCODINGS.includes(encoding) ||
        (clipboardGranted && encoding === OWNMESH_EXTENDED_CLIPBOARD);
}

export function sendSetEncodings(sock, { clipboardGranted = false } = {}) {
    const encs = allowedEncodings({ clipboardGranted });
    sock.sQpush8(2); // message-type
    sock.sQpush8(0); // padding
    sock.sQpush16(encs.length);
    for (const enc of encs) {
        sock.sQpush32(enc);
    }
    sock.flush();
    return encs;
}

// Canonical wire pixels for the fixed format are little-endian 32-bit values with red at
// shift 16, green at 8, and blue at 0, i.e. memory bytes [B, G, R, X]. noVNC's decoders
// produce memory-order channels; Display applies canonicalizePixelBytesInPlace at its
// single blit/fill choke points so every lossless decoder renders RGB correctly.
export function decodeCanonicalPixelBytes(bytes) {
    return [bytes[2], bytes[1], bytes[0], 255];
}

export function rgbFromCanonicalPixel(pixelU32) {
    return {
        red: (pixelU32 >>> 16) & 0xff,
        green: (pixelU32 >>> 8) & 0xff,
        blue: pixelU32 & 0xff,
    };
}

export function canonicalPixelFromRgb(red, green, blue) {
    return (((red & 0xff) << 16) | ((green & 0xff) << 8) | (blue & 0xff)) >>> 0;
}

/**
 * Convert canonical wire-order pixel bytes (in a 4-byte-per-pixel RGBA-style buffer) to
 * real RGBA in place: swap red and blue, force alpha opaque.
 */
export function canonicalizePixelBytesInPlace(data, offset, pixelCount) {
    for (let i = 0; i < pixelCount; i++) {
        const p = offset + i * 4;
        const b = data[p];
        data[p] = data[p + 2];
        data[p + 2] = b;
        data[p + 3] = 255;
    }
    return data;
}

export function normalizePacingPreset(preset) {
    const key = String(preset).toLowerCase();
    if (!(key in OWNMESH_REQUEST_PACING)) {
        throw new Error("Unknown OwnMesh pacing preset: " + preset);
    }
    return key;
}

export function pacingRate(preset) {
    return OWNMESH_REQUEST_PACING[normalizePacingPreset(preset)];
}

export function pacingIntervalMs(preset) {
    return 1000 / pacingRate(preset);
}

/** Redact single-use bridge tokens from URLs before logging. */
export function redactUrl(url) {
    if (typeof url !== "string") {
        return "";
    }
    return url.replace(/([?&]token=)[^&#\s]*/g, "$1[REDACTED]");
}
