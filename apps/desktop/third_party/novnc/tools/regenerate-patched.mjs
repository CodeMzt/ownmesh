// Regenerate the patched noVNC 1.7.0 source tree from the pinned upstream tree.
// This is the OwnMesh patch authoring script (dev tool); the normative artifact is
// patches/0001-ownmesh-strict-rfb.patch, applied and verified by build.mjs.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const upstream = path.join(root, "upstream", "noVNC-1.7.0");
const patched = path.join(root, "patched", "noVNC-1.7.0");
const tools = path.join(root, "tools");

function fail(msg) {
    console.error("regenerate-patched: " + msg);
    process.exit(1);
}

function replaceOnce(source, needle, replacement, label) {
    const first = source.indexOf(needle);
    if (first === -1) {
        fail("needle not found for " + label);
    }
    if (source.indexOf(needle, first + 1) !== -1) {
        fail("needle not unique for " + label);
    }
    return source.slice(0, first) + replacement + source.slice(first + needle.length);
}

function removeOnce(source, needle, label) {
    return replaceOnce(source, needle, "", label);
}

function replaceEvery(source, needle, replacement, expectedCount, label) {
    const parts = source.split(needle);
    if (parts.length - 1 !== expectedCount) {
        fail("expected " + expectedCount + " occurrences for " + label + ", found " + (parts.length - 1));
    }
    return parts.join(replacement);
}

// 1. Fresh copy of upstream, keeping the pristine tree intact.
fs.rmSync(patched, { recursive: true, force: true });
fs.cpSync(upstream, patched, { recursive: true });

// 2. First-party helper module.
fs.copyFileSync(path.join(tools, "ownmesh.js"), path.join(patched, "core", "ownmesh.js"));

// 3. core/rfb.js narrow patch.
let rfb = fs.readFileSync(path.join(upstream, "core", "rfb.js"), "utf8");

rfb = `// Modified by OwnMesh (narrow RFB policy patch: canonical SetPixelFormat/decoding,\n// allowlisted SetEncodings, Continuous Updates suppression, request pacing).\n// See apps/desktop/third_party/novnc/README.md and patches/0001-ownmesh-strict-rfb.patch.\n` + rfb;

rfb = replaceOnce(
    rfb,
    `import legacyCrypto from "./crypto/crypto.js";\n`,
    `import legacyCrypto from "./crypto/crypto.js";\nimport * as OwnMesh from "./ownmesh.js";\n`,
    "ownmesh import",
);

rfb = replaceOnce(
    rfb,
    `        this._rfbCredentials = options.credentials || {};
        this._shared = 'shared' in options ? !!options.shared : true;
`,
    `        this._rfbCredentials = options.credentials || {};
        // OwnMesh patch: exclusive sessions (shared=0) are the default for the Rust bridge.
        this._shared = 'shared' in options ? !!options.shared : false;
        // OwnMesh patch: clipboard text extension is offered only when the signed session
        // grants remote=control && clipboard=true; pacing preset selects 60/30/15 req/s.
        this._ownmeshClipboardGranted = !!options.ownmeshClipboardGranted;
        this._ownmeshPacingPreset = OwnMesh.normalizePacingPreset(options.ownmeshPacingPreset || 'smooth');
`,
    "constructor options",
);

rfb = replaceOnce(
    rfb,
    `        this._disconnTimer = null;      // disconnection timer
        this._resizeTimeout = null;     // resize rate limiting
        this._mouseMoveTimer = null;

        // Decoder states
`,
    `        this._disconnTimer = null;      // disconnection timer
        this._resizeTimeout = null;     // resize rate limiting
        this._mouseMoveTimer = null;
        this._ownmeshPacingTimer = null;       // OwnMesh request pacing timer
        this._ownmeshNextFburAllowed = 0;      // OwnMesh earliest next FBUR send time (ms)
        this._ownmeshLastFburSentAt = null;    // OwnMesh Date.now() of last FBUR send

        // Decoder states
`,
    "constructor timers",
);

rfb = replaceOnce(
    rfb,
    `    clipboardPasteFrom(text) {
        if (this._rfbConnectionState !== 'connected' || this._viewOnly) { return; }
`,
    `    /** OwnMesh: enable/disable clipboard text sharing (control + clipboard grant). */
    setClipboardGranted(granted) {
        granted = !!granted;
        if (this._ownmeshClipboardGranted === granted) { return; }
        this._ownmeshClipboardGranted = granted;
        if (!granted) {
            this._clipboardServerCapabilitiesActions = {};
            this._clipboardServerCapabilitiesFormats = {};
        }
        if (this._rfbConnectionState === 'connected') {
            this._sendEncodings();
        }
    }

    get clipboardGranted() {
        return this._ownmeshClipboardGranted;
    }

    /** OwnMesh: request cadence preset ('smooth'=60/s, 'balanced'=30/s, 'low'=15/s). */
    setRequestPacing(preset) {
        const nextPreset = OwnMesh.normalizePacingPreset(preset);
        if (nextPreset === this._ownmeshPacingPreset) { return; }
        this._ownmeshPacingPreset = nextPreset;
        // OwnMesh patch: re-anchor pacing to last actual send + new interval. Cancel any
        // pending timer; if a request was already pending while connected, reschedule it
        // with the new delay, otherwise let the next server update drive scheduling.
        const hadPendingTimer = this._ownmeshPacingTimer !== null;
        if (hadPendingTimer) {
            clearTimeout(this._ownmeshPacingTimer);
            this._ownmeshPacingTimer = null;
        }
        if (this._ownmeshLastFburSentAt !== null) {
            this._ownmeshNextFburAllowed = this._ownmeshLastFburSentAt +
                OwnMesh.pacingIntervalMs(this._ownmeshPacingPreset);
        }
        if (hadPendingTimer && this._rfbConnectionState === 'connected') {
            this._scheduleIncrementalUpdateRequest();
        }
    }

    get requestPacingPreset() {
        return this._ownmeshPacingPreset;
    }

    get requestedUpdatesPerSecond() {
        return OwnMesh.pacingRate(this._ownmeshPacingPreset);
    }

    clipboardPasteFrom(text) {
        if (this._rfbConnectionState !== 'connected' || this._viewOnly) { return; }
        // OwnMesh patch: clipboard sharing is gated by the signed session grant.
        if (!this._ownmeshClipboardGranted) { return; }
`,
    "clipboard gate",
);

rfb = replaceOnce(
    rfb,
    `        if (this._url) {
            Log.Info(\`connecting to \${this._url}\`);
            this._sock.open(this._url, this._wsProtocols);
`,
    `        if (this._url) {
            // OwnMesh patch: never log the single-use bridge token.
            Log.Info(\`connecting to \${OwnMesh.redactUrl(this._url)}\`);
            this._sock.open(this._url, this._wsProtocols);
`,
    "redacted url logging",
);

rfb = replaceOnce(
    rfb,
    `    _connect() {
        Log.Debug(">> RFB.connect");

        if (this._url) {
`,
    `    _connect() {
        Log.Debug(">> RFB.connect");
        // OwnMesh patch: reset request pacing for the new connection (both URL and
        // raw-channel paths): cancel any stale timer and clear last-send/next-allowed.
        this._ownmeshNextFburAllowed = 0;
        this._ownmeshLastFburSentAt = null;
        clearTimeout(this._ownmeshPacingTimer);
        this._ownmeshPacingTimer = null;

        if (this._url) {
`,
    "connect pacing reset",
);

rfb = replaceOnce(
    rfb,
    `        clearTimeout(this._resizeTimeout);
        clearTimeout(this._mouseMoveTimer);
        Log.Debug("<< RFB.disconnect");
`,
    `        clearTimeout(this._resizeTimeout);
        clearTimeout(this._mouseMoveTimer);
        // OwnMesh patch: cancel any pending incremental-update timer and reset pacing
        // state on disconnect.
        clearTimeout(this._ownmeshPacingTimer);
        this._ownmeshPacingTimer = null;
        this._ownmeshNextFburAllowed = 0;
        this._ownmeshLastFburSentAt = null;
        Log.Debug("<< RFB.disconnect");
`,
    "disconnect cleanup",
);

rfb = replaceOnce(
    rfb,
    `        this._fbDepth = 24;

        if (this._fbName === "Intel(r) AMT KVM") {
            Log.Warn("Intel AMT KVM only supports 8/16 bit depths. Using low color mode.");
            this._fbDepth = 8;
        }

        RFB.messages.pixelFormat(this._sock, this._fbDepth, true);
        this._sendEncodings();
        RFB.messages.fbUpdateRequest(this._sock, false, 0, 0, this._fbWidth, this._fbHeight);

        this._updateConnectionState('connected');
`,
    `        // OwnMesh patch: fixed canonical format (32bpp/depth24/LE/true-colour/maxima 255,
        // shifts 16/8/0). No low-colour AMT mode. Order: SetPixelFormat, SetEncodings, then
        // the first full FramebufferUpdateRequest.
        this._fbDepth = 24;
        OwnMesh.sendSetPixelFormat(this._sock);
        this._sendEncodings();
        // OwnMesh patch: clear pacing state before the first full request.
        clearTimeout(this._ownmeshPacingTimer);
        this._ownmeshPacingTimer = null;
        this._ownmeshNextFburAllowed = 0;
        this._ownmeshLastFburSentAt = null;
        this._updateConnectionState('connected');
        this._sendFramebufferUpdateRequest(false);
`,
    "server init format/encodings ordering",
);

rfb = replaceOnce(
    rfb,
    `    _sendEncodings() {
        const encs = [];

        // In preference order
        encs.push(encodings.encodingCopyRect);
        // Only supported with full depth support
        if (this._fbDepth == 24) {
            if (supportsWebCodecsH264Decode) {
                encs.push(encodings.encodingH264);
            }
            encs.push(encodings.encodingTight);
            encs.push(encodings.encodingTightPNG);
            encs.push(encodings.encodingZRLE);
            encs.push(encodings.encodingJPEG);
            encs.push(encodings.encodingHextile);
            encs.push(encodings.encodingRRE);
            encs.push(encodings.encodingZlib);
        }
        encs.push(encodings.encodingRaw);

        // Psuedo-encoding settings
        encs.push(encodings.pseudoEncodingQualityLevel0 + this._qualityLevel);
        encs.push(encodings.pseudoEncodingCompressLevel0 + this._compressionLevel);

        encs.push(encodings.pseudoEncodingDesktopSize);
        encs.push(encodings.pseudoEncodingLastRect);
        encs.push(encodings.pseudoEncodingQEMUExtendedKeyEvent);
        encs.push(encodings.pseudoEncodingQEMULedEvent);
        encs.push(encodings.pseudoEncodingExtendedDesktopSize);
        encs.push(encodings.pseudoEncodingXvp);
        encs.push(encodings.pseudoEncodingFence);
        encs.push(encodings.pseudoEncodingContinuousUpdates);
        encs.push(encodings.pseudoEncodingDesktopName);
        encs.push(encodings.pseudoEncodingExtendedClipboard);
        encs.push(encodings.pseudoEncodingExtendedMouseButtons);

        if (this._fbDepth == 24) {
            encs.push(encodings.pseudoEncodingVMwareCursor);
            encs.push(encodings.pseudoEncodingCursor);
        }

        RFB.messages.clientEncodings(this._sock, encs);
    }
`,
    `    _sendEncodings() {
        // OwnMesh patch: offer only Raw/CopyRect/Hextile/Tight + DesktopSize (-223) +
        // ExtendedDesktopSize (-308) + Fence (-312), plus the clipboard text extension only
        // when granted. Never offer Continuous Updates (-313), ZRLE/TRLE, Tight JPEG/PNG,
        // QualityLevel/CompressLevel, H.264, RRE/Zlib, JPEG, cursor or other encodings.
        OwnMesh.sendSetEncodings(this._sock, {
            clipboardGranted: this._ownmeshClipboardGranted,
        });
    }

    _sendFramebufferUpdateRequest(incremental) {
        if (this._rfbConnectionState !== 'connected') { return; }
        RFB.messages.fbUpdateRequest(this._sock, !!incremental, 0, 0,
                                     this._fbWidth, this._fbHeight);
        const now = Date.now();
        this._ownmeshLastFburSentAt = now;
        this._ownmeshNextFburAllowed = now +
            OwnMesh.pacingIntervalMs(this._ownmeshPacingPreset);
    }

    _scheduleIncrementalUpdateRequest() {
        // OwnMesh patch: request-based pacing at 60/30/15 requested updates/s. 1.x never
        // negotiates Continuous Updates; every update is pulled by an incremental request.
        if (this._rfbConnectionState !== 'connected') { return; }
        // OwnMesh patch: a pending timer is the sole scheduler for the next incremental
        // request; never send immediately while one is pending (would duplicate a send
        // once the old timer fires, producing a too-short gap).
        if (this._ownmeshPacingTimer !== null) { return; }
        const now = Date.now();
        const delay = Math.max(0, this._ownmeshNextFburAllowed - now);
        if (delay === 0) {
            this._sendFramebufferUpdateRequest(true);
            return;
        }
        this._ownmeshPacingTimer = setTimeout(() => {
            this._ownmeshPacingTimer = null;
            // Re-evaluate against the current anchor/preset so a timer that fires after
            // a preset change or an explicit send cannot send early.
            this._scheduleIncrementalUpdateRequest();
        }, delay);
    }
`,
    "sendEncodings + pacing",
);

rfb = replaceOnce(
    rfb,
    `        let first, ret;
        switch (msgType) {
            case 0:  // FramebufferUpdate
                ret = this._framebufferUpdate();
                if (ret && !this._enabledContinuousUpdates) {
                    RFB.messages.fbUpdateRequest(this._sock, true, 0, 0,
                                                 this._fbWidth, this._fbHeight);
                }
                return ret;
`,
    `        let ret;
        switch (msgType) {
            case 0:  // FramebufferUpdate
                ret = this._framebufferUpdate();
                if (ret) {
                    // OwnMesh patch: request-based pacing, never Continuous Updates.
                    this._scheduleIncrementalUpdateRequest();
                }
                return ret;
`,
    "FBU pacing",
);

rfb = replaceOnce(
    rfb,
    `            case 150: // EndOfContinuousUpdates
                first = !this._supportsContinuousUpdates;
                this._supportsContinuousUpdates = true;
                this._enabledContinuousUpdates = false;
                if (first) {
                    this._enabledContinuousUpdates = true;
                    this._updateContinuousUpdates();
                    Log.Info("Enabling continuous updates.");
                } else {
                    // FIXME: We need to send a framebufferupdaterequest here
                    // if we add support for turning off continuous updates
                }
                return true;
`,
    `            case 150: // EndOfContinuousUpdates
                // OwnMesh patch: never enable or send Continuous Updates (1.x policy).
                Log.Debug("Ignoring EndOfContinuousUpdates; OwnMesh uses request-based updates");
                return true;
`,
    "EndOfContinuousUpdates handling",
);

rfb = removeOnce(
    rfb,
    `    _updateContinuousUpdates() {
        if (!this._enabledContinuousUpdates) { return; }

        RFB.messages.enableContinuousUpdates(this._sock, true, 0, 0,
                                             this._fbWidth, this._fbHeight);
    }

`,
    "_updateContinuousUpdates removal",
);

rfb = replaceOnce(
    rfb,
    `        this._updateClip();
        this._updateScale();

        this._updateContinuousUpdates();

        // Keep this size until browser client size changes
`,
    `        this._updateClip();
        this._updateScale();

        // Keep this size until browser client size changes
`,
    "_resize continuous updates call",
);

rfb = removeOnce(
    rfb,
    `    enableContinuousUpdates(sock, enable, x, y, width, height) {
        sock.sQpush8(150); // msg-type

        sock.sQpush8(enable);

        sock.sQpush16(x);
        sock.sQpush16(y);
        sock.sQpush16(width);
        sock.sQpush16(height);

        sock.flush();
    },

`,
    "enableContinuousUpdates builder removal",
);

rfb = replaceOnce(
    rfb,
    `    pixelFormat(sock, depth, trueColor) {
        let bpp;

        if (depth > 16) {
            bpp = 32;
        } else if (depth > 8) {
            bpp = 16;
        } else {
            bpp = 8;
        }

        const bits = Math.floor(depth/3);

        sock.sQpush8(0); // msg-type

        sock.sQpush8(0); // padding
        sock.sQpush8(0); // padding
        sock.sQpush8(0); // padding

        sock.sQpush8(bpp);
        sock.sQpush8(depth);
        sock.sQpush8(0); // little-endian
        sock.sQpush8(trueColor ? 1 : 0);

        sock.sQpush16((1 << bits) - 1); // red-max
        sock.sQpush16((1 << bits) - 1); // green-max
        sock.sQpush16((1 << bits) - 1); // blue-max

        sock.sQpush8(bits * 0); // red-shift
        sock.sQpush8(bits * 1); // green-shift
        sock.sQpush8(bits * 2); // blue-shift

        sock.sQpush8(0); // padding
        sock.sQpush8(0); // padding
        sock.sQpush8(0); // padding

        sock.flush();
    },
`,
    `    pixelFormat(sock, _depth, _trueColor) {
        // OwnMesh patch: fixed canonical guard format only. Upstream's depth-dependent
        // builder emitted shifts 0/8/16 (red/blue swapped) and is intentionally replaced.
        OwnMesh.sendSetPixelFormat(sock);
    },
`,
    "pixelFormat builder",
);

fs.writeFileSync(path.join(patched, "core", "rfb.js"), rfb);

// 4. core/display.js narrow patch (RGB decoding for canonical shifts 16/8/0).
let display = fs.readFileSync(path.join(upstream, "core", "display.js"), "utf8");

display = `// Modified by OwnMesh (canonical wire pixel decoding: red/blue swap at the display\n// choke points; see apps/desktop/third_party/novnc/README.md).\n` + display;

display = replaceOnce(
    display,
    `import * as Log from './util/logging.js';
import Base64 from "./base64.js";
`,
    `import * as Log from './util/logging.js';
import Base64 from "./base64.js";
import * as OwnMesh from "./ownmesh.js";
`,
    "display ownmesh import",
);

display = replaceOnce(
    display,
    `    _setFillColor(color) {
        const newStyle = 'rgb(' + color[0] + ',' + color[1] + ',' + color[2] + ')';
`,
    `    _setFillColor(color) {
        // OwnMesh patch: fill colors are canonical wire-order pixel bytes [B, G, R(, X)]
        // (red at shift 16, blue at shift 0). Emit RGB with red and blue in the right order.
        const newStyle = 'rgb(' + color[2] + ',' + color[1] + ',' + color[0] + ')';
`,
    "fill color swap",
);

display = replaceOnce(
    display,
    `    blitImage(x, y, width, height, arr, offset, fromQueue) {
        if (this._renderQ.length !== 0 && !fromQueue) {
            // NB(directxman12): it's technically more performant here to use preallocated arrays,
            // but it's a lot of extra work for not a lot of payoff -- if we're using the render queue,
            // this probably isn't getting called *nearly* as much
            const newArr = new Uint8Array(width * height * 4);
            newArr.set(new Uint8Array(arr.buffer, 0, newArr.length));
            this._renderQPush({
                'type': 'blit',
                'data': newArr,
                'x': x,
                'y': y,
                'width': width,
                'height': height,
            });
        } else {
            // NB(directxman12): arr must be an Type Array view
            let data = new Uint8ClampedArray(arr.buffer,
                                             arr.byteOffset + offset,
                                             width * height * 4);
            let img = new ImageData(data, width, height);
            this._drawCtx.putImageData(img, x, y);
            this._damage(x, y, width, height);
        }
    }
`,
    `    blitImage(x, y, width, height, arr, offset, fromQueue) {
        // OwnMesh patch: with canonical shifts 16/8/0 the wire stores [B, G, R, X]; swap
        // red/blue into real RGBA and force opaque alpha here so Raw, Hextile, Tight (copy/
        // palette/gradient filters), Zlib and ZRLE all render correct RGB.
        if (this._renderQ.length !== 0 && !fromQueue) {
            const newArr = new Uint8Array(arr.buffer,
                                          arr.byteOffset + offset,
                                          width * height * 4).slice();
            OwnMesh.canonicalizePixelBytesInPlace(newArr, 0, width * height);
            this._renderQPush({
                'type': 'blit',
                'data': newArr,
                'x': x,
                'y': y,
                'width': width,
                'height': height,
            });
        } else {
            // NB(directxman12): arr must be an Type Array view
            let data = new Uint8ClampedArray(arr.buffer,
                                             arr.byteOffset + offset,
                                             width * height * 4);
            if (!fromQueue) {
                OwnMesh.canonicalizePixelBytesInPlace(data, 0, width * height);
            }
            let img = new ImageData(data, width, height);
            this._drawCtx.putImageData(img, x, y);
            this._damage(x, y, width, height);
        }
    }
`,
    "blitImage RGB swap",
);

fs.writeFileSync(path.join(patched, "core", "display.js"), display);

// 5. core/decoders/tight.js narrow patch: Tight TPIXEL data is RGB, while the
// canonical Display choke points take wire-order [B, G, R, X] pixels.
let tight = fs.readFileSync(path.join(upstream, "core", "decoders", "tight.js"), "utf8");

tight = `// Modified by OwnMesh (Tight TPIXEL colors are RGB; convert them to the canonical\n// wire pixel order [B, G, R, X] expected by the patched Display before rendering;\n// see apps/desktop/third_party/novnc/README.md).\n` + tight;

tight = replaceOnce(
    tight,
    `        let pixel = sock.rQshiftBytes(3);
        display.fillRect(x, y, width, height, pixel, false);
`,
    `        let pixel = sock.rQshiftBytes(3);
        // Tight TPIXEL is [R, G, B]; the patched Display expects canonical
        // wire-order [B, G, R, X] at its _setFillColor/fillRect choke point.
        let canonical = new Uint8Array([pixel[2], pixel[1], pixel[0], 255]);
        display.fillRect(x, y, width, height, canonical, false);
`,
    "tight fill color order",
);

tight = replaceEvery(
    tight,
    `        display.blitImage(x, y, width, height, rgbx, 0, false);
`,
    `        this._toCanonicalWireOrder(rgbx, width * height);
        display.blitImage(x, y, width, height, rgbx, 0, false);
`,
    2,
    "tight rgbx blit conversion",
);

tight = replaceEvery(
    tight,
    `        display.blitImage(x, y, width, height, dest, 0, false);
`,
    `        this._toCanonicalWireOrder(dest, width * height);
        display.blitImage(x, y, width, height, dest, 0, false);
`,
    2,
    "tight dest blit conversion",
);

tight = replaceOnce(
    tight,
    `    _getScratchBuffer(size) {
`,
    `    _toCanonicalWireOrder(data, pixelCount) {
        // Tight filters decode to RGB(A) in a 4-byte-per-pixel scratch buffer.
        // OwnMesh's patched Display applies the canonical BGRX -> RGB swap at
        // blitImage; swap R/B here first so Tight is not swapped twice.
        for (let i = 0; i < pixelCount; i++) {
            const p = i * 4;
            const r = data[p];
            data[p] = data[p + 2];
            data[p + 2] = r;
            data[p + 3] = 255;
        }
        return data;
    }

    _getScratchBuffer(size) {
`,
    "tight canonical wire-order helper",
);

fs.writeFileSync(path.join(patched, "core", "decoders", "tight.js"), tight);

console.log("regenerate-patched: wrote patched tree at " + patched);
