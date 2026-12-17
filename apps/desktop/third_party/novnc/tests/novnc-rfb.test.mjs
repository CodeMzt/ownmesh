// Node tests for the OwnMesh patched noVNC 1.7.0 package.
// Covers: deterministic pin/patch/build verification; pure helper module; patched Display
// pixel decoding (real class); RawDecoder -> patched Display color pipeline; patched RFB
// class runtime (SetPixelFormat/SetEncodings/FBUR bytes, clipboard gating, token
// redaction, Continuous Updates suppression, 60/30/15 request pacing); static source
// assertions. Full browser/Tauri WebView + live VNC E2E is NOT run here (see README).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const PATCHED = path.join(ROOT, "patched", "noVNC-1.7.0");
const DIST = path.join(ROOT, "dist", "novnc");

const ownmesh = await import("../patched/noVNC-1.7.0/core/ownmesh.js");

function fakeSock() {
    const calls = [];
    const sock = {
        calls,
        readyState: "closed",
        sQpush8: (v) => calls.push(v & 0xff),
        sQpush16: (v) => { calls.push((v >>> 8) & 0xff, v & 0xff); },
        sQpush32: (v) => { calls.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff); },
        sQpushBytes: (b) => { for (const x of b) { calls.push(x & 0xff); } },
        sQpushString: (s) => { for (const ch of s) { calls.push(ch.charCodeAt(0)); } },
        flush: () => {},
        // No-op transport surface so the RFB constructor's deferred _connect() can settle
        // harmlessly in Node (no real WebSocket is created).
        open: () => {},
        attach: () => {},
        close: () => { sock.readyState = "closed"; },
        off: () => {},
        on: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
    };
    return sock;
}

// ---------------------------------------------------------------------------------------
// 1. Pinned upstream + patch + deterministic build
// ---------------------------------------------------------------------------------------

test("pinned upstream archive, patch application, patched tree, and dist are deterministic", () => {
    const pin = JSON.parse(fs.readFileSync(path.join(ROOT, "UPSTREAM_VERSION.json"), "utf8"));
    assert.equal(pin.version, "1.7.0");
    assert.equal(pin.tag, "v1.7.0");
    assert.equal(pin.commit, "63107bd06d9e1f6136ff21aeda8cd62cbf0d433e");
    assert.equal(pin.license, "MPL-2.0");
    assert.equal(pin.source_archive_sha256, "b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6");
    assert.match(pin.patched_tree_sha256, /^[0-9a-f]{64}$/);
    assert.match(pin.patch_sha256, /^[0-9a-f]{64}$/);
    assert.match(pin.dist_tree_sha256, /^[0-9a-f]{64}$/);

    const res = spawnSync(process.execPath, [path.join(ROOT, "build.mjs"), "--check"], {
        cwd: ROOT,
        encoding: "utf8",
    });
    assert.equal(res.status, 0, `build --check failed:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /novnc build --check OK/);
    assert.match(res.stdout, new RegExp(pin.patched_tree_sha256));
    assert.match(res.stdout, new RegExp(pin.dist_tree_sha256));

    // Vendor/dist contains the patched files with MPL notice and matching SHA256SUMS.
    assert.ok(fs.existsSync(path.join(DIST, "core", "ownmesh.js")));
    assert.ok(fs.existsSync(path.join(DIST, "OWNMESH_PATCH.patch")));
    assert.ok(fs.readFileSync(path.join(DIST, "OWNMESH_NOTICE.txt"), "utf8").includes("MPL-2.0"));
    assert.ok(fs.existsSync(path.join(DIST, "LICENSE.txt")));
    const sums = fs.readFileSync(path.join(DIST, "SHA256SUMS"), "utf8").trim().split("\n");
    assert.ok(sums.length > 20);
    for (const line of sums) {
        assert.match(line, /^[0-9a-f]{64}  .+/);
    }
    assert.ok(!sums.some((l) => l.endsWith("SHA256SUMS")));
    const coreRfb = fs.readFileSync(path.join(DIST, "core", "rfb.js"), "utf8");
    assert.ok(coreRfb.includes("OwnMesh.sendSetPixelFormat(this._sock)"));
    // Patched source in repo equals dist core file.
    const same = (rel) => fs.readFileSync(path.join(PATCHED, rel)).equals(fs.readFileSync(path.join(DIST, rel)));
    for (const rel of ["core/rfb.js", "core/display.js", "core/ownmesh.js", "core/encodings.js", "core/decoders/tight.js"]) {
        assert.ok(same(rel), `${rel} differs between patched/ and dist/`);
    }
});

test("static patch scope assertions on patched source", () => {
    const rfb = fs.readFileSync(path.join(PATCHED, "core", "rfb.js"), "utf8");
    const display = fs.readFileSync(path.join(PATCHED, "core", "display.js"), "utf8");
    const tight = fs.readFileSync(path.join(PATCHED, "core", "decoders", "tight.js"), "utf8");
    const upstreamRfb = fs.readFileSync(path.join(ROOT, "upstream", "noVNC-1.7.0", "core", "rfb.js"), "utf8");

    // Upstream is confirmed to have the incompatible behaviors the patch removes.
    assert.ok(upstreamRfb.includes("encodings.pseudoEncodingContinuousUpdates"));
    assert.ok(upstreamRfb.includes("enableContinuousUpdates(sock, enable, x, y, width, height)"));
    assert.ok(upstreamRfb.includes("sock.sQpush8(bits * 0); // red-shift"));

    // Patched rfb.js never offers/negotiates Continuous Updates or lossy/unknown encodings.
    for (const forbidden of [
        "pseudoEncodingContinuousUpdates",
        "enableContinuousUpdates",
        "_updateContinuousUpdates",
        "Enabling continuous updates",
        "sQpush8(bits * 0)",
    ]) {
        assert.ok(!rfb.includes(forbidden), `patched rfb.js still references ${forbidden}`);
    }
    // The _sendEncodings function body offers only the OwnMesh helper; no upstream
    // encoding constants, quality/compression pseudo-encodings, or generic builder remain.
    const sendEncodingsBody = rfb.slice(
        rfb.indexOf("    _sendEncodings() {"),
        rfb.indexOf("    _sendFramebufferUpdateRequest(incremental) {"),
    );
    assert.ok(sendEncodingsBody.includes("OwnMesh.sendSetEncodings(this._sock, {"));
    const sendEncodingsCode = sendEncodingsBody
        .split("\n")
        .filter((line) => !line.trim().startsWith("//"))
        .join("\n");
    for (const token of ["encodings.encoding", "encodings.pseudoEncoding", "clientEncodings", "ContinuousUpdates", "QualityLevel", "CompressLevel", "TightPNG", "ZRLE", "JPEG", "H264"]) {
        assert.ok(!sendEncodingsCode.includes(token), `_sendEncodings still references ${token}`);
    }
    // Required patched calls/behaviors are present.
    for (const required of [
        'import * as OwnMesh from "./ownmesh.js";',
        "OwnMesh.sendSetPixelFormat(this._sock);",
        "OwnMesh.sendSetEncodings(this._sock, {",
        "OwnMesh.redactUrl(this._url)",
        "_scheduleIncrementalUpdateRequest()",
        "this._shared = 'shared' in options ? !!options.shared : false;",
        "if (!this._ownmeshClipboardGranted) { return; }",
        "setClipboardGranted(granted)",
        "setRequestPacing(preset)",
        "clearTimeout(this._ownmeshPacingTimer);",
        "this._ownmeshLastFburSentAt = now;",
        "if (this._ownmeshPacingTimer !== null) { return; }",
    ]) {
        assert.ok(rfb.includes(required), `patched rfb.js missing ${required}`);
    }
    // SetEncodings no longer calls the generic clientEncodings builder.
    assert.ok(!/_sendEncodings\(\)\s*\{[^}]*clientEncodings/s.test(rfb));
    // Only one pixelFormat helper reference remains and it is the canonical-only builder.
    assert.equal((rfb.match(/pixelFormat\(sock/g) || []).length, 1);
    assert.ok(rfb.includes("OwnMesh.sendSetPixelFormat(sock);"));

    // display.js swaps red/blue at both choke points.
    assert.ok(display.includes('import * as OwnMesh from "./ownmesh.js";'));
    assert.ok(display.includes("OwnMesh.canonicalizePixelBytesInPlace(newArr, 0, width * height);"));
    assert.ok(display.includes("OwnMesh.canonicalizePixelBytesInPlace(data, 0, width * height);"));
    assert.ok(display.includes("            if (!fromQueue) {\n                OwnMesh.canonicalizePixelBytesInPlace(data, 0, width * height);\n            }"));
    assert.ok(display.includes("'rgb(' + color[2] + ',' + color[1] + ',' + color[0] + ')'"));
    assert.ok(!display.includes("'rgb(' + color[0] + ',' + color[1] + ',' + color[2] + ')'"));
    assert.ok(tight.startsWith("// Modified by OwnMesh (Tight TPIXEL colors are RGB;"));
    assert.ok(tight.includes("new Uint8Array([pixel[2], pixel[1], pixel[0], 255])"));
    assert.equal((tight.match(/this\._toCanonicalWireOrder\(/g) || []).length, 4);
    assert.ok(tight.includes("    _toCanonicalWireOrder(data, pixelCount) {"));
});

// ---------------------------------------------------------------------------------------
// 2. Pure helper module (core/ownmesh.js)
// ---------------------------------------------------------------------------------------

test("canonical SetPixelFormat helper emits the exact 20 guard bytes", () => {
    const bytes = Array.from(ownmesh.canonicalSetPixelFormatBytes());
    assert.deepEqual(bytes, [
        0, 0, 0, 0, // type 0 + 3 zero padding
        32, 24, 0, 1, // 32bpp, depth 24, little-endian (0), true-colour (1)
        0, 255, 0, 255, 0, 255, // red/green/blue max 255
        16, 8, 0, // red shift 16, green shift 8, blue shift 0
        0, 0, 0, // PIXEL_FORMAT padding
    ]);
    assert.equal(bytes.length, 20);
    assert.equal(bytes[0], 0);
    assert.deepEqual(bytes.slice(1, 4), [0, 0, 0]);
    assert.deepEqual(bytes.slice(17, 20), [0, 0, 0]);
    assert.equal(ownmesh.OWNMESH_CANONICAL_PIXEL_FORMAT.redShift, 16);
    assert.equal(ownmesh.OWNMESH_CANONICAL_PIXEL_FORMAT.greenShift, 8);
    assert.equal(ownmesh.OWNMESH_CANONICAL_PIXEL_FORMAT.blueShift, 0);
    assert.equal(ownmesh.OWNMESH_CANONICAL_PIXEL_FORMAT.bigEndian, false);
    assert.equal(ownmesh.OWNMESH_CANONICAL_PIXEL_FORMAT.trueColour, true);

    const sock = fakeSock();
    ownmesh.sendSetPixelFormat(sock);
    assert.deepEqual(sock.calls, bytes, "SetPixelFormat bytes over the wire");
});

test("encoding offers are exactly the guard allowlist (clipboard text only when granted)", () => {
    assert.deepEqual(Array.from(ownmesh.OWNMESH_ALLOWED_ENCODINGS), [0, 1, 5, 7, -223, -308, -312]);
    const withoutClipboard = ownmesh.allowedEncodings({ clipboardGranted: false });
    assert.deepEqual(withoutClipboard, [0, 1, 5, 7, -223, -308, -312]);
    for (const forbidden of [-313, 16, 15, -260, -32, -23, -256, -247, 2, 6, 21, 50, 0x574d5664]) {
        assert.equal(withoutClipboard.includes(forbidden), false, `offered forbidden encoding ${forbidden}`);
        assert.equal(ownmesh.isAllowedEncoding(forbidden, { clipboardGranted: false }), false);
        assert.equal(ownmesh.isAllowedEncoding(forbidden, { clipboardGranted: true }), false, `forbidden ${forbidden} allowed with clipboard`);
    }
    const withClipboard = ownmesh.allowedEncodings({ clipboardGranted: true });
    assert.deepEqual(withClipboard, [0, 1, 5, 7, -223, -308, -312, ownmesh.OWNMESH_EXTENDED_CLIPBOARD]);
    assert.equal(ownmesh.OWNMESH_EXTENDED_CLIPBOARD, (0xc0a1e5ce | 0));

    // Simulated SetEncodings wire bytes.
    const sock = fakeSock();
    ownmesh.sendSetEncodings(sock, { clipboardGranted: false });
    assert.equal(sock.calls[0], 2, "message type SetEncodings");
    assert.equal(sock.calls[1], 0, "padding");
    assert.equal((sock.calls[2] << 8) | sock.calls[3], 7, "count");
    const encs = [];
    for (let i = 0; i < 7; i++) {
        const o = 4 + i * 4;
        encs.push((sock.calls[o] << 24) | (sock.calls[o + 1] << 16) | (sock.calls[o + 2] << 8) | sock.calls[o + 3]);
    }
    assert.deepEqual(encs, [0, 1, 5, 7, -223, -308, -312]);
    assert.equal(sock.calls.length, 4 + 7 * 4);
    assert.ok(!encs.includes(-313));
});

test("canonical RGB decoding helpers map wire [B,G,R,X] to RGBA", () => {
    // Red pixel: red=0xff at shift 16 -> LE bytes [B=0x00, G=0x00, R=0xff, X=0x00].
    const red = ownmesh.canonicalPixelFromRgb(0xff, 0x00, 0x00);
    assert.equal(red, 0x00ff0000);
    const redBytes = new Uint8Array(new Uint32Array([red]).buffer);
    assert.deepEqual(Array.from(redBytes), [0x00, 0x00, 0xff, 0x00], "little-endian wire layout");
    assert.deepEqual(ownmesh.decodeCanonicalPixelBytes(redBytes), [0xff, 0x00, 0x00, 255]);
    assert.deepEqual(ownmesh.rgbFromCanonicalPixel(red), { red: 0xff, green: 0x00, blue: 0x00 });

    // Green pixel and blue pixel.
    const green = ownmesh.canonicalPixelFromRgb(0x00, 0xc0, 0x00);
    assert.deepEqual(ownmesh.decodeCanonicalPixelBytes(new Uint8Array(new Uint32Array([green]).buffer)), [0x00, 0xc0, 0x00, 255]);
    const blue = ownmesh.canonicalPixelFromRgb(0x00, 0x00, 0x7f);
    assert.deepEqual(ownmesh.decodeCanonicalPixelBytes(new Uint8Array(new Uint32Array([blue]).buffer)), [0x00, 0x00, 0x7f, 255]);

    // Colored test pattern: [B,G,R,X] pairs are swapped in place and alpha forced opaque.
    const buf = new Uint8Array([0x11, 0x22, 0x33, 0x00, 0xaa, 0xbb, 0xcc, 0x44]);
    ownmesh.canonicalizePixelBytesInPlace(buf, 0, 2);
    assert.deepEqual(Array.from(buf), [0x33, 0x22, 0x11, 255, 0xcc, 0xbb, 0xaa, 255]);
    // Offset support for views into larger buffers.
    const big = new Uint8Array([9, 9, 0x10, 0x20, 0x30, 0x00, 9]);
    ownmesh.canonicalizePixelBytesInPlace(big, 2, 1);
    assert.deepEqual(Array.from(big), [9, 9, 0x30, 0x20, 0x10, 255, 9]);
});

test("request pacing rates are 60/30/15 and unknown presets are rejected", () => {
    assert.equal(ownmesh.pacingRate("smooth"), 60);
    assert.equal(ownmesh.pacingRate("balanced"), 30);
    assert.equal(ownmesh.pacingRate("low"), 15);
    assert.equal(ownmesh.pacingRate("Smooth"), 60);
    assert.ok(Math.abs(ownmesh.pacingIntervalMs("smooth") - 1000 / 60) < 1e-9);
    assert.ok(Math.abs(ownmesh.pacingIntervalMs("balanced") - 1000 / 30) < 1e-9);
    assert.ok(Math.abs(ownmesh.pacingIntervalMs("low") - 1000 / 15) < 1e-9);
    assert.throws(() => ownmesh.normalizePacingPreset("turbo"));
    assert.throws(() => ownmesh.pacingIntervalMs("ultra"));
});

test("bridge URL token redaction", () => {
    const url = "ws://127.0.0.1:51234/rfb?token=AbCdEf0123456789_-abcdefghijklmnopqrstuvwxyz";
    const red = ownmesh.redactUrl(url);
    assert.equal(red, "ws://127.0.0.1:51234/rfb?token=[REDACTED]");
    assert.ok(!red.includes("AbCdEf0123456789"));
    assert.equal(ownmesh.redactUrl("ws://127.0.0.1:1/rfb?x=1&token=secret&y=2"), "ws://127.0.0.1:1/rfb?x=1&token=[REDACTED]&y=2");
    assert.equal(ownmesh.redactUrl(12345), "");
});

// ---------------------------------------------------------------------------------------
// 3. Browser-ish globals so the real patched display.js / decoders / rfb.js can run in Node
// ---------------------------------------------------------------------------------------

function installDomStubs() {
    const noop = () => {};
    const ctx2d = new Proxy({}, {
        get: (_t, p) => {
            if (p === "measureText") { return () => ({ width: 10 }); }
            if (p === "getImageData") { return () => ({ data: new Uint8ClampedArray(4) }); }
            return (typeof p === "string") ? (() => {}) : undefined;
        },
        set: () => true,
    });
    function makeEl(tag) {
        const el = {
            tagName: (tag || "div").toUpperCase(), style: {}, dataset: {},
            classList: { add: noop, remove: noop, contains: () => false, toggle: noop },
            children: [], childNodes: [], attributes: {},
            addEventListener: noop, removeEventListener: noop, dispatchEvent: noop,
            appendChild: (c) => { el.children.push(c); return c; },
            removeChild: (c) => { const i = el.children.indexOf(c); if (i >= 0) { el.children.splice(i, 1); } return c; },
            insertBefore: noop, setAttribute: noop, removeAttribute: noop, getAttribute: () => null,
            focus: noop, blur: noop, click: noop,
            getBoundingClientRect: () => ({ left: 0, top: 0, right: 100, bottom: 100, width: 100, height: 100 }),
            getContext: () => ctx2d, toBlob: noop, width: 100, height: 100,
            scrollTop: 0, scrollLeft: 0, clientWidth: 100, clientHeight: 100, offsetWidth: 100, offsetHeight: 100,
            parentElement: null, parentNode: null, firstChild: null, ownerDocument: null,
            querySelector: () => makeEl(), querySelectorAll: () => [], contains: () => false,
            setPointerCapture: noop, releasePointerCapture: noop, getRootNode: () => el,
        };
        return el;
    }
    class FakeWebSocket {
        static CONNECTING = 0;
        static OPEN = 1;
        static CLOSING = 2;
        static CLOSED = 3;
        constructor() {
            this.readyState = 0;
            this.bufferedAmount = 0;
            this.binaryType = "arraybuffer";
            this.protocol = "";
            this.onopen = null;
            this.onerror = null;
            this.onclose = null;
            this.onmessage = null;
        }
        send() {}
        close() { this.readyState = 3; }
        addEventListener() {}
        removeEventListener() {}
    }
    class FakeResizeObserver { observe() {} disconnect() {} unobserve() {} }
    const body = makeEl("body");
    globalThis.window = {
        console, isSecureContext: true,
        location: { hostname: "localhost", protocol: "http:", href: "http://localhost/" },
        addEventListener: noop, removeEventListener: noop,
        navigator: { userAgent: "node", platform: "Win32", maxTouchPoints: 0, clipboard: {} },
        innerWidth: 1280, innerHeight: 720, devicePixelRatio: 1,
        requestAnimationFrame: (cb) => setTimeout(cb, 16), cancelAnimationFrame: clearTimeout,
        getComputedStyle: () => ({ getPropertyValue: () => "" }),
        matchMedia: () => ({ matches: false, addEventListener: noop }),
        Image: class {}, WebSocket: FakeWebSocket, URL, setTimeout, clearTimeout, atob, btoa,
        MutationObserver: class { observe() {} disconnect() {} takeRecords() { return []; } },
        ResizeObserver: FakeResizeObserver,
    };
    globalThis.MutationObserver = window.MutationObserver;
    globalThis.ResizeObserver = FakeResizeObserver;
    // Override Node 22+'s built-in WebSocket so no test ever opens a real socket.
    globalThis.WebSocket = FakeWebSocket;
    globalThis.document = {
        documentElement: makeEl("html"), body, head: makeEl("head"),
        createElement: (t) => makeEl(t), createElementNS: (_ns, t) => makeEl(t), createTextNode: () => makeEl("text"),
        addEventListener: noop, removeEventListener: noop, hidden: false, visibilityState: "visible",
        getElementById: () => makeEl(), querySelector: () => makeEl(), querySelectorAll: () => [],
    };
    window.document = globalThis.document;
    globalThis.Element = class Element {};
    globalThis.HTMLElement = class HTMLElement {};
    globalThis.HTMLCanvasElement = class HTMLCanvasElement {};
    globalThis.addEventListener = noop;
    globalThis.removeEventListener = noop;
    globalThis.CustomEvent = class CustomEvent {
        constructor(type, init) { this.type = type; this.detail = init ? init.detail : undefined; }
    };
    globalThis.ImageData = class ImageData {
        constructor(data, w, h) { this.data = data; this.width = w; this.height = h; }
    };
    globalThis.Image = class Image {};
    window.setTimeout = setTimeout;
    window.clearTimeout = clearTimeout;
    return { makeEl };
}

installDomStubs();
const { default: Display } = await import("../patched/noVNC-1.7.0/core/display.js");
const { default: RawDecoder } = await import("../patched/noVNC-1.7.0/core/decoders/raw.js");
const { default: TightDecoder } = await import("../patched/noVNC-1.7.0/core/decoders/tight.js");
const { default: RFB } = await import("../patched/noVNC-1.7.0/core/rfb.js");

function fakeDisplay() {
    const state = { images: [], fills: [], actions: [] };
    const display = {
        _renderQ: [],
        _prevDrawStyle: "",
        _damage: () => {},
        _drawCtx: {
            fillStyle: "",
            putImageData(img, x, y) { state.images.push({ data: Array.from(img.data), width: img.width, height: img.height, x, y }); },
            fillRect: (x, y, w, h) => state.fills.push({ style: display._drawCtx.fillStyle, x, y, w, h }),
        },
        _renderQPush(action) { state.actions.push(action); display._renderQ.push(action); },
    };
    return { display, state };
}

function wiredDisplay({ queue = false } = {}) {
    const { display, state } = fakeDisplay();
    display._setFillColor = Display.prototype._setFillColor;
    display.fillRect = (...args) => Display.prototype.fillRect.call(display, ...args);
    display.blitImage = (...args) => Display.prototype.blitImage.call(display, ...args);
    if (queue) {
        display._renderQ.push({ type: "pending" });
    }
    return { display, state };
}

function tightQueue(bytes) {
    let q = Uint8Array.from(bytes);
    const need = (n) => {
        if (q.length < n) { throw new Error("short Tight test queue"); }
    };
    return {
        rQwait(_name, n) { return q.length < n; },
        rQshift8() { need(1); const v = q[0]; q = q.subarray(1); return v; },
        rQshiftBytes(n) { need(n); const out = q.slice(0, n); q = q.subarray(n); return out; },
        rQpeek8() { need(1); return q[0]; },
        rQskipBytes(n) { need(n); q = q.subarray(n); },
        rQshiftTo(dest, n) { need(n); dest.set(q.subarray(0, n)); q = q.subarray(n); },
    };
}

function tightBytes(...parts) {
    const out = [];
    for (const part of parts) {
        if (typeof part === "number") {
            out.push(part & 0xff);
        } else {
            for (const b of part) { out.push(b & 0xff); }
        }
    }
    return Uint8Array.from(out);
}

function tightCompactLength(n) {
    if (n <= 0x7f) {
        return [n];
    }
    if (n <= 0x3fff) {
        return [0x80 | (n & 0x7f), (n >>> 7) & 0x7f];
    }
    return [0x80 | (n & 0x7f), 0x80 | ((n >>> 7) & 0x7f), (n >>> 14) & 0xff];
}

function tightCompressed(raw) {
    const comp = zlib.deflateSync(Buffer.from(raw), { finishFlush: zlib.constants.Z_SYNC_FLUSH });
    return tightBytes(tightCompactLength(comp.length), comp);
}

// ---------------------------------------------------------------------------------------
// 4. Patched Display and RawDecoder color pipeline (real classes running in Node)
// ---------------------------------------------------------------------------------------

test("patched Display.blitImage decodes canonical wire pixels to correct RGB (immediate and queued)", () => {
    // A 2x1 test pattern: pixel 0 = red, pixel 1 = (R=0x33, G=0x22, B=0x11).
    // Canonical wire bytes are little-endian BGRX: [B,G,R,X].
    const wire = new Uint8Array([
        0x00, 0x00, 0xff, 0x00, // red
        0x11, 0x22, 0x33, 0x00, // R=0x33, G=0x22, B=0x11
    ]);
    const { display, state } = fakeDisplay();
    Display.prototype.blitImage.call(display, 5, 6, 2, 1, wire, 0, false);
    assert.equal(state.images.length, 1);
    assert.deepEqual(state.images[0], {
        data: [0xff, 0x00, 0x00, 255, 0x33, 0x22, 0x11, 255],
        width: 2, height: 1, x: 5, y: 6,
    });

    // Queued path (render queue non-empty, fromQueue=false): data must be copied correctly
    // (respecting offset and slice boundaries) and converted before queueing.
    const { display: qdisplay, state: qstate } = fakeDisplay();
    qdisplay._renderQ.push({ type: "pending" });
    const padded = new Uint8Array([0xee, 0x00, 0x00, 0xff, 0x00, 0x11, 0x22, 0x33, 0x00, 0xee]);
    Display.prototype.blitImage.call(qdisplay, 1, 2, 2, 1, padded.subarray(1, 9), 0, false);
    assert.equal(qstate.actions.length, 1);
    assert.equal(qstate.actions[0].type, "blit");
    assert.deepEqual(Array.from(qstate.actions[0].data), [0xff, 0x00, 0x00, 255, 0x33, 0x22, 0x11, 255]);

    // Offset into a view.
    const { display: odisplay, state: ostate } = fakeDisplay();
    Display.prototype.blitImage.call(odisplay, 0, 0, 1, 1, padded, 1, false);
    assert.deepEqual(ostate.images[0].data, [0xff, 0x00, 0x00, 255]);
});

test("patched Display.fillRect color handles canonical wire-order [B,G,R(,X)] colors", () => {
    const { display, state } = fakeDisplay();
    display._setFillColor = Display.prototype._setFillColor;
    display.fillRect = Display.prototype.fillRect;
    Display.prototype._setFillColor.call(display, [0x11, 0x22, 0x33, 0x00]); // B=0x11,G=0x22,R=0x33
    assert.equal(display._drawCtx.fillStyle, "rgb(51,34,17)");
    // Wire-order fill color for pure red is [B=0, G=0, R=0xff, X=0].
    display.fillRect(0, 0, 10, 10, [0x00, 0x00, 0xff, 0x00]);
    assert.equal(state.fills[0].style, "rgb(255,0,0)");
    // R=0x33, G=0x22, B=0x11 -> rgb(51, 34, 17).
    display.fillRect(0, 0, 10, 10, [0x11, 0x22, 0x33]);
    assert.equal(state.fills[1].style, "rgb(51,34,17)");
});

test("patched RawDecoder + patched Display produce RGB-correct pixels from a canonical frame", () => {
    const { display, state } = fakeDisplay();
    display.blitImage = (x, y, w, h, arr, offset) =>
        Display.prototype.blitImage.call(display, x, y, w, h, arr, offset, false);
    // Raw rectangle 2x1: server sends canonical wire pixels (B,G,R,X): red + blue.
    const rows = new Uint8Array([
        0x00, 0x00, 0xff, 0x00, // red
        0xff, 0x00, 0x00, 0x00, // blue
    ]);
    // Minimal Websock read-queue stand-in used by RawDecoder (rQwait/rQshiftBytes).
    let queue = rows;
    const sock = {
        rQwait(_name, n) { return queue.length < n; },
        rQshiftBytes(n) { const out = queue.slice(0, n); queue = queue.slice(n); return out; },
    };
    const decoder = new RawDecoder();
    const done = decoder.decodeRect(0, 0, 2, 1, sock, display, 24);
    assert.equal(done, true);
    assert.equal(state.images.length, 1);
    assert.deepEqual(state.images[0].data, [255, 0, 0, 255, 0, 0, 255, 255]);
});

test("patched TightDecoder Fill RGB TPIXEL renders #102030 (immediate and renderQ)", () => {
    // Real TigerVNC Tight Fill compression control 0x80 + RGB TPIXEL 0x10 0x20 0x30.
    const fill = tightBytes(0x80, 0x10, 0x20, 0x30);
    const { display, state } = wiredDisplay();
    assert.equal(new TightDecoder().decodeRect(0, 0, 2, 2, tightQueue(fill), display, 24), true);
    assert.equal(state.fills.length, 1);
    assert.equal(state.fills[0].style, "rgb(16,32,48)");

    // With a non-empty render queue, Display.fillRect stores the canonical color
    // and replay must still emit RGB #102030 without swapping a second time.
    const { display: qdisplay, state: qstate } = wiredDisplay({ queue: true });
    assert.equal(new TightDecoder().decodeRect(0, 0, 2, 2, tightQueue(fill), qdisplay, 24), true);
    assert.equal(qstate.fills.length, 0);
    const action = qstate.actions[0];
    assert.equal(action.type, "fill");
    Display.prototype.fillRect.call(qdisplay, action.x, action.y, action.width, action.height, action.color, true);
    assert.equal(qstate.fills.length, 1);
    assert.equal(qstate.fills[0].style, "rgb(16,32,48)");
});

test("patched TightDecoder Copy and Gradient RGB output (immediate and renderQ)", () => {
    const copyRaw = tightBytes(
        0x10, 0x20, 0x30,
        0xff, 0x00, 0x00,
        0x00, 0xff, 0x00,
        0x00, 0x00, 0xff,
    );
    const copyFrame = tightBytes(0x00, tightCompressed(copyRaw));
    const expectedCopy = [
        0x10, 0x20, 0x30, 255,
        0xff, 0x00, 0x00, 255,
        0x00, 0xff, 0x00, 255,
        0x00, 0x00, 0xff, 255,
    ];
    const { display, state } = wiredDisplay();
    assert.equal(new TightDecoder().decodeRect(0, 0, 2, 2, tightQueue(copyFrame), display, 24), true);
    assert.deepEqual(state.images[0].data, expectedCopy);

    const { display: qdisplay, state: qstate } = wiredDisplay({ queue: true });
    assert.equal(new TightDecoder().decodeRect(0, 0, 2, 2, tightQueue(copyFrame), qdisplay, 24), true);
    assert.equal(qstate.images.length, 0);
    const action = qstate.actions[0];
    assert.equal(action.type, "blit");
    assert.deepEqual(Array.from(action.data), expectedCopy);
    Display.prototype.blitImage.call(qdisplay, action.x, action.y, action.width, action.height, action.data, 0, true);
    assert.deepEqual(qstate.images[0].data, expectedCopy);

    // Gradient filter (explicit filter id 2, stream 2): first RGB pixel plus
    // per-channel deltas, width 4 height 1.
    const gradientRaw = tightBytes(
        0x10, 0x20, 0x30,
        0x01, 0x02, 0x03,
        0x01, 0x01, 0x01,
        0x0d, 0x0d, 0x0d,
    );
    const gradientFrame = tightBytes(0x60, 0x02, tightCompressed(gradientRaw));
    const expectedGradient = [
        0x10, 0x20, 0x30, 255,
        0x11, 0x22, 0x33, 255,
        0x12, 0x23, 0x34, 255,
        0x1f, 0x30, 0x41, 255,
    ];
    const { display: gdisplay, state: gstate } = wiredDisplay();
    assert.equal(new TightDecoder().decodeRect(0, 0, 4, 1, tightQueue(gradientFrame), gdisplay, 24), true);
    assert.deepEqual(gstate.images[0].data, expectedGradient);
});

test("patched TightDecoder Palette mono/2-colour and 256-colour output correct RGB", () => {
    const palette2 = tightBytes(
        0x10, 0x20, 0x30,
        0x40, 0x50, 0x60,
    );
    // 8x1 mono bit-packed (1-byte index data < 12): bits 0xAA -> 1,0,1,0,1,0,1,0.
    const monoFrame = tightBytes(0x50, 0x01, 0x01, palette2, 0xaa);
    const expectedMono = [];
    for (let x = 0; x < 8; x++) {
        const bit = (0xaa >> (7 - x)) & 1;
        expectedMono.push(...(bit ? [0x40, 0x50, 0x60, 255] : [0x10, 0x20, 0x30, 255]));
    }
    const { display, state } = wiredDisplay();
    assert.equal(new TightDecoder().decodeRect(0, 0, 8, 1, tightQueue(monoFrame), display, 24), true);
    assert.deepEqual(state.images[0].data, expectedMono);

    // 256-colour indexed palette (palette size byte 0xFF => 256 colors), 3x3 raw
    // indices (9 bytes < 12).
    const palette256 = new Uint8Array(256 * 3);
    for (let i = 0; i < 256; i++) {
        palette256[i * 3] = i;
        palette256[i * 3 + 1] = (i * 3) & 0xff;
        palette256[i * 3 + 2] = (i * 7) & 0xff;
    }
    const indices = tightBytes(0, 1, 2, 3, 4, 5, 6, 7, 255);
    const indexedFrame = tightBytes(0x60, 0x01, 0xff, palette256, indices);
    const expectedIndexed = [];
    for (const idx of indices) {
        expectedIndexed.push(palette256[idx * 3], palette256[idx * 3 + 1], palette256[idx * 3 + 2], 255);
    }
    const { display: idisplay, state: istate } = wiredDisplay();
    assert.equal(new TightDecoder().decodeRect(0, 0, 3, 3, tightQueue(indexedFrame), idisplay, 24), true);
    assert.deepEqual(istate.images[0].data, expectedIndexed);
});

// ---------------------------------------------------------------------------------------
// 5. Patched RFB class runtime: real _sendEncodings / FBUR / clipboard / pacing / ECU
// ---------------------------------------------------------------------------------------

function newPatchedRfb({ makeEl }, options = {}) {
    const rfb = new RFB(
        makeEl("div"),
        "ws://127.0.0.1:59999/rfb?token=SUPER_SECRET_BRIDGE_TOKEN_0123456789",
        { ownmeshClipboardGranted: false, ownmeshPacingPreset: "smooth", ...options },
    );
    const sock = fakeSock();
    rfb._sock = sock;
    rfb._rfbConnectionState = "connected";
    rfb._fbWidth = 800;
    rfb._fbHeight = 600;
    return { rfb, sock };
}

function installFakeClock() {
    const realNow = Date.now;
    const realSetTimeout = globalThis.setTimeout;
    const realClearTimeout = globalThis.clearTimeout;
    const realWindowSetTimeout = globalThis.window.setTimeout;
    const realWindowClearTimeout = globalThis.window.clearTimeout;
    let now = 0;
    let nextId = 1;
    let timers = new Map();
    const history = [];
    const fakeSetTimeout = (fn, delay) => {
        const ms = Math.max(0, Number(delay) || 0);
        const id = nextId++;
        const timer = { id, fn, delay: ms, at: now + ms, cleared: false };
        timers.set(id, timer);
        history.push(timer);
        return id;
    };
    const fakeClearTimeout = (id) => {
        const timer = timers.get(id);
        if (timer) {
            timer.cleared = true;
            timers.delete(id);
        }
    };
    Date.now = () => now;
    globalThis.setTimeout = fakeSetTimeout;
    globalThis.clearTimeout = fakeClearTimeout;
    globalThis.window.setTimeout = fakeSetTimeout;
    globalThis.window.clearTimeout = fakeClearTimeout;
    const pending = () => [...timers.values()]
        .sort((a, b) => (a.at - b.at) || (a.id - b.id));
    const api = {
        get now() { return now; },
        set now(value) { now = value; },
        get pending() { return pending(); },
        get scheduled() { return history.slice(); },
        fire(timer) {
            if (!timers.has(timer.id)) {
                throw new Error(`timer ${timer.id} is not pending`);
            }
            timers.delete(timer.id);
            if (now < timer.at) {
                now = timer.at;
            }
            timer.fn();
        },
        advanceTo(target) {
            if (target < now) {
                throw new Error(`fake clock moved backwards (${target} < ${now})`);
            }
            for (;;) {
                const due = pending().find((timer) => timer.at <= target);
                if (!due) {
                    break;
                }
                api.fire(due);
            }
            now = target;
        },
        advanceBy(ms) {
            api.advanceTo(now + ms);
        },
        reset() {
            now = 0;
            nextId = 1;
            timers = new Map();
            history.length = 0;
        },
        restore() {
            Date.now = realNow;
            globalThis.setTimeout = realSetTimeout;
            globalThis.clearTimeout = realClearTimeout;
            globalThis.window.setTimeout = realWindowSetTimeout;
            globalThis.window.clearTimeout = realWindowClearTimeout;
        },
    };
    return api;
}

test("patched RFB defaults: shared=0, clipboard off, smooth 60/s, no continuous updates", (ctx) => {
    const { makeEl } = globalThis.__ownmeshTestDom || {};
    void makeEl;
    // Reuse stubs installed at module load via a fresh element factory.
    const { rfb } = newPatchedRfb({ makeEl: globalThis.document.createElement });
    assert.equal(rfb._shared, false, "exclusive session default");
    assert.equal(rfb.clipboardGranted, false);
    assert.equal(rfb.requestPacingPreset, "smooth");
    assert.equal(rfb.requestedUpdatesPerSecond, 60);
    assert.equal(rfb.qualityLevel, 6); // upstream property remains, but is never offered
    assert.equal(typeof RFB.messages.enableContinuousUpdates, "undefined", "EnableContinuousUpdates builder removed");
    // Exposed message builders: pixelFormat always emits the canonical bytes.
    const sock = fakeSock();
    RFB.messages.pixelFormat(sock, 8, false);
    assert.deepEqual(sock.calls, Array.from(ownmesh.canonicalSetPixelFormatBytes()));
    const sock2 = fakeSock();
    RFB.messages.pixelFormat(sock2, 24, true);
    assert.deepEqual(sock2.calls, Array.from(ownmesh.canonicalSetPixelFormatBytes()));
});

test("patched RFB _sendEncodings emits exact allowlist and adds text extension only when granted", () => {
    const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement });
    rfb._sendEncodings();
    const expected = [
        2, 0, // type, padding
        0, 7, // count = 7
        0, 0, 0, 0, // Raw 0
        0, 0, 0, 1, // CopyRect 1
        0, 0, 0, 5, // Hextile 5
        0, 0, 0, 7, // Tight 7
        0xff, 0xff, 0xff, 0x21, // -223 DesktopSize
        0xff, 0xff, 0xfe, 0xcc, // -308 ExtendedDesktopSize
        0xff, 0xff, 0xfe, 0xc8, // -312 Fence
    ];
    assert.deepEqual(sock.calls, expected);

    // Granting clipboard re-sends encodings with 0xc0a1e5ce appended.
    sock.calls.length = 0;
    rfb.setClipboardGranted(true);
    assert.equal(rfb.clipboardGranted, true);
    const ext = [0xc0, 0xa1, 0xe5, 0xce];
    assert.deepEqual(sock.calls, [
        2, 0, 0, 8,
        0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 7,
        0xff, 0xff, 0xff, 0x21, 0xff, 0xff, 0xfe, 0xcc, 0xff, 0xff, 0xfe, 0xc8,
        ...ext,
    ]);
    assert.equal(sock.calls.length, 4 + 8 * 4);

    // Revoking clipboard re-sends the 7-encoding list only.
    sock.calls.length = 0;
    rfb.setClipboardGranted(false);
    assert.deepEqual(sock.calls, expected);
});

test("patched RFB clipboard is gated by the grant (ClientCutText not sent when denied)", () => {
    const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement });
    sock.calls.length = 0;
    rfb.clipboardPasteFrom("secret clipboard text");
    assert.deepEqual(sock.calls, [], "clipboard text must not be sent without grant");

    rfb.setClipboardGranted(true);
    sock.calls.length = 0;
    rfb.clipboardPasteFrom("hi");
    // ClientCutText: type 6, 3 zero padding, u32 length 2, "hi".
    assert.deepEqual(sock.calls, [6, 0, 0, 0, 0, 0, 0, 2, 0x68, 0x69]);
});

test("ServerInit transitions out of connecting before the first full frame request", () => {
    const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement });
    const words = [800, 600, 255, 255, 255];
    const bytes = [32, 24, 0, 1, 16, 8, 0];
    Object.assign(sock, {
        rQwait: () => false,
        rQshift16: () => words.shift(),
        rQshift8: () => bytes.shift(),
        rQshift32: () => 0,
        rQshiftStr: () => "",
        rQskipBytes: () => {},
    });
    rfb._rfbConnectionState = "connecting";
    rfb._viewOnly = true;
    rfb._setDesktopName = () => {};
    rfb._resize = () => {};
    rfb._updateConnectionState = state => { rfb._rfbConnectionState = state; };
    sock.calls.length = 0;
    assert.equal(rfb._negotiateServerInit(), true);
    assert.equal(rfb._rfbConnectionState, "connected");
    assert.deepEqual(sock.calls.slice(-10), [3, 0, 0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58]);
});

test("patched RFB FramebufferUpdateRequest bytes and incremental/full forms", () => {
    const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement });
    sock.calls.length = 0;
    rfb._sendFramebufferUpdateRequest(false);
    assert.deepEqual(sock.calls, [3, 0, 0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58]); // 800x600, non-incremental
    sock.calls.length = 0;
    rfb._sendFramebufferUpdateRequest(true);
    assert.deepEqual(sock.calls, [3, 1, 0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58]); // incremental
});

test("patched RFB never enables Continuous Updates on EndOfContinuousUpdates (150)", () => {
    const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement });
    rfb._FBU.rects = 0;
    rfb._sock.rQshift8 = () => 150;
    sock.calls.length = 0;
    const ret = rfb._normalMsg();
    assert.equal(ret, true);
    assert.equal(rfb._enabledContinuousUpdates, false);
    assert.equal(rfb._supportsContinuousUpdates, false);
    assert.deepEqual(sock.calls, [], "no EnableContinuousUpdates/client message may be sent");
});

test("patched RFB paces incremental requests at 60/30/15 per second (fake clock)", () => {
    const fake = installFakeClock();
    try {
        for (const [preset, rate] of [["smooth", 60], ["balanced", 30], ["low", 15]]) {
            fake.reset();
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: preset });
            assert.equal(rfb.requestedUpdatesPerSecond, rate);
            sock.calls.length = 0;
            // First full request at t=0 is immediate.
            rfb._sendFramebufferUpdateRequest(false);
            assert.equal(sock.calls.length, 10);
            // Immediately after, an incremental request is delayed by 1000/rate ms.
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            assert.deepEqual(sock.calls, [], "request must wait for the pacing interval");
            assert.equal(fake.pending.length, 1);
            const interval = 1000 / rate;
            assert.ok(Math.abs(fake.pending[0].delay - interval) < 1e-6, `${preset}: delay ${fake.pending[0].delay} != ${interval}`);
            // Timer fires: exactly one incremental FBUR is sent.
            fake.advanceTo(fake.pending[0].at);
            assert.equal(sock.calls.length, 10);
            assert.equal(sock.calls[0], 3);
            assert.equal(sock.calls[1], 1, "incremental flag");
            // Next attempt right away schedules another delay, no immediate extra send.
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            assert.deepEqual(sock.calls, []);
            assert.equal(fake.pending.length, 1);
            assert.ok(Math.abs(fake.pending[0].delay - interval) < 1e-6);
            // Changing the preset changes the pacing interval.
            fake.now += 5;
            rfb.setRequestPacing(preset === "smooth" ? "low" : "balanced");
            assert.equal(rfb.requestedUpdatesPerSecond, preset === "smooth" ? 15 : 30);
        }
    } finally {
        fake.restore();
    }
});

test("patched RFB pending pacing timer coalesces schedules even past nextAllowed (no duplicate send)", () => {
    const fake = installFakeClock();
    try {
        const interval = 1000 / 60;
        const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: "smooth" });
        sock.calls.length = 0;
        rfb._sendFramebufferUpdateRequest(false);
        assert.equal(sock.calls.length, 10);
        sock.calls.length = 0;
        rfb._scheduleIncrementalUpdateRequest();
        assert.deepEqual(sock.calls, [], "incremental request waits for the timer");
        assert.equal(fake.pending.length, 1);
        const timer = fake.pending[0];
        assert.ok(Math.abs(timer.at - interval) < 1e-9);

        // Repeated schedules before the due time keep the single pending timer.
        fake.now = 5;
        rfb._scheduleIncrementalUpdateRequest();
        rfb._scheduleIncrementalUpdateRequest();
        assert.deepEqual(sock.calls, []);
        assert.equal(fake.pending.length, 1);
        assert.equal(fake.pending[0].id, timer.id);

        // Event-loop delay: the clock is already past nextAllowed while the timer has not
        // fired yet. Scheduling must wait for the pending timer instead of sending now.
        fake.now = rfb._ownmeshNextFburAllowed + 7;
        rfb._scheduleIncrementalUpdateRequest();
        rfb._scheduleIncrementalUpdateRequest();
        assert.deepEqual(sock.calls, [], "pending timer is the sole scheduler");
        assert.equal(fake.pending.length, 1);
        assert.equal(fake.pending[0].id, timer.id);

        // The delayed timer eventually fires once: exactly one incremental FBUR.
        fake.fire(timer);
        assert.equal(sock.calls.length, 10);
        assert.equal(sock.calls[0], 3);
        assert.equal(sock.calls[1], 1, "incremental flag");
        assert.equal(fake.pending.length, 0);
        const sentAt = fake.now;
        assert.equal(rfb._ownmeshLastFburSentAt, sentAt);
        assert.ok(Math.abs(rfb._ownmeshNextFburAllowed - (sentAt + interval)) < 1e-9);

        // The cadence is not lost: the next response schedules the following request.
        sock.calls.length = 0;
        rfb._scheduleIncrementalUpdateRequest();
        assert.deepEqual(sock.calls, []);
        assert.equal(fake.pending.length, 1);
        const nextTimer = fake.pending[0];
        assert.ok(Math.abs(nextTimer.delay - interval) < 1e-9);
        fake.advanceTo(nextTimer.at);
        assert.equal(sock.calls.length, 10);
        assert.equal(sock.calls[1], 1);
        assert.ok((fake.now - sentAt) + 1e-9 >= interval);
    } finally {
        fake.restore();
    }
});

test("patched RFB setRequestPacing cancels/re-anchors pending timer on slowdown and follows new interval on speedup", () => {
    const fake = installFakeClock();
    try {
        // 60 -> 15 / 30: cancel the old fast timer, anchor to lastSent + new interval, no early send.
        for (const [nextPreset, rate] of [["low", 15], ["balanced", 30]]) {
            fake.reset();
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: "smooth" });
            sock.calls.length = 0;
            rfb._sendFramebufferUpdateRequest(false); // lastSent = 0
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            assert.equal(fake.pending.length, 1);
            const oldTimer = fake.pending[0];
            fake.now = 5;
            rfb.setRequestPacing(nextPreset);
            assert.equal(rfb.requestedUpdatesPerSecond, rate);
            assert.equal(oldTimer.cleared, true, "old fast timer cancelled");
            assert.equal(fake.pending.length, 1, "pending request intent rescheduled");
            const newTimer = fake.pending[0];
            assert.notEqual(newTimer.id, oldTimer.id);
            const interval = 1000 / rate;
            assert.ok(Math.abs(rfb._ownmeshNextFburAllowed - interval) < 1e-9, "nextAllowed = lastSent + new interval");
            assert.ok(Math.abs(newTimer.at - interval) < 1e-9);
            assert.ok(Math.abs(newTimer.delay - (interval - 5)) < 1e-9);
            assert.deepEqual(sock.calls, [], "no early send on slowdown");

            // Passing the old fast timer's due time must not trigger a request.
            fake.advanceTo(oldTimer.at);
            assert.deepEqual(sock.calls, [], "cancelled fast timer did not send early");
            assert.equal(fake.pending.length, 1);

            // The new timer fires at lastSent + newInterval: one request, not dropped.
            fake.advanceTo(newTimer.at);
            assert.equal(sock.calls.length, 10);
            assert.equal(sock.calls[0], 3);
            assert.equal(sock.calls[1], 1);
            assert.ok(fake.now + 1e-9 >= interval);
        }

        // Without a pending timer, a preset change only re-anchors; the next response schedules.
        fake.reset();
        {
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: "smooth" });
            sock.calls.length = 0;
            rfb._sendFramebufferUpdateRequest(false);
            sock.calls.length = 0;
            fake.now = 10;
            rfb.setRequestPacing("low");
            assert.equal(fake.pending.length, 0, "no timer is created without a pending request");
            assert.deepEqual(sock.calls, []);
            assert.ok(Math.abs(rfb._ownmeshNextFburAllowed - 1000 / 15) < 1e-9);
            fake.now = 20;
            rfb._scheduleIncrementalUpdateRequest();
            assert.equal(fake.pending.length, 1);
            const timer = fake.pending[0];
            assert.ok(Math.abs(timer.at - 1000 / 15) < 1e-9);
            assert.ok(Math.abs(timer.delay - (1000 / 15 - 20)) < 1e-9);
            fake.advanceTo(timer.at);
            assert.equal(sock.calls.length, 10);
            assert.equal(sock.calls[1], 1);
        }

        // 30 -> 60: cancel the old timer, re-anchor to lastSent + 16.67ms, then run at 60/s.
        fake.reset();
        {
            const interval = 1000 / 60;
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: "balanced" });
            sock.calls.length = 0;
            rfb._sendFramebufferUpdateRequest(false);
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            assert.equal(fake.pending.length, 1);
            const oldSlow = fake.pending[0];
            fake.now = 10;
            rfb.setRequestPacing("smooth");
            assert.equal(rfb.requestedUpdatesPerSecond, 60);
            assert.equal(oldSlow.cleared, true);
            assert.equal(fake.pending.length, 1);
            const fastTimer = fake.pending[0];
            assert.ok(Math.abs(rfb._ownmeshNextFburAllowed - interval) < 1e-9);
            assert.ok(Math.abs(fastTimer.at - interval) < 1e-9);
            assert.ok(Math.abs(fastTimer.delay - (interval - 10)) < 1e-9);
            assert.deepEqual(sock.calls, []);
            fake.advanceTo(fastTimer.at);
            assert.equal(sock.calls.length, 10);
            assert.equal(sock.calls[1], 1);
            const firstFastAt = fake.now;
            assert.ok(firstFastAt + 1e-9 >= interval);
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            assert.equal(fake.pending.length, 1);
            const nextFast = fake.pending[0];
            assert.ok(Math.abs(nextFast.delay - interval) < 1e-9);
            fake.advanceTo(nextFast.at);
            assert.equal(sock.calls.length, 10);
            assert.ok((fake.now - firstFastAt) + 1e-9 >= interval);
        }

        // Switching to a faster preset when its interval has already elapsed sends the
        // pending request once immediately (still not before lastSent + new interval).
        fake.reset();
        {
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: "low" });
            sock.calls.length = 0;
            rfb._sendFramebufferUpdateRequest(false);
            sock.calls.length = 0;
            rfb._scheduleIncrementalUpdateRequest();
            const lowTimer = fake.pending[0];
            fake.now = 20;
            rfb.setRequestPacing("smooth");
            assert.equal(lowTimer.cleared, true);
            assert.equal(fake.pending.length, 0);
            assert.equal(sock.calls.length, 10);
            assert.equal(sock.calls[1], 1);
            assert.ok(fake.now + 1e-9 >= 1000 / 60);
        }
    } finally {
        fake.restore();
    }
});

test("patched RFB fake-clock timer cadence never has a gap below the nominal interval", () => {
    const fake = installFakeClock();
    try {
        for (const [preset, rate] of [["smooth", 60], ["balanced", 30], ["low", 15]]) {
            fake.reset();
            const interval = 1000 / rate;
            const { rfb, sock } = newPatchedRfb({ makeEl: document.createElement }, { ownmeshPacingPreset: preset });
            sock.calls.length = 0;
            const sendTimes = [];
            rfb._sendFramebufferUpdateRequest(false);
            sendTimes.push(fake.now);
            sock.calls.length = 0;
            const cycles = 40;
            for (let i = 0; i < cycles; i++) {
                // Server FramebufferUpdate arrived: schedule (possibly called repeatedly).
                rfb._scheduleIncrementalUpdateRequest();
                rfb._scheduleIncrementalUpdateRequest();
                assert.equal(fake.pending.length, 1, `${preset}: exactly one pending timer`);
                const timer = fake.pending[0];
                fake.now = Math.max(fake.now, timer.at - interval / 2);
                rfb._scheduleIncrementalUpdateRequest();
                assert.deepEqual(sock.calls, [], `${preset}: no early send`);
                assert.equal(fake.pending[0].id, timer.id);
                // Timer fires: exactly one incremental request at/after the due time.
                fake.advanceTo(timer.at);
                assert.equal(sock.calls.length, 10, `${preset}: one request per timer fire`);
                assert.equal(sock.calls[0], 3);
                assert.equal(sock.calls[1], 1);
                sendTimes.push(fake.now);
                sock.calls.length = 0;
            }
            assert.equal(sendTimes.length, cycles + 1);
            for (let i = 1; i < sendTimes.length; i++) {
                const gap = sendTimes[i] - sendTimes[i - 1];
                assert.ok(gap + 1e-9 >= interval, `${preset}: gap ${gap} < nominal ${interval}`);
            }
        }
    } finally {
        fake.restore();
    }
});

test("patched RFB token is redacted in connect logging path", () => {
    // Capture console/log output from the real Log.Info call in _connect().
    const { rfb } = newPatchedRfb({ makeEl: document.createElement });
    let captured = [];
    const fakeLog = { Info: (...args) => captured.push(args.join(" ")), Debug: () => {}, Warn: () => {}, Error: () => {} };
    rfb._sock = {
        open(url) { this.url = url; },
        close() {},
        off() {},
        addEventListener() {},
        readyState: "closed",
    };
    // Patch is enforced in the source: replace the Log module at runtime is not possible
    // (ESM binding), so assert the source line plus redaction helper used by it.
    const src = fs.readFileSync(path.join(PATCHED, "core", "rfb.js"), "utf8");
    assert.ok(src.includes("Log.Info(`connecting to ${OwnMesh.redactUrl(this._url)}`);"));
    assert.ok(!src.includes("Log.Info(`connecting to ${this._url}`);"));
    assert.ok(!ownmesh.redactUrl(rfb._url).includes("SUPER_SECRET_BRIDGE_TOKEN"));
    void fakeLog;
    void captured;
});
