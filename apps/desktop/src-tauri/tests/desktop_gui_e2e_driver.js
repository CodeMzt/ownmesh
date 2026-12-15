// Test-only JS driver for the desktop GUI E2E harness.
//
// Interface with the Rust harness:
//   * The harness injects this file after the packaged real Tauri WebView has loaded.
//   * Results are returned only through the Tauri event `ownmesh-gui-e2e-report`
//     using `window.__TAURI_INTERNALS__.invoke('plugin:event|emit', ...)`, so no
//     network listener, test IPC command or production fixture path is needed.
//   * Payloads contain fixed stage names, booleans and the sampled canvas RGB;
//     never emit bridge URLs, tokens, DOM text, clipboard contents or error strings.
(() => {
  "use strict";

  const REPORT_EVENT = "ownmesh-gui-e2e-report";
  const emit = (payload) =>
    window.__TAURI_INTERNALS__.invoke("plugin:event|emit", {
      event: REPORT_EVENT,
      payload,
    });

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function waitFor(predicate, timeoutMs, intervalMs = 50) {
    for (;;) {
      if (predicate()) return true;
      if (timeoutMs <= 0) return false;
      await sleep(intervalMs);
      timeoutMs -= intervalMs;
    }
  }

  async function run() {
    let stage = "shell";
    try {
      stage = "clock";
      const expectedNow = window.__OWNMESH_E2E_NOW_MS__;
      if (typeof expectedNow !== "number" || !Number.isFinite(expectedNow)
          || Math.abs(Date.now() - expectedNow) > 120_000) {
        throw new Error("clock");
      }

      stage = "shell";
      if (!await waitFor(() => !!document.querySelector('a[href="/remote"]'), 20_000)) {
        throw new Error("shell");
      }
      document.querySelector('a[href="/remote"]').click();

      stage = "route";
      if (!await waitFor(
        () => {
          if (location.pathname === "/remote" || location.pathname.startsWith("/remote/")) return true;
          // WebKit may reject history updates for the packaged custom scheme even
          // though the production RouterProvider succeeded in memory. The real
          // remote route heading/grid is the authoritative DOM signal here.
          return !!document.querySelector(".desk-heading") || !!document.querySelector(".desk-grid");
        },
        5_000,
      )) {
        throw new Error("route");
      }

      stage = "targets";
      if (!await waitFor(() => {
        return !!document.querySelector(".desk-grid")
          || !!document.querySelector('.desk-empty[role="alert"]')
          || document.querySelectorAll(".desk-target").length > 0
          || !!document.querySelector('.om-boundary[role="alert"]');
      }, 20_000)) {
        if (
          location.pathname !== "/remote"
          && !location.pathname.startsWith("/remote/")
          && !document.querySelector(".desk-heading")
          && !document.querySelector(".desk-grid")
        ) {
          throw new Error("route");
        }
        throw new Error("targets_missing");
      }
      const enabled = document.querySelector(".desk-target:not([disabled])");
      if (!enabled) {
        if (document.querySelector('.om-boundary[role="alert"]')) throw new Error("ui_error");
        const alert = document.querySelector('.desk-empty[role="alert"]');
        if (alert) {
          const text = alert.textContent || "";
          if (text.includes("Authorization expired") || text.includes("设备授权已过期")) {
            throw new Error("ui_expired");
          }
          throw new Error("ui_error");
        }
        if (document.querySelectorAll(".desk-target").length > 0) {
          throw new Error("targets_disabled");
        }
        throw new Error("targets_missing");
      }
      enabled.click();

      stage = "viewer";
      if (!await waitFor(() => !!document.querySelector(".desk-bar button"), 10_000)) {
        throw new Error("viewer");
      }
      document.querySelector(".desk-bar button").click();

      stage = "canvas";
      if (!await waitFor(() => {
        const canvas = document.querySelector(".desk-display canvas");
        return !!canvas && canvas.width > 0 && canvas.height > 0;
      }, 30_000)) {
        throw new Error("canvas");
      }

      stage = "frame";
      let pixel = null;
      let size = null;
      const drew = await waitFor(() => {
        const canvas = document.querySelector(".desk-display canvas");
        if (!canvas) return false;
        const ctx = canvas.getContext("2d");
        if (!ctx) return false;
        const x = Math.floor(canvas.width / 2);
        const y = Math.floor(canvas.height / 2);
        const d = ctx.getImageData(x, y, 1, 1).data;
        // Ignore transparent/initial blank canvas content; once a non-empty frame is
        // drawn report the actual RGB even if it is wrong so the Rust side retains the
        // specific first_frame_pixel_mismatch diagnostic.
        if (d[3] !== 255 || (d[0] === 0 && d[1] === 0 && d[2] === 0)) return false;
        pixel = [d[0], d[1], d[2]];
        size = [canvas.width, canvas.height];
        return true;
      }, 20_000);
      if (!drew || !pixel || !size) {
        throw new Error("frame");
      }

      await emit({ stage: "first-frame", ok: true, pixel, canvas: size });
      await sleep(100);
      await emit({ stage: "done", ok: true });
    } catch (_) {
      await emit({ stage, ok: false, code: "driver_failed" });
    }
  }

  void run();
})();
