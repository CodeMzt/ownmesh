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
  const EXPECTED_CENTER_RGB = [16, 32, 48];
  const PACING_PRESETS = [
    { name: "smooth", rate: 60, index: 0 },
    { name: "balanced", rate: 30, index: 1 },
    { name: "low", rate: 15, index: 2 },
  ];
  const PACING_WARMUP_MS = 800;
  const PACING_WINDOW_MS = 1500;
  const PACING_SYNC_TIMEOUT_MS = 10_000;
  const REVOKE_TIMEOUT_MS = 15_000;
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

  function centerPixel(canvas) {
    if (!canvas || !canvas.isConnected || canvas.width <= 0 || canvas.height <= 0) return null;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    const d = ctx.getImageData(Math.floor(canvas.width / 2), Math.floor(canvas.height / 2), 1, 1).data;
    return [d[0], d[1], d[2], d[3]];
  }

  function expectedCenter(pixel) {
    return !!pixel
      && pixel[3] === 255
      && pixel[0] === EXPECTED_CENTER_RGB[0]
      && pixel[1] === EXPECTED_CENTER_RGB[1]
      && pixel[2] === EXPECTED_CENTER_RGB[2];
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

      stage = "pacing_controls";
      window.__ownmeshE2eAck = "";
      const canvas = document.querySelector(".desk-display canvas");
      // Starting a viewer closes its tools. Open Motion quality from the live toolbar.
      const pacingToggle = Array.from(document.querySelectorAll(".desk-remote-bar button[aria-expanded]"))
        .find((button) => ["Motion quality", "画面流畅度"].includes(button.textContent.trim()));
      if (!pacingToggle || pacingToggle.disabled) throw new Error("pacing_controls");
      if (pacingToggle.getAttribute("aria-expanded") !== "true") pacingToggle.click();
      if (!await waitFor(() => pacingToggle.getAttribute("aria-expanded") === "true"
          && !!document.querySelector('[data-testid="remote-pacing"]'), 5_000)) {
        throw new Error("pacing_controls");
      }
      const pacingRoot = document.querySelector('[data-testid="remote-pacing"]');
      const radios = pacingRoot ? Array.from(pacingRoot.querySelectorAll('[role="radio"]')) : [];
      if (!canvas || !pacingRoot || radios.length !== PACING_PRESETS.length) {
        throw new Error("pacing_controls");
      }

      for (const preset of PACING_PRESETS) {
        stage = "pacing_apply";
        const control = document.querySelector('[data-testid="remote-pacing"]');
        const options = control ? Array.from(control.querySelectorAll('[role="radio"]')) : [];
        const radio = options[preset.index];
        if (!radio || radio.disabled) throw new Error("pacing_apply");
        radio.click();
        if (!await waitFor(() => {
          const root = document.querySelector('[data-testid="remote-pacing"]');
          const buttons = root ? Array.from(root.querySelectorAll('[role="radio"]')) : [];
          return !!root
            && root.getAttribute("data-pacing") === preset.name
            && !!buttons[preset.index]
            && buttons[preset.index].getAttribute("aria-checked") === "true";
        }, 5_000)) {
          throw new Error("pacing_apply");
        }
        await sleep(PACING_WARMUP_MS);

        stage = "pacing_window";
        if (document.querySelector(".desk-display canvas") !== canvas
            || !expectedCenter(centerPixel(canvas))) {
          throw new Error("pacing_window");
        }
        await emit({
          stage: "pacing-start",
          ok: true,
          preset: preset.name,
          rate: preset.rate,
          window_ms: PACING_WINDOW_MS,
        });
        await sleep(PACING_WINDOW_MS);
        if (document.querySelector(".desk-display canvas") !== canvas
            || !expectedCenter(centerPixel(canvas))) {
          throw new Error("pacing_window");
        }
        await emit({
          stage: "pacing-done",
          ok: true,
          preset: preset.name,
          rate: preset.rate,
          window_ms: PACING_WINDOW_MS,
        });
        stage = "pacing_sync";
        if (!await waitFor(() => window.__ownmeshE2eAck === "pacing", PACING_SYNC_TIMEOUT_MS)) {
          throw new Error("pacing_sync");
        }
        window.__ownmeshE2eAck = "";
      }

      stage = "revoke";
      await emit({ stage: "revoke-request", ok: true });
      if (!await waitFor(() => {
        const canvases = Array.from(document.querySelectorAll(".desk-display canvas"));
        return canvases.length === 0 || canvases.every((item) => item.width === 0 || item.height === 0);
      }, REVOKE_TIMEOUT_MS)) {
        throw new Error("revoke");
      }
      await emit({ stage: "revoke-cleared", ok: true });
      await sleep(100);
      await emit({ stage: "done", ok: true });
    } catch (_) {
      await emit({ stage, ok: false, code: "driver_failed" });
    }
  }

  void run();
})();
