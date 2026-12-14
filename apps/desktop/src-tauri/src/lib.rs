//! OwnMesh desktop shell (`ownmesh-desktop`).
//!
//! Layers:
//! * `core` / `http` / `remote` / `vault` / `validate` / `error` / `logging`: trusted
//!   Rust core, fully testable without a Tauri runtime or WebView;
//! * `commands`: the Tauri 2 IPC command surface (thin wrappers over `AppCore`);
//! * [`run`]: Tauri 2 builder wiring the window, CSP, capability, navigation guard and
//!   state.
//!
//! Security baseline: no compiled deployment identity, no shell/HTTP/FS plugins, CSP
//! `connect-src` limited to self/IPC/loopback WebSocket bridge, navigation guarded to local
//! Tauri pages only, secrets confined to the OS vault and Rust memory (ADR-0009).

pub mod commands;
pub mod core;
pub mod error;
pub mod http;
pub mod logging;
pub mod remote;
pub mod validate;
pub mod vault;

pub use core::{AppCore, CoreConfig};
pub use error::CommandError;

use tauri::Manager;

/// Navigation allowlist: only the local Tauri application origins (and the Vite dev server
/// in debug builds) may be loaded in the WebView. Everything else is denied — external
/// links are never opened in-app.
pub fn is_allowed_navigation_url(url: &tauri::Url, dev: bool) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => {
            if url.host_str() == Some("tauri.localhost") {
                true
            } else if dev {
                matches!(url.host_str(), Some("localhost") | Some("127.0.0.1"))
                    && url.port() == Some(5173)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn navigation_guard_plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("ownmesh-navigation-guard")
        .on_navigation(|_webview, url| {
            is_allowed_navigation_url(url, cfg!(debug_assertions))
        })
        .build()
}

/// Build and run the Tauri application. Blocks until the app exits.
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(navigation_guard_plugin())
        .invoke_handler(commands::invoke_handler())
        .setup(|app| {
            let app_data = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("app data directory unavailable: {e}"))?;
            let log_dir = app.path().app_log_dir().ok();
            std::fs::create_dir_all(&app_data)
                .map_err(|e| format!("app data directory could not be created: {e}"))?;
            logging::init_logging(log_dir.as_deref());
            let core = AppCore::new(CoreConfig::new(app_data));
            app.manage(commands::AppState { core });
            tracing::info!(
                code = "app_started",
                version = env!("CARGO_PKG_VERSION"),
                "OwnMesh desktop started"
            );
            Ok(())
        });
    match builder.run(tauri::generate_context!()) {
        Ok(()) => {}
        Err(e) => {
            tracing::error!(code = "app_run_failed", "OwnMesh desktop failed to run");
            eprintln!("OwnMesh desktop failed to run: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> tauri::Url {
        tauri::Url::parse(s).unwrap()
    }

    #[test]
    fn navigation_allowlist_blocks_external_and_script_schemes() {
        // Production Tauri origins.
        assert!(is_allowed_navigation_url(&url("http://tauri.localhost/"), false));
        assert!(is_allowed_navigation_url(&url("https://tauri.localhost/index.html"), false));
        assert!(is_allowed_navigation_url(&url("tauri://localhost/"), false));
        // External and dangerous URLs are denied in production and dev.
        for bad in [
            "https://example.com/",
            "https://evil.tauri.localhost/",
            "http://tauri.localhost.evil.com/",
            "https://mesh.example.test/sub/token",
            "file:///C:/Windows/System32/",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "ws://127.0.0.1:51234/rfb?token=x",
            "http://localhost:5173/",
        ] {
            assert!(!is_allowed_navigation_url(&url(bad), false), "{bad} must be denied");
        }
        // Vite dev server is allowed only in dev mode.
        assert!(is_allowed_navigation_url(&url("http://localhost:5173/"), true));
        assert!(is_allowed_navigation_url(&url("http://127.0.0.1:5173/index.html"), true));
        assert!(!is_allowed_navigation_url(&url("http://localhost:8080/"), true));
        assert!(!is_allowed_navigation_url(&url("https://example.com/"), true));
    }
}
