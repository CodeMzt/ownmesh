fn main() {
    // Tauri context/configuration only: no compiled deployment identity (no admin domains,
    // overlay CIDRs, peer lists or target-authority keys) is embedded at build time.
    tauri_build::build()
}
