//! Ki Wallet desktop: the shared wallet app (dist/web) in a native window.
//! Keys and signing run in the Rust core (ki-wasm) inside the window, the
//! vault is kept in the app's own storage, and nothing else is installed.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Ki Wallet");
}
