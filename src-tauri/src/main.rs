#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use enigm_scan_core::{model::Report, rules::VerifiedRules};
use enigm_scan_runtime::{
    acquire, adb, awake,
    engines::{analyze_mvt, decrypt_ios_backup, Catalog},
    intelligence, updates,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc, Mutex,
    },
};
use tauri::{Manager, State, WebviewWindow};
mod menu;
/// Set once the window has cleared the session and is quitting: from then
/// on, closing and quitting go straight through.
static QUITTING: AtomicBool = AtomicBool::new(false);
/// Closing or quitting goes through the window first (`DesktopApp`): it
/// deletes the session and shows the Enigm invitation, then quits. Called for
/// the close button, Quit and Cmd+Q.
fn ask_to_close(app: &tauri::AppHandle) {
    // A window that stopped answering must not trap the person: a third
    // close within a few seconds quits anyway (the session is still cleared).
    static ASKED: Mutex<Vec<std::time::Instant>> = Mutex::new(Vec::new());
    if let Ok(mut asked) = ASKED.lock() {
        asked.retain(|at| at.elapsed() < std::time::Duration::from_secs(8));
        asked.push(std::time::Instant::now());
        if asked.len() >= 3 {
            QUITTING.store(true, Ordering::SeqCst);
            app.exit(0);
            return;
        }
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.eval("window.__enigmCloseRequested?.()");
    }
}
/// The interface language, for windows the app opens itself.
static LANGUAGE: Mutex<String> = Mutex::new(String::new());
/// Whether a page may load inside an app window: only the app's own pages.
/// Any other https link opens in the system browser instead.
fn own_page(url: &tauri::Url) -> bool {
    let own = url.scheme() == "tauri"
        || url.host_str() == Some("tauri.localhost")
        || (cfg!(debug_assertions) && url.host_str() == Some("127.0.0.1"));
    if !own {
        if let Some(link) = external_link(url.as_str()) {
            let _ = open_in_browser(&link);
        }
    }
    own
}
/// The window grey of each system in light and dark, as in console.css
/// ("Desktop app: native look").
fn window_grey(dark: bool) -> tauri::window::Color {
    let (light, night) = if cfg!(target_os = "macos") {
        (0xec, 0x1e)
    } else if cfg!(windows) {
        (0xf3, 0x20)
    } else {
        (0xfa, 0x24)
    };
    let grey = if dark { night } else { light };
    tauri::window::Color(grey, grey, grey, 255)
}
/// Paint a window in the system's grey for its current appearance, so
/// nothing white shows behind the page while it loads or resizes.
fn paint_window(window: &tauri::WebviewWindow) {
    let dark = matches!(window.theme(), Ok(tauri::Theme::Dark));
    let _ = window.set_background_color(Some(window_grey(dark)));
}
/// Windows start hidden, in the system's grey, and are shown by their page
/// once it is mounted in the system's appearance (`revealWindow` in
/// src/desktop/native-shell.ts). Showing them when the page had merely
/// loaded let a white frame through, before the stylesheet knew the
/// appearance. Each window only shows itself.
#[tauri::command]
fn window_ready(window: WebviewWindow) {
    let _ = window.show();
}
/// If a page never reports that it painted, show its window anyway.
fn show_later(window: tauri::WebviewWindow) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(4));
        let _ = window.show();
    });
}
/// The About window, opened from the macOS app menu, laid out like the
/// system's own: the app icon, name, version, release date and copyright. It
/// runs no native commands.
fn open_about(app: &tauri::AppHandle) -> tauri::Result<()> {
    if let Some(window) = app.get_webview_window("about") {
        window.show()?;
        return window.set_focus();
    }
    let language = LANGUAGE
        .lock()
        .map(|language| language.clone())
        .unwrap_or_default();
    let page = format!(
        "index.html?about&version={}&released={}",
        app.package_info().version,
        env!("ENIGM_RELEASE_DATE")
    );
    let builder =
        tauri::WebviewWindowBuilder::new(app, "about", tauri::WebviewUrl::App(page.into()))
            .title(menu::about_title(&language))
            // macOS adds the transparent title bar (28 px) to the content.
            .inner_size(
                350.0,
                if cfg!(target_os = "macos") {
                    318.0
                } else {
                    290.0
                },
            )
            .resizable(false)
            .maximizable(false)
            .minimizable(false)
            .center()
            .visible(false)
            .incognito(true)
            .on_navigation(own_page)
            .on_new_window(|url, _| {
                if let Some(link) = external_link(url.as_str()) {
                    let _ = open_in_browser(&link);
                }
                tauri::webview::NewWindowResponse::Deny
            });
    // macOS: the content runs under a transparent title bar, as in the
    // system's own apps, instead of a separate bar of a slightly different
    // grey.
    #[cfg(target_os = "macos")]
    let builder = builder
        .title_bar_style(tauri::TitleBarStyle::Overlay)
        .hidden_title(true);
    let window = builder.build()?;
    paint_window(&window);
    show_later(window);
    Ok(())
}
const BUILTIN_BUNDLE: &[u8] = include_bytes!("../resources/intelligence/bundle-v3.json");
/// Every key a signed indicator release may use, 32 bytes each: the current one
/// and, during a key change, the next.
const TRUSTED_KEYS: &[u8] = include_bytes!("../resources/intelligence/trusted-keys.bin");
const MIN_RULE_VERSION: u64 = 2026112301;
const ENGINE_MANIFEST: &[u8] = include_bytes!("../resources/engines/manifest.json");
#[derive(Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    phase: String,
    artifacts: u64,
    /// Checks the analysis has completed so far.
    checks: u64,
    /// Network connections analysed (iPhone traffic flows, Android sockets).
    connections: u64,
    /// Progress of the analysis step under way, when it can be measured:
    /// files compared with the indicators, then MVT modules run. Both are
    /// zero while the step cannot tell how far it is.
    step_done: u64,
    step_total: u64,
    error: Option<String>,
    report: Option<Report>,
    /// Real device acquisition progress (phone-reported percentage, counters).
    acquisition: Option<acquire::Progress>,
    /// Allowlisted diagnostic for an unexplained failure (fixed code or
    /// exception class names only; never messages, paths or device data).
    diagnostic: Option<String>,
}
#[derive(Default)]
struct Selection {
    evidence: Option<PathBuf>,
    rules: Option<Vec<u8>>,
    usb: Option<Arc<adb::Session>>,
}
struct Agent {
    status: Arc<Mutex<Status>>,
    selection: Mutex<Selection>,
    running: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    /// The owner continues without the deep check (see `skip_deep_check`).
    skip_deep: Arc<AtomicBool>,
    /// A deep check prepared in advance holds the copy until Start (see
    /// `begin_copy`).
    start: Arc<AtomicU8>,
    catalog: Arc<Catalog>,
    data: PathBuf,
}
fn local(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("origin_denied".into());
    }
    let url = window.url().map_err(|_| "origin_denied")?;
    let packaged = url.scheme() == "tauri"
        || ((url.scheme() == "https" || url.scheme() == "http")
            && url.host_str() == Some("tauri.localhost"));
    let dev = cfg!(debug_assertions)
        && url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(5173);
    if !packaged && !dev {
        return Err("origin_denied".into());
    }
    Ok(())
}
fn idle(a: &Agent) -> Result<(), String> {
    if a.running.load(Ordering::SeqCst) {
        Err("scan_running".into())
    } else {
        Ok(())
    }
}
/// What a file chooser asks for.
enum Pick {
    Folder,
    Save(String, String),
}
/// A file or folder chooser from the app window, brought to the front like
/// `ask`. On Linux it is GTK's native chooser (the desktop portal when there
/// is one, GTK's own otherwise): the default backend needed a portal or
/// zenity, and without them nothing opened.
async fn pick_path(window: &WebviewWindow, pick: Pick) -> Option<std::path::PathBuf> {
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_always_on_top(true);
    let _ = window.set_focus();
    let path = chooser(window, pick).await;
    let _ = window.set_always_on_top(false);
    path
}
#[cfg(target_os = "linux")]
async fn chooser(window: &WebviewWindow, pick: Pick) -> Option<std::path::PathBuf> {
    let (tx, rx) = std::sync::mpsc::channel();
    let target = window.clone();
    let show = move |blocking: bool| {
        use gtk::prelude::*;
        let parent = target.gtk_window().ok();
        let action = match pick {
            Pick::Folder => gtk::FileChooserAction::SelectFolder,
            Pick::Save(..) => gtk::FileChooserAction::Save,
        };
        let dialog =
            gtk::FileChooserNative::new(Some("Enigm Scan"), parent.as_ref(), action, None, None);
        let filter = |name: &str, extensions: &[&str]| {
            let filter = gtk::FileFilter::new();
            filter.set_name(Some(name));
            for extension in extensions {
                filter.add_pattern(&format!("*.{extension}"));
            }
            filter
        };
        match &pick {
            Pick::Folder => {}
            Pick::Save(file, extension) => {
                dialog.add_filter(filter(&extension.to_uppercase(), &[extension.as_str()]));
                dialog.set_current_name(file);
                dialog.set_do_overwrite_confirmation(true);
            }
        }
        if blocking {
            let path = (dialog.run() == gtk::ResponseType::Accept)
                .then(|| dialog.filename())
                .flatten();
            dialog.destroy();
            let _ = tx.send(path);
            return;
        }
        // Answered through a callback so the main loop keeps serving the
        // browser while the chooser is open (see `question`).
        let sender = std::sync::Mutex::new(Some(tx));
        // A native chooser is not a window: nothing else keeps it alive while
        // it is shown, so the response handler holds a reference.
        let hold = dialog.clone();
        dialog.connect_response(move |dialog, answer| {
            let _alive = &hold;
            let path = (answer == gtk::ResponseType::Accept)
                .then(|| dialog.filename())
                .flatten();
            if let Some(tx) = sender.lock().ok().and_then(|mut slot| slot.take()) {
                let _ = tx.send(path);
            }
            dialog.destroy();
        });
        dialog.show();
    };
    if gtk::is_initialized_main_thread() {
        show(true);
        return rx.recv().ok().flatten();
    }
    window.run_on_main_thread(move || show(false)).ok()?;
    tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
}
#[cfg(not(target_os = "linux"))]
async fn chooser(_window: &WebviewWindow, pick: Pick) -> Option<std::path::PathBuf> {
    let dialog = rfd::AsyncFileDialog::new();
    let picked = match pick {
        Pick::Folder => dialog.pick_folder().await,
        Pick::Save(file, extension) => {
            dialog
                .set_file_name(file)
                .add_filter(extension.to_uppercase(), &[extension.as_str()])
                .save_file()
                .await
        }
    };
    picked.map(|handle| handle.path().to_path_buf())
}
#[tauri::command]
async fn choose_evidence(
    window: WebviewWindow,
    state: State<'_, Agent>,
) -> Result<Option<String>, String> {
    local(&window)?;
    idle(&state)?;
    let picked = pick_path(&window, Pick::Folder).await;
    idle(&state)?;
    if let Some(picked) = picked {
        let path = picked.canonicalize().map_err(|_| "evidence_unavailable")?;
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        state
            .selection
            .lock()
            .map_err(|_| "state_unavailable")?
            .evidence = Some(path);
        Ok(Some(name))
    } else {
        Ok(None)
    }
}
/// MVT's count of modules run, from the small file its entry point keeps
/// up to date; anything else there is ignored.
fn mvt_progress(workspace: &std::path::Path) -> Option<(u64, u64)> {
    let bytes =
        enigm_scan_runtime::control_file::read_bounded(workspace, "mvt-progress.json", 256).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let done = value["done"].as_u64()?;
    let total = value["total"].as_u64()?;
    (total > 0 && done <= total).then_some((done, total))
}
#[tauri::command]
async fn update_intelligence(
    window: WebviewWindow,
    state: State<'_, Agent>,
) -> Result<bool, String> {
    local(&window)?;
    idle(&state)?;
    let downloaded = tauri::async_runtime::spawn_blocking(intelligence::download)
        .await
        .map_err(|_| "rules_download_failed")?;
    idle(&state)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let floor = minimum(&state.data)?;
    let cached = intelligence::cached(&state.data);
    let mut selection = state.selection.lock().map_err(|_| "state_unavailable")?;
    let mut candidates = vec![BUILTIN_BUNDLE];
    if let Some(ref bytes) = cached {
        candidates.push(bytes);
    }
    if let Some(ref bytes) = selection.rules {
        candidates.push(bytes);
    }
    if let Ok(ref bytes) = downloaded {
        candidates.push(bytes);
    }
    let bytes = intelligence::select(candidates, TRUSTED_KEYS, now, floor)?;
    let fresh = downloaded.as_ref().is_ok_and(|remote| remote == &bytes);
    intelligence::save(&state.data, &bytes, TRUSTED_KEYS, now, floor)?;
    selection.rules = Some(bytes);
    Ok(fresh)
}
/// Highest authenticated, unexpired bundle among the embedded copy, the verified
/// local cache and the session selection. An expired embedded bundle must not
/// disable an app that already holds a newer valid update.
fn current_rules(data: &std::path::Path, selected: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let cached = intelligence::cached(data);
    let mut candidates = vec![BUILTIN_BUNDLE];
    if let Some(ref bytes) = cached {
        candidates.push(bytes);
    }
    if let Some(bytes) = selected {
        candidates.push(bytes);
    }
    intelligence::select(
        candidates,
        TRUSTED_KEYS,
        time::OffsetDateTime::now_utc().unix_timestamp(),
        minimum(data)?,
    )
}
/// Device backups can be tens of gigabytes. Many Linux distributions mount
/// `/tmp` as RAM-backed tmpfs, so use the disk-backed `/var/tmp` unless the
/// user chose a location through TMPDIR. Other systems keep their temp dir.
fn scan_workspace_root() -> PathBuf {
    #[cfg(target_os = "linux")]
    if std::env::var_os("TMPDIR").is_none() {
        let disk = PathBuf::from("/var/tmp");
        if disk.is_dir() {
            return disk;
        }
    }
    // Only the base: each session creates its own randomly named folder in it,
    // mode 0700 and locked while in use.
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    std::env::temp_dir()
}
fn minimum(data: &std::path::Path) -> Result<u64, String> {
    let path = data.join("rules-version");
    match std::fs::read_to_string(path) {
        Ok(s) => s
            .trim()
            .parse::<u64>()
            .map(|n| n.max(MIN_RULE_VERSION))
            .map_err(|_| "rules_state_invalid".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(MIN_RULE_VERSION),
        Err(_) => Err("rules_state_unavailable".into()),
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Capabilities {
    rules: usize,
    rule_version: u64,
    /// The iPhone adapter is present: backup, crash reports, the deep check.
    ios_usb: bool,
    /// ADB is present: Android discovery, polling and open connections.
    android_usb: bool,
    mvt_ios: bool,
    mvt_android: bool,
    /// What an iPhone still needs installed on this computer, if anything:
    /// "apple-devices" (Windows) or "usbmuxd" (Linux).
    apple_usb_missing: Option<&'static str>,
}
/// The engines the window asks about when it opens, checked in the
/// background as soon as the app starts (see `Catalog::available`).
/// Android's transport is asked separately (see `adb::available`).
const ENGINES: [&str; 3] = ["ios-usb", "mvt-ios", "mvt-android"];
#[tauri::command]
async fn capabilities(
    window: WebviewWindow,
    state: State<'_, Agent>,
) -> Result<Capabilities, String> {
    local(&window)?;
    let bytes = {
        let selection = state.selection.lock().map_err(|_| "state_unavailable")?;
        current_rules(&state.data, selection.rules.as_deref())?
    };
    let minimum = minimum(&state.data)?;
    let catalog = state.catalog.clone();
    // Reading the engines' files takes a moment on a cold disk: never on the
    // window's own thread, so the window always answers.
    tauri::async_runtime::spawn_blocking(move || {
        let rules = VerifiedRules::verify(
            &bytes,
            TRUSTED_KEYS,
            time::OffsetDateTime::now_utc().unix_timestamp(),
            minimum,
        )?;
        let [ios_usb, mvt_ios, mvt_android] = ENGINES.map(|id| catalog.available(id));
        let android_usb = adb::available(&catalog);
        Ok(Capabilities {
            rules: rules.len(),
            rule_version: rules.version(),
            ios_usb,
            android_usb,
            mvt_ios,
            mvt_android,
            apple_usb_missing: acquire::apple_usb_missing(),
        })
    })
    .await
    .map_err(|_| "state_unavailable")?
}
#[tauri::command]
async fn list_devices(
    window: WebviewWindow,
    state: State<'_, Agent>,
    device: String,
    consent: bool,
) -> Result<Vec<acquire::Device>, String> {
    local(&window)?;
    idle(&state)?;
    // The owner confirms the phone is theirs, or that they have its owner's
    // permission, with the checkbox before searching.
    if !consent {
        return Err("consent_required".into());
    }
    let catalog = state.catalog.clone();
    let existing = state
        .selection
        .lock()
        .map_err(|_| "state_unavailable")?
        .usb
        .clone();
    let (devices, session) = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
        let work = tempfile::tempdir().map_err(|_| "workspace_failed")?;
        if !["auto", "android", "ios"].contains(&device.as_str()) {
            return Err("invalid_device".into());
        }
        let android = (device == "android" || device == "auto") && adb::available(&catalog);
        let ios = (device == "ios" || device == "auto") && catalog.available("ios-usb");
        // Without Apple's USB service no iPhone can be seen: say so at once
        // when an iPhone was asked for, and never wait for it otherwise.
        let apple_missing = ios && acquire::apple_usb_missing().is_some();
        if apple_missing && device == "ios" {
            return Err("ios_transport_unavailable".into());
        }
        let ios = ios && !apple_missing;
        let mut fresh = false;
        let session = if android {
            Some(match existing.filter(|session| session.alive()) {
                Some(session) => session,
                None => {
                    fresh = true;
                    Arc::new(adb::Session::start(&catalog)?)
                }
            })
        } else {
            None
        };
        let mut devices = Vec::new();
        if android {
            // A new ADB server needs a moment for its first USB scan, and a
            // phone that shows "Allow USB debugging?" stays unauthorized until
            // the person accepts it. Wait briefly for the first, and longer
            // for the second, so one search is enough.
            let start = std::time::Instant::now();
            let scan = std::time::Duration::from_secs(if fresh { 3 } else { 0 });
            let approval = std::time::Duration::from_secs(25);
            loop {
                let found = acquire::devices(
                    &catalog,
                    "android",
                    work.path(),
                    &AtomicBool::new(false),
                    session.as_deref(),
                )?;
                let ready = found.iter().any(|d| d.authorized);
                // Waiting only helps a phone that is asking for approval.
                let pending = !ready && found.iter().any(|d| d.issue.is_none());
                let elapsed = start.elapsed();
                if ready || (!pending && elapsed >= scan) || (pending && elapsed >= approval) {
                    if !ready
                        && !found.is_empty()
                        && found
                            .iter()
                            .all(|d| d.issue.as_deref() == Some("usb_permission"))
                    {
                        return Err("android_usb_permission".into());
                    }
                    if !ready
                        && !found.is_empty()
                        && found
                            .iter()
                            .all(|d| d.issue.as_deref() == Some("usb_not_exclusive"))
                    {
                        return Err("android_usb_not_exclusive".into());
                    }
                    devices.extend(found);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
        }
        if ios {
            // In an automatic search, an iPhone transport that cannot start
            // (no Apple driver, no usbmuxd) must not hide an Android phone that
            // was found. Report its error only when nothing was found at all.
            match acquire::devices(
                &catalog,
                "ios",
                work.path(),
                &AtomicBool::new(false),
                session.as_deref(),
            ) {
                Ok(found) => devices.extend(found),
                // With nothing found, a missing Apple USB service says nothing
                // about an Android phone that still needs USB debugging: on
                // Linux usbmuxd only runs while an Apple device is plugged in.
                // Report "no phone yet" instead, whose guidance covers both.
                Err(error)
                    if device == "auto"
                        && devices.is_empty()
                        && error == "ios_transport_unavailable" => {}
                Err(error) if device == "ios" || devices.is_empty() => return Err(error),
                Err(_) => {}
            }
        }
        // No phone at all while another ADB server runs: it holds the
        // Android, so say so instead of "not found".
        if android && devices.is_empty() && adb::another_server_running() {
            return Err("android_adb_busy".into());
        }
        Ok((devices, session))
    })
    .await
    .map_err(|_| "engine_failed")??;
    idle(&state)?;
    state.selection.lock().map_err(|_| "state_unavailable")?.usb = session;
    Ok(devices)
}
/// Android phones seen by the ADB server of the current session, without a new
/// consent question: the owner already authorized this search, and only that
/// session's server is asked. Lets the web wait for "Allow USB debugging"
/// without the person searching again. Never starts the iPhone adapter.
#[tauri::command]
async fn refresh_devices(
    window: WebviewWindow,
    state: State<'_, Agent>,
) -> Result<Vec<acquire::Device>, String> {
    local(&window)?;
    idle(&state)?;
    let catalog = state.catalog.clone();
    let session = state
        .selection
        .lock()
        .map_err(|_| "state_unavailable")?
        .usb
        .clone()
        .filter(|session| session.alive())
        .ok_or("adb_session_expired")?;
    tauri::async_runtime::spawn_blocking(move || {
        let work = tempfile::tempdir().map_err(|_| "workspace_failed")?;
        acquire::devices(
            &catalog,
            "android",
            work.path(),
            &AtomicBool::new(false),
            Some(&session),
        )
    })
    .await
    .map_err(|_| "engine_failed")?
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScanRequest {
    device: String,
    consent: bool,
    pcap_consent: bool,
    usb_id: Option<String>,
    backup_password: Option<String>,
    /// iPhone: hold the copy until the owner starts the deep check.
    #[serde(default)]
    deep_check: bool,
    /// iPhone paired while searching: after Trust, wait for `begin_copy`
    /// (and, if chosen meanwhile, the deep check) before copying.
    #[serde(default)]
    hold: bool,
}
#[tauri::command]
fn start_scan(
    window: WebviewWindow,
    state: State<'_, Agent>,
    request: ScanRequest,
) -> Result<(), String> {
    local(&window)?;
    idle(&state)?;
    if !["ios", "android"].contains(&request.device.as_str()) {
        return Err("invalid_device".into());
    }
    if request.backup_password.as_ref().is_some_and(|password| {
        request.device != "ios" || password.is_empty() || password.len() > 4096
    }) {
        return Err("backup_password_invalid".into());
    }
    if !request.consent {
        return Err("consent_required".into());
    }
    let mut selection = state.selection.lock().map_err(|_| "state_unavailable")?;
    let evidence = selection.evidence.clone();
    if request.usb_id.is_none() && evidence.is_none() {
        return Err("evidence_required".into());
    }
    if request.device == "android"
        && request.usb_id.is_some()
        && !selection
            .usb
            .as_ref()
            .is_some_and(|session| session.alive())
    {
        return Err("adb_session_required".into());
    }
    // iPhone: observe the phone's traffic for a fixed window. Android: read
    // the phone's open connections (no traffic). Both only when asked.
    let capture_network = request.pcap_consent && request.usb_id.is_some();
    let rules_bytes = current_rules(&state.data, selection.rules.as_deref())?;
    let rules = VerifiedRules::verify(
        &rules_bytes,
        TRUSTED_KEYS,
        time::OffsetDateTime::now_utc().unix_timestamp(),
        minimum(&state.data)?,
    )?;
    // Persist the authenticated highest version before use; missing state never permits versions below the compiled floor.
    std::fs::write(
        state.data.join("rules-version.tmp"),
        rules.version().to_string(),
    )
    .map_err(|_| "rules_state_unavailable")?;
    #[cfg(windows)]
    if state.data.join("rules-version").exists() {
        std::fs::remove_file(state.data.join("rules-version"))
            .map_err(|_| "rules_state_unavailable")?;
    }
    std::fs::rename(
        state.data.join("rules-version.tmp"),
        state.data.join("rules-version"),
    )
    .map_err(|_| "rules_state_unavailable")?;
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("scan_running".into());
    }
    state.cancel.store(false, Ordering::SeqCst);
    state.skip_deep.store(false, Ordering::SeqCst);
    state.start.store(acquire::START_HOLD, Ordering::SeqCst);
    *state.status.lock().map_err(|_| "state_unavailable")? = Status {
        phase: "acquiring".into(),
        ..Default::default()
    };
    selection.rules = Some(rules_bytes);
    let usb = selection.usb.take();
    drop(selection);
    let status = state.status.clone();
    let running = state.running.clone();
    let cancel = state.cancel.clone();
    let skip_deep = state.skip_deep.clone();
    let deep_check = request.deep_check && request.device == "ios";
    let held = request.hold && request.device == "ios" && request.usb_id.is_some();
    let start = state.start.clone();
    let catalog = state.catalog.clone();
    // The report covers the whole process, from the moment the person starts
    // it (connection, passcode, copy and analysis), not only the analysis.
    let started_at = enigm_scan_core::model::timestamp();
    std::thread::spawn(move || {
        // Held for the whole scan on this thread; dropping it (success,
        // failure or cancellation) lets the computer sleep again.
        let _awake = awake::KeepAwake::start();
        let run = || -> Result<Report, String> {
            let work =
                enigm_scan_runtime::session::private_dir("enigm-scan-", &scan_workspace_root())
                    .map_err(|_| "workspace_failed")?;
            // Marks the workspace as in use, so the next start removes it if
            // this process is killed before it can (see `remove_leftovers`).
            let lock =
                enigm_scan_runtime::session::hold(work.path()).map_err(|_| "workspace_failed")?;
            // Out of the computer's backups and search indexes before the
            // phone's data arrives.
            enigm_scan_runtime::session::keep_private(work.path());
            // Confined engines may use it (a Windows container is granted it
            // now, so every file the scan adds inherits the grant).
            enigm_scan_runtime::confine::prepare_workspace(work.path());
            let acquired = request.usb_id.is_some();
            let target = if let Some(id) = request.usb_id {
                acquire::acquire(
                    &catalog,
                    &request.device,
                    &id,
                    work.path(),
                    &cancel,
                    usb.as_deref(),
                    &acquire::Options {
                        password_supplied: request.backup_password.is_some(),
                        capture_network,
                        deep_check,
                        skip_deep_check: Some(&skip_deep),
                        start: held.then_some(start.as_ref()),
                    },
                    &|progress| {
                        if let Ok(mut s) = status.lock() {
                            s.phase = progress.phase.clone();
                            s.acquisition = Some(progress.clone());
                        }
                    },
                    &|code| {
                        if let Ok(mut s) = status.lock() {
                            s.diagnostic = Some(code.to_string());
                        }
                    },
                )?
            } else {
                evidence.ok_or("evidence_required")?
            };
            // Paired while searching, network observation was chosen at Start.
            let capture_network = if held {
                start.load(Ordering::SeqCst) == acquire::START_COPY_WITH_NETWORK
            } else {
                capture_network
            };
            let usb_cleanup = usb
                .as_ref()
                .map(|session| session.shutdown())
                .unwrap_or(true);
            drop(usb);
            let root = if target.is_dir() {
                target.as_path()
            } else {
                target.parent().ok_or("evidence_unavailable")?
            };
            // USB acquisitions already live in the private workspace: sanitize
            // them in place. User-selected folders are copied so external
            // parsers never receive the original files.
            let (mut snapshot, copied) = if acquired {
                let checked = enigm_scan_core::evidence::sanitize_in_place(root, &cancel)?;
                (root.to_path_buf(), checked)
            } else {
                let path = work.path().join("evidence-snapshot");
                let copied = enigm_scan_core::evidence::snapshot(root, &path, &cancel)?;
                (path, copied)
            };
            // Read now: an acquired encrypted copy is deleted once opened.
            let target_is_dir = target.is_dir();
            let decrypted = request.backup_password.is_some();
            if let Some(password) = request.backup_password {
                if let Ok(mut s) = status.lock() {
                    s.phase = "decrypting".into();
                }
                let output = work.path().join("decrypted-backup");
                decrypt_ios_backup(
                    &catalog,
                    &snapshot,
                    &output,
                    work.path(),
                    &cancel,
                    &password,
                )?;
                drop(password);
                let checked = enigm_scan_core::evidence::sanitize_in_place(&output, &cancel)?;
                if checked.skipped != 0 {
                    return Err("backup_decryption_incomplete".into());
                }
                // The encrypted copy is no longer needed once opened; a
                // backup the person chose is theirs and is never touched.
                if acquired && snapshot != work.path() && snapshot.starts_with(work.path()) {
                    let _ = std::fs::remove_dir_all(&snapshot);
                }
                snapshot = output;
            }
            if let Ok(mut s) = status.lock() {
                s.phase = "analyzing".into();
            }
            let parser_target = if target_is_dir {
                snapshot.clone()
            } else {
                snapshot.join(target.file_name().ok_or("evidence_path_invalid")?)
            };
            let mut report = enigm_scan_core::scan::scan_directory(
                &snapshot,
                &request.device,
                &rules,
                &cancel,
                |n, total| {
                    if let Ok(mut s) = status.lock() {
                        s.artifacts = n;
                        s.step_done = n;
                        s.step_total = total;
                    }
                },
            )?;
            report.started_at = started_at;
            // The checks done so far, shown while the analysis runs: it grows
            // after each stage instead of staying at the first one.
            let publish = |checks: usize| {
                if let Ok(mut s) = status.lock() {
                    s.checks = checks as u64;
                }
            };
            if let Ok(mut s) = status.lock() {
                s.phase = "forensics".into();
                s.step_done = 0;
                s.step_total = 0;
            }
            publish(report.checks.len());
            let (isolated, isolation) = enigm_scan_runtime::confine::check();
            report.check("engine_isolation", isolated, isolation);
            let complete = copied.skipped == 0 && !copied.truncated;
            report.check("evidence_snapshot", if complete { "completed" } else { "skipped" },
                &if acquired {
                    format!("{} acquired files checked in place inside the private temporary workspace; {} links or special entries removed before parsing. No additional copy was made.", copied.files, copied.skipped)
                } else {
                    format!("{} authorized files copied to a private parser workspace; {} entries omitted{}. Original files were not passed to external parsers. Streaming copy checks available disk space and preserves a free-space reserve; safety limits: 10000000 entries, depth 40, 24 hours.", copied.files, copied.skipped, if copied.truncated { "; copy stopped at a safety limit" } else { "" })
                });
            if copied.truncated {
                report.limitations.push("The evidence copy stopped at a safety limit. Only the copied subset was analyzed; remaining files were not examined.".into());
            }
            if let Ok(bytes) = enigm_scan_runtime::control_file::read_bounded(
                work.path(),
                "acquisition-summary.json",
                4096,
            ) {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if value["policy"] == "personal-library-media-v1" {
                        let excluded = value["excludedMediaFiles"].as_u64().unwrap_or(0);
                        report.check("media_selection", "completed", &format!("{} personal photo/video payloads omitted from storage. Original backup manifest, library databases, message attachments and unknown paths retained. Apple may still transfer omitted payloads over USB.", excluded));
                        report.limitations.push("Personal photo/video payloads in recognized library paths were intentionally not stored or content-scanned. Library metadata and potentially relevant message/app attachments were retained. This selective acquisition is not a complete device backup.".into());
                    }
                }
            }
            if decrypted {
                report.check("backup_decryption", "completed", "The selected backup was unlocked locally with the supplied password. Only available copied artifacts were decrypted; absent backup files cannot be recovered. Decrypted data is confined to the temporary session.");
            }
            if let Ok(bytes) = enigm_scan_runtime::control_file::read_bounded(
                work.path(),
                acquire::ANDROID_INVENTORY,
                acquire::ANDROID_INVENTORY_BYTES,
            ) {
                if let Ok(inventory) =
                    serde_json::from_slice::<enigm_scan_core::android::Inventory>(&bytes)
                {
                    enigm_scan_core::android::analyze(&inventory, &rules, &mut report);
                }
            }
            publish(report.checks.len());
            // iPhone process traces: crash reports and the shutdown log.
            if request.device == "ios" {
                enigm_scan_core::ios_diagnostics::analyze(
                    &work.path().join(acquire::IOS_DIAGNOSTICS),
                    &rules,
                    &mut report,
                    &cancel,
                );
                publish(report.checks.len());
            }
            // An Android bugreport is one zip holding the phone's dumps: the
            // files inside it are the files reviewed.
            if request.device == "android" && parser_target.is_file() {
                enigm_scan_core::bugreport::analyze(&parser_target, &rules, &mut report, &cancel);
                publish(report.checks.len());
            }
            // MVT writes how many of its modules it has run; read while it
            // works, so the app can say how long the analysis has left.
            let mvt_done = AtomicBool::new(false);
            let mvt = std::thread::scope(|scope| {
                scope.spawn(|| {
                    while !mvt_done.load(Ordering::SeqCst) {
                        if let Some((done, total)) = mvt_progress(work.path()) {
                            if let Ok(mut s) = status.lock() {
                                s.step_done = done;
                                s.step_total = total;
                            }
                        }
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                });
                let result = analyze_mvt(
                    &catalog,
                    &request.device,
                    &parser_target,
                    work.path(),
                    &rules,
                    &cancel,
                    &mut report,
                );
                mvt_done.store(true, Ordering::SeqCst);
                result
            });
            if let Ok(mut s) = status.lock() {
                s.step_done = 0;
                s.step_total = 0;
            }
            match mvt {
                Ok(()) => {}
                Err(e) if e == "cancelled" => return Err(e),
                Err(e) => report.check(
                    "mvt_artifact_analysis",
                    if e == "engine_not_installed" {
                        "unsupported"
                    } else {
                        "failed"
                    },
                    &e,
                ),
            }
            publish(report.checks.len());
            // The copy of the phone has been read by every analysis: it is
            // deleted now rather than at the end. Only the network capture,
            // still to be analysed, stays a little longer.
            enigm_scan_runtime::session::discard(
                work.path(),
                &["device-network.pcap", "network-status.json"],
            );
            if capture_network && request.device == "ios" {
                if let Ok(mut s) = status.lock() {
                    s.phase = "network".into();
                    s.checks = report.checks.len() as u64;
                }
                // Missing or interrupted observation metadata must never imply full coverage.
                let observation = enigm_scan_runtime::control_file::read_bounded(
                    work.path(),
                    "network-status.json",
                    4096,
                )
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
                let duration = observation
                    .as_ref()
                    .and_then(|value| value["durationSeconds"].as_f64())
                    .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
                    .unwrap_or(0.0);
                let reason = observation
                    .as_ref()
                    .and_then(|value| value["reason"].as_str())
                    .unwrap_or("");
                // At least 120 seconds, and longer while the copy ran; the
                // capture may have reached its size limit after that.
                let complete = observation
                    .as_ref()
                    .is_some_and(|value| value["status"] == "completed")
                    && ["duration_reached", "size_limit"].contains(&reason)
                    && duration >= 120.0;
                // Not one packet in a whole observation: the phone was offline,
                // which the observation must not hide behind "completed".
                let silent = complete
                    && observation
                        .as_ref()
                        .is_some_and(|value| value["packets"].as_u64() == Some(0));
                let detail = if silent {
                    format!("Observed for {duration:.0} seconds without a single packet: the phone was probably not connected to Wi-Fi or mobile data.")
                } else if complete {
                    format!("Observed for {duration:.0} seconds (at least 120, longer while the copy ran). Observation completed; a threat that stays quiet meanwhile may not show up.")
                } else {
                    let why = match reason {
                        "stream_ended" => "the phone ended the capture and it could not be resumed",
                        "not_started" => "the capture could not start",
                        "interrupted" => "the capture was interrupted",
                        "size_limit" => "the capture reached its size limit",
                        _ => "its length could not be verified",
                    };
                    format!("Observed for {duration:.0} of at least 120 seconds: {why}.")
                };
                // A silent observation checked nothing: it counts as a gap in
                // coverage, so the report says its coverage is partial.
                report.check(
                    "network_observation",
                    if complete && !silent {
                        "completed"
                    } else {
                        "failed"
                    },
                    &detail,
                );
                if silent {
                    report.limitations.push("The phone sent and received nothing while its network was observed, so the network check could not show a threat. Connect the phone to Wi-Fi or mobile data and scan again to include it.".into());
                }
                if !complete {
                    report.limitations.push("Network coverage is partial: the observation did not reach 120 seconds or could not be verified. The captured traffic is analyzed without implying a complete observation.".into());
                }
                let capture = work.path().join("device-network.pcap");
                let result = (|| {
                    let mut bytes = Vec::new();
                    std::fs::File::open(capture)
                        .map_err(|_| "network_capture_unavailable".to_string())?
                        // The adapter's capture limit (CAPTURE_LIMIT_BYTES).
                        .take(256 * 1024 * 1024 + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|_| "network_capture_unavailable".to_string())?;
                    let mut candidate = report.clone();
                    enigm_scan_core::network::analyze_usb_capture(
                        &bytes,
                        &rules,
                        &mut candidate,
                        &cancel,
                    )?;
                    Ok::<_, String>(candidate)
                })();
                // The capture has been read: deleted before the report is made.
                enigm_scan_runtime::session::discard(work.path(), &[]);
                match result {
                    Ok(candidate) => report = candidate,
                    Err(e) if e == "cancelled" => return Err(e),
                    // The network was observed and nothing of the phone was
                    // seen: the check that was asked for has no result.
                    Err(e) if e == "pcap_device_not_observed" => report.check(
                        "network_pcap",
                        "failed",
                        "No traffic to or from the phone was captured, so there was nothing to compare with known spyware servers.",
                    ),
                    Err(e) => report.check("network_pcap", "failed", &e),
                }
            } else if request.device == "ios" {
                // Network capture exists only for iPhone; Android reads its open
                // connections in android_network_snapshot instead.
                report.check(
                    "network_pcap",
                    "skipped",
                    "Network observation was not requested or is unavailable.",
                );
            }
            if cancel.load(Ordering::SeqCst) {
                return Err("cancelled".into());
            }
            if let Ok(mut s) = status.lock() {
                s.phase = "finalizing".into();
                s.checks = report.checks.len() as u64;
                s.connections = report.network_connections;
            }
            drop(lock); // Windows cannot remove a folder with an open file.
            report.cleanup = if work.close().is_ok() && usb_cleanup {
                "completed"
            } else {
                "partial"
            }
            .into();
            report.limitations.push("Cleanup refers only to the temporary workspace. User-selected source evidence and downloaded reports are retained; deletion is not guaranteed secure erasure.".into());
            // One finding for each thing seen, before any refers to another.
            report.join_repeats();
            // Correlation pairs forensic events with captured traffic: only
            // meaningful when the phone's network was observed.
            if report.checks.iter().any(|c| c.id == "network_observation") {
                enigm_scan_core::correlate::corroborate(&mut report);
            }
            // The iPhone's own signs in the order of a zero-click attack.
            enigm_scan_core::sequence::link(&mut report);
            // The MITRE ATT&CK techniques of Scan's own findings.
            enigm_scan_core::attack::annotate(&mut report);
            report.finish();
            Ok(report)
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
            .unwrap_or_else(|_| Err("engine_failed".into()));
        if let Ok(mut s) = status.lock() {
            match result {
                Ok(report) => {
                    s.phase = "completed".into();
                    s.report = Some(report)
                }
                Err(e) => {
                    s.phase = if e == "cancelled" {
                        "cancelled"
                    } else {
                        "failed"
                    }
                    .into();
                    s.error = Some(e)
                }
            }
        }
        running.store(false, Ordering::SeqCst);
    });
    Ok(())
}
#[tauri::command]
fn scan_status(window: WebviewWindow, state: State<'_, Agent>) -> Result<Status, String> {
    local(&window)?;
    Ok(state
        .status
        .lock()
        .map_err(|_| "state_unavailable")?
        .clone())
}
#[tauri::command]
fn cancel_scan(window: WebviewWindow, state: State<'_, Agent>) -> Result<(), String> {
    local(&window)?;
    state.cancel.store(true, Ordering::SeqCst);
    state
        .selection
        .lock()
        .map_err(|_| "state_unavailable")?
        .usb
        .take();
    Ok(())
}
/// Start the copy of an iPhone paired while searching, with or without
/// observing its network.
#[tauri::command]
fn begin_copy(
    window: WebviewWindow,
    state: State<'_, Agent>,
    capture_network: bool,
) -> Result<(), String> {
    local(&window)?;
    if !state.running.load(Ordering::SeqCst) {
        return Err("scan_not_running".into());
    }
    state.start.store(
        if capture_network {
            acquire::START_COPY_WITH_NETWORK
        } else {
            acquire::START_COPY
        },
        Ordering::SeqCst,
    );
    Ok(())
}
/// The owner ticks or unticks the deep check on the ready step, before Start.
#[tauri::command]
fn prepare_deep_check(
    window: WebviewWindow,
    state: State<'_, Agent>,
    enabled: bool,
) -> Result<(), String> {
    local(&window)?;
    if !state.running.load(Ordering::SeqCst) {
        return Err("scan_not_running".into());
    }
    let (from, to) = if enabled {
        (acquire::START_HOLD, acquire::START_DEEP)
    } else {
        (acquire::START_DEEP, acquire::START_HOLD)
    };
    // Once Start was pressed the choice is final.
    let _ = state
        .start
        .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst);
    Ok(())
}
/// The owner continues the iPhone copy without the deep check.
#[tauri::command]
fn skip_deep_check(window: WebviewWindow, state: State<'_, Agent>) -> Result<(), String> {
    local(&window)?;
    state.skip_deep.store(true, Ordering::SeqCst);
    Ok(())
}
#[tauri::command]
async fn finish_scan(window: WebviewWindow, state: State<'_, Agent>) -> Result<(), String> {
    local(&window)?;
    idle(&state)?;
    *state.status.lock().map_err(|_| "state_unavailable")? = Status::default();
    *state.selection.lock().map_err(|_| "state_unavailable")? = Selection::default();
    Ok(())
}
#[tauri::command]
async fn save_export(
    window: WebviewWindow,
    state: State<'_, Agent>,
    format: String,
    bytes: Vec<u8>,
    name: Option<String>,
) -> Result<bool, String> {
    local(&window)?;
    idle(&state)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("export_too_large".into());
    }
    // The report is saved as a PDF only.
    if format != "pdf" || !bytes.starts_with(b"%PDF-") {
        return Err("export_invalid".into());
    }
    let picked = pick_path(
        &window,
        Pick::Save(export_name(name.as_deref(), &format), format.clone()),
    )
    .await;
    if let Some(picked) = picked {
        tauri::async_runtime::spawn_blocking(move || write_export(&picked, &format, &bytes))
            .await
            .map_err(|_| "export_failed")?
            .map_err(|_| "export_failed")?;
        Ok(true)
    } else {
        Ok(false)
    }
}
/// Saves a report under the chosen name. The dialog asked about replacing the
/// file of that exact name. A name completed here with the extension was never
/// shown, so its file is only ever created: one that exists, or appears
/// meanwhile, is left as it is and the next name is tried.
fn write_export(picked: &Path, format: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    if picked
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(format))
    {
        std::fs::write(picked, bytes)?;
        return Ok(picked.to_path_buf());
    }
    let named = |suffix: &str| {
        let mut name = picked.file_name().unwrap_or_default().to_os_string();
        name.push(format!("{suffix}.{format}"));
        picked.with_file_name(name)
    };
    for path in std::iter::once(named("")).chain((2..1000).map(|n| named(&format!("-{n}")))) {
        match create_file(&path, bytes) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
            Ok(()) => return Ok(path),
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}
/// Writes a file that did not exist, or nothing.
fn create_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let written = std::io::Write::write_all(&mut file, bytes);
    drop(file);
    if written.is_err() {
        // Half a report, in a file made here: the disk was full.
        let _ = std::fs::remove_file(path);
    }
    written
}
/// The proposed file name: the page's dated name when it has the expected
/// shape (enigm-scan-report-YYYYMMDDHHMM.pdf), the plain one otherwise.
fn export_name(name: Option<&str>, format: &str) -> String {
    name.filter(|name| {
        name.strip_prefix("enigm-scan-report-")
            .and_then(|rest| rest.strip_suffix(&format!(".{format}")))
            .is_some_and(|stamp| stamp.len() == 12 && stamp.bytes().all(|b| b.is_ascii_digit()))
    })
    .map(str::to_string)
    .unwrap_or_else(|| format!("enigm-scan-report.{format}"))
}
const APPLE_DEVICES_PATH: &str = "/detail/9np83lwlpz9k";
/// An address the system browser may open: https on Enigm's own sites, this
/// app's repository or Apple Devices' page in the Microsoft Store, with no credentials or port and a bounded length.
/// Anything else (other sites, files, scripts, the app's own pages) is not
/// opened, whatever the page asks.
fn external_link(url: &str) -> Option<tauri::Url> {
    let parsed = tauri::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let enigm = host == "enigm.io" || host.ends_with(".enigm.io");
    let repository = host == "github.com"
        && (parsed.path() == "/enigm-llc/enigm-scan"
            || parsed.path().starts_with("/enigm-llc/enigm-scan/"));
    // Apple Devices in the Microsoft Store, which an iPhone needs on Windows.
    let apple_devices = host == "apps.microsoft.com" && parsed.path() == APPLE_DEVICES_PATH;
    (url.len() <= 2048
        && parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && (enigm || repository || apple_devices))
        .then_some(parsed)
}
/// Opens a link in the system browser. Links never open inside the app
/// window, which only shows the app itself.
fn open_in_browser(url: &tauri::Url) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("/usr/bin/open")
        .arg(url.as_str())
        .status();
    #[cfg(target_os = "windows")]
    let result = std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url.as_str()])
        .status();
    #[cfg(target_os = "linux")]
    let result = std::process::Command::new("xdg-open")
        .arg(url.as_str())
        .status();
    match result {
        Ok(status) if status.success() => Ok(()),
        _ => Err("browser_unavailable".into()),
    }
}
/// The version published on the website, when it is newer than this one.
/// The app only points to the download page; it never updates itself.
#[tauri::command]
async fn check_for_update(window: WebviewWindow) -> Result<Option<String>, String> {
    local(&window)?;
    let current = window.app_handle().package_info().version.to_string();
    tauri::async_runtime::spawn_blocking(move || updates::check(&current))
        .await
        .map_err(|_| "update_check_failed".to_string())
}
#[tauri::command]
async fn open_link(window: WebviewWindow, url: String) -> Result<(), String> {
    local(&window)?;
    let link = external_link(&url).ok_or("link_denied")?;
    tauri::async_runtime::spawn_blocking(move || open_in_browser(&link))
        .await
        .map_err(|_| "browser_unavailable".to_string())?
}
#[tauri::command]
fn close_application(window: WebviewWindow, state: State<'_, Agent>) -> Result<(), String> {
    local(&window)?;
    // From the closing screen: a running scan stops and deletes its copy of
    // the phone before the app quits; everything else is cleared on the exit
    // event. The wait runs off the main thread, so the window stays drawn.
    // Deleting the copy of a very full phone takes minutes: the app then
    // goes out of sight and ends when nothing of the phone is left.
    QUITTING.store(true, Ordering::SeqCst);
    state.cancel.store(true, Ordering::SeqCst);
    let running = state.running.clone();
    let app = window.app_handle().clone();
    std::thread::spawn(move || {
        if !wait_for_scan(&running, SCAN_STOP_LIMIT) {
            for (_, window) in app.webview_windows() {
                let _ = window.hide();
            }
            wait_for_scan(&running, DELETION_LIMIT);
        }
        app.exit(0);
    });
    Ok(())
}
/// The window's usual size and the smallest one at which every screen still
/// shows everything (checked on each step, for iPhone and Android).
const WINDOW_SIZE: (f64, f64) = (1120.0, 700.0);
const WINDOW_MIN: (f64, f64) = (1100.0, 600.0);
/// The window size for a screen whose free area (without the taskbar, dock
/// or menu bar) is `area`, with `frame` taken by the title bar and borders,
/// all in logical pixels: the usual size when it fits, otherwise as large as
/// fits, never below the minimum.
fn window_size(area: (f64, f64), frame: (f64, f64)) -> (f64, f64) {
    let fit = |free: f64, usual: f64, least: f64| free.min(usual).max(least);
    (
        fit(area.0 - frame.0, WINDOW_SIZE.0, WINDOW_MIN.0),
        fit(area.1 - frame.1, WINDOW_SIZE.1, WINDOW_MIN.1),
    )
}
/// Small screens: a laptop at 1920 x 1080 and 150 % shows 1280 x 720, of
/// which the taskbar takes part, too little for the usual 1120 x 700 window
/// and its title bar. There the window opens as large as fits, centred.
fn fit_to_screen(window: &WebviewWindow) {
    let Ok(Some(monitor)) = window.current_monitor() else {
        return;
    };
    let scale = monitor.scale_factor();
    let area = monitor.work_area().size.to_logical::<f64>(scale);
    let (Ok(outer), Ok(inner)) = (window.outer_size(), window.inner_size()) else {
        return;
    };
    let frame = (
        f64::from(outer.width.saturating_sub(inner.width)) / scale,
        f64::from(outer.height.saturating_sub(inner.height)) / scale,
    );
    let size = window_size((area.width, area.height), frame);
    if size != WINDOW_SIZE {
        let _ = window.set_size(tauri::LogicalSize::new(size.0, size.1));
        let _ = window.center();
    }
}
/// How long quitting waits for a cancelled scan to delete its temporary
/// folder. Engines are stopped with their whole process tree on cancel, so
/// this is normally a moment; past it, the next start deletes what is left.
const SCAN_STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long the closed app may take to delete the copy of a very full phone
/// (millions of files) before it ends anyway.
const DELETION_LIMIT: std::time::Duration = std::time::Duration::from_secs(45 * 60);
/// Waits until a cancelled scan has stopped (its thread deletes the temporary
/// folder on the way out), at most `limit`. Returns whether it stopped.
fn wait_for_scan(running: &AtomicBool, limit: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while running.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    true
}
/// The macOS menu bar in the interface's language (the system's, as the
/// webview reports it). Other systems have no app menu.
#[tauri::command]
fn set_menu_language(window: WebviewWindow, language: String) -> Result<(), String> {
    local(&window)?;
    if !["en", "es", "fr", "de", "it", "pt"].contains(&language.as_str()) {
        return Err("language_unsupported".into());
    }
    if let Ok(mut current) = LANGUAGE.lock() {
        current.clone_from(&language);
    }
    #[cfg(target_os = "macos")]
    {
        let app = window.app_handle();
        let built = menu::build(app, &language).map_err(|_| "menu_failed")?;
        app.set_menu(built).map_err(|_| "menu_failed")?;
    }
    Ok(())
}
/// Forget everything this session holds: the report and progress, the chosen
/// evidence, the phone connection (its ADB server and private folder) and the
/// browser link. Run when the app closes or quits, so a later start, or the
/// page reconnecting to it, never finds the previous report.
fn end_session(state: &Agent) {
    state.cancel.store(true, Ordering::SeqCst);
    if let Ok(mut status) = state.status.lock() {
        *status = Status::default();
    }
    if let Ok(mut selection) = state.selection.lock() {
        *selection = Selection::default();
    }
}
/// Temporary folders of earlier runs that ended without cleaning up (killed,
/// crashed, power loss): analysis workspaces, private ADB homes and browser
/// profiles. Folders a running copy of the app still holds are kept.
fn remove_leftovers(keep: &Path) {
    // Only folders with our prefixes whose lock is free are removed.
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let temp = std::env::temp_dir();
    let work = scan_workspace_root();
    remove_leftovers_in(
        &temp,
        &work,
        &enigm_scan_runtime::adb::session_bases(),
        keep,
    );
}
/// The cleanup at start, over given folders: `temp` for browser profiles,
/// `work` for analysis workspaces, and every folder an ADB session may use.
fn remove_leftovers_in(temp: &Path, work: &Path, adb_bases: &[PathBuf], keep: &Path) {
    use enigm_scan_runtime::session::remove_abandoned;
    let _ = remove_abandoned(temp, "enigm-scan-browser-", Some(keep));
    let _ = remove_abandoned(work, "enigm-scan-", Some(keep));
    for base in adb_bases {
        let _ = remove_abandoned(base, "enigm-adb-", None);
    }
}
/// Where the bundled resources sit relative to the real (link-free) path of
/// the executable, for each packaging: a macOS app bundle, a Linux AppImage or
/// package (`usr/bin` next to `usr/lib/<product>`), the Windows folder.
fn bundle_resources(exe: &Path, product: &str, os: &str) -> Option<PathBuf> {
    let dir = exe.parent()?;
    match os {
        "macos" => Some(dir.parent()?.join("Resources")),
        "linux" => Some(dir.parent()?.join("lib").join(product)),
        "windows" => Some(dir.to_path_buf()),
        _ => None,
    }
}
/// The engines folder. Tauri refuses to locate resources on macOS when the
/// app's path goes through a symbolic link (a disk image mounted under /tmp,
/// which is a link to /private/tmp), so fall back to the executable's real
/// location. That is safe: every engine is verified against the hashes
/// embedded in this binary before it runs, wherever it is found.
fn engines_root(
    tauri_dir: Option<PathBuf>,
    exe: Option<PathBuf>,
    product: &str,
) -> Option<PathBuf> {
    let found = |dir: PathBuf| {
        let root = dir.join("resources/engines");
        root.is_dir().then_some(root)
    };
    tauri_dir.and_then(found).or_else(|| {
        let exe = exe?.canonicalize().ok()?;
        found(bundle_resources(&exe, product, std::env::consts::OS)?)
    })
}
fn system_language() -> String {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut tag = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|value| !value.is_empty() && value != "C" && value != "POSIX")
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    if tag.is_empty() {
        tag = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLocale"])
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .unwrap_or_default();
    }
    tag.trim()
        .chars()
        .take(2)
        .collect::<String>()
        .to_lowercase()
}
/// Why the app cannot start, in the person's language, with what to do.
fn startup_problem(language: &str, os: &str) -> &'static str {
    match (language, os == "macos") {
        ("es", true) => "Enigm Scan no puede encontrar sus componentes desde esta ubicación. Abre Enigm Scan desde el disco montado o desde Aplicaciones.",
        ("fr", true) => "Enigm Scan ne trouve pas ses composants depuis cet emplacement. Ouvrez Enigm Scan depuis le disque monté ou depuis Applications.",
        ("de", true) => "Enigm Scan findet seine Komponenten an diesem Ort nicht. Öffnen Sie Enigm Scan vom eingebundenen Volume oder aus dem Ordner Programme.",
        ("it", true) => "Enigm Scan non trova i suoi componenti da questa posizione. Apri Enigm Scan dal disco montato o da Applicazioni.",
        ("pt", true) => "O Enigm Scan não encontra os seus componentes nesta localização. Abra o Enigm Scan a partir do disco montado ou de Aplicações.",
        (_, true) => "Enigm Scan cannot find its components from this location. Open Enigm Scan from the mounted disk or from Applications.",
        ("es", false) => "Enigm Scan no puede encontrar sus componentes. Descarga de nuevo la app desde scan.enigm.io y ábrela sin mover sus archivos.",
        ("fr", false) => "Enigm Scan ne trouve pas ses composants. Téléchargez à nouveau l’app depuis scan.enigm.io et ouvrez-la sans déplacer ses fichiers.",
        ("de", false) => "Enigm Scan findet seine Komponenten nicht. Laden Sie die App erneut von scan.enigm.io herunter und öffnen Sie sie, ohne ihre Dateien zu verschieben.",
        ("it", false) => "Enigm Scan non trova i suoi componenti. Scarica di nuovo l’app da scan.enigm.io e aprila senza spostarne i file.",
        ("pt", false) => "O Enigm Scan não encontra os seus componentes. Transfira novamente a app a partir de scan.enigm.io e abra-a sem mover os seus ficheiros.",
        (_, false) => "Enigm Scan cannot find its components. Download the app again from scan.enigm.io and open it without moving its files.",
    }
}
/// A message the person must read before the app quits (no window exists yet).
fn alert(text: &str) {
    #[cfg(target_os = "linux")]
    {
        use gtk::prelude::*;
        if gtk::is_initialized_main_thread() {
            let dialog = gtk::MessageDialog::new(
                None::<&gtk::Window>,
                gtk::DialogFlags::MODAL,
                gtk::MessageType::Error,
                gtk::ButtonsType::Ok,
                text,
            );
            dialog.set_title("Enigm Scan");
            dialog.set_keep_above(true);
            dialog.run();
            dialog.close();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        rfd::MessageDialog::new()
            .set_title("Enigm Scan")
            .set_description(text)
            .set_level(rfd::MessageLevel::Error)
            .set_buttons(rfd::MessageButtons::Ok)
            .show();
    }
}
fn main() {
    // The portable application owns its browser profile for this invocation only.
    // Keep the directory alive until the event loop and webviews have stopped.
    let browser_session =
        enigm_scan_runtime::session::start().expect("Unable to create a private browser session");
    // Folders left by runs that were killed instead of closed.
    remove_leftovers(browser_session.path());
    let browser_data = browser_session.path().join("webview");
    let mut browser_session = Some(browser_session);
    let builder = tauri::Builder::default();
    // macOS shows the app menu in its own bar at the top of the screen;
    // Windows and Linux would draw one inside the window, so they get none.
    #[cfg(target_os = "macos")]
    let builder = builder.menu(|app| menu::build(app, &system_language()));
    let app = builder
        .setup(move |app| {
            let data = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))?;
            }
            // The argument is only compared with a fixed flag.
            // nosemgrep: rust.lang.security.args.args
            let self_check = std::env::args().any(|arg| arg == "--portable-self-check");
            let Some(root) = engines_root(
                app.path().resource_dir().ok(),
                // Locates the bundled engines, which are verified by SHA-256 before use.
                // nosemgrep: rust.lang.security.current-exe.current-exe
                std::env::current_exe().ok(),
                &app.package_info().name,
            ) else {
                let text = startup_problem(&system_language(), std::env::consts::OS);
                eprintln!("{text}");
                if !self_check {
                    alert(text);
                }
                app.handle().exit(3);
                return Ok(());
            };
            let catalog = Catalog::new(root, ENGINE_MANIFEST).map_err(std::io::Error::other)?;
            // CI runs this from the extracted/mounted portable package. It
            // verifies resource discovery and all engine/support hashes, and
            // starts each engine once, confined, with a command that reads
            // nothing from a phone. It never opens a device or starts a scan.
            if self_check {
                for id in ["mvt-ios", "mvt-android", "adb", "ios-usb"] {
                    // Windows talks to Android phones without ADB.
                    if id == "adb" && cfg!(windows) {
                        continue;
                    }
                    catalog.resolve(id).map_err(std::io::Error::other)?;
                }
                let started = enigm_scan_runtime::engines::confined_self_check(&catalog)
                    .map_err(std::io::Error::other)?;
                println!(
                    "engines started confined ({:?}): {}",
                    enigm_scan_runtime::confine::support(),
                    started.join("; ")
                );
                app.handle().exit(0);
                return Ok(());
            }
            let catalog = Arc::new(catalog);
            // Checked while the welcome screen shows, so the first step is
            // ready when the person gets there.
            let warm = catalog.clone();
            std::thread::spawn(move || {
                for id in ENGINES {
                    warm.available(id);
                }
                adb::available(&warm);
            });
            app.manage(Agent {
                status: Arc::new(Mutex::new(Status::default())),
                selection: Mutex::new(Selection::default()),
                running: Arc::new(AtomicBool::new(false)),
                cancel: Arc::new(AtomicBool::new(false)),
                skip_deep: Arc::new(AtomicBool::new(false)),
                start: Arc::new(AtomicU8::new(acquire::START_HOLD)),
                catalog,
                data,
            });
            let main = tauri::WebviewWindowBuilder::from_config(
                app.handle(),
                &app.config().app.windows[0],
            )?
            .data_directory(browser_data)
            .visible(false)
            .incognito(true)
            // The window only ever shows the app. A link that would leave
            // it opens in the system browser instead (https only).
            .on_navigation(own_page)
            .on_new_window(|url, _| {
                if let Some(link) = external_link(url.as_str()) {
                    let _ = open_in_browser(&link);
                }
                tauri::webview::NewWindowResponse::Deny
            });
            // macOS: content under a transparent title bar (see open_about).
            #[cfg(target_os = "macos")]
            let main = main
                .title_bar_style(tauri::TitleBarStyle::Overlay)
                .hidden_title(true);
            let window = main.build()?;
            fit_to_screen(&window);
            paint_window(&window);
            show_later(window);
            Ok(())
        })
        .on_menu_event(|app, event| {
            if event.id() == menu::ABOUT {
                let _ = open_about(app);
            }
            if event.id() == menu::DOCS {
                if let Some(link) = external_link(menu::DOCS_URL) {
                    let _ = open_in_browser(&link);
                }
            }
        })
        .on_window_event(|window, event| {
            // Each window follows the system's appearance as it changes.
            if let tauri::WindowEvent::ThemeChanged(_) = event {
                if let Some(webview) = window.app_handle().get_webview_window(window.label()) {
                    paint_window(&webview);
                }
            }
            // Only the main window ends the session; the About window just
            // closes.
            if window.label() != "main" {
                // About is hidden rather than closed, so it opens again at
                // once.
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    if !QUITTING.load(Ordering::SeqCst) {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
                return;
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // The window deletes the session and shows the Enigm
                // invitation first; then closing ends the session and quits
                // on every system (macOS would otherwise keep the app alive
                // in the Dock).
                if !QUITTING.load(Ordering::SeqCst) {
                    api.prevent_close();
                    ask_to_close(window.app_handle());
                    return;
                }
                if let Some(state) = window.try_state::<Agent>() {
                    end_session(&state);
                }
                window.app_handle().exit(0);
            }
        })
        .invoke_handler(tauri::generate_handler![
            check_for_update,
            open_link,
            close_application,
            set_menu_language,
            choose_evidence,
            update_intelligence,
            capabilities,
            list_devices,
            refresh_devices,
            start_scan,
            scan_status,
            cancel_scan,
            skip_deep_check,
            prepare_deep_check,
            window_ready,
            begin_copy,
            finish_scan,
            save_export
        ])
        .build(tauri::generate_context!())
        .expect("Unable to start Enigm Scan");
    // `run` never returns on macOS (the process exits from inside it), so the
    // session is cleaned up on the exit event, the last one on every system.
    app.run(move |handle, event| {
        // Quit from the menu or Cmd+Q goes through the window, like closing.
        if let tauri::RunEvent::ExitRequested {
            code: None, api, ..
        } = &event
        {
            if !QUITTING.load(Ordering::SeqCst) {
                api.prevent_exit();
                ask_to_close(handle);
                return;
            }
        }
        if let tauri::RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<Agent>() {
                end_session(&state);
                // Any other way out (the system shutting down, a signal) still
                // gives a running scan the chance to delete its copy.
                wait_for_scan(&state.running, SCAN_STOP_LIMIT);
            }
            // Webview processes can briefly retain handles on Windows; the
            // next start removes what is left. A failure must not be
            // misrepresented as forensic evidence cleanup (reported separately).
            if let Some(session) = browser_session.take() {
                let _ = session.close();
            }
        }
    });
}
#[cfg(test)]
mod tests {
    /// The names of the files in `dir`, with what each holds.
    fn saved_files(dir: &std::path::Path) -> std::collections::BTreeMap<String, String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| {
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read_to_string(path).unwrap(),
                )
            })
            .collect()
    }
    #[test]
    fn a_saved_report_keeps_its_name_and_replaces_no_other_file() {
        let dir = tempfile::tempdir().unwrap();
        let save = |name: &str, text: &str| {
            super::write_export(&dir.path().join(name), "pdf", text.as_bytes())
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        };
        assert_eq!(save("report.pdf", "a").unwrap(), "report.pdf");
        assert_eq!(save("report.PDF", "a").unwrap(), "report.PDF");
        assert_eq!(save("Dr. Smith", "a").unwrap(), "Dr. Smith.pdf");
        // Chosen and confirmed in the dialog.
        assert_eq!(save("report.pdf", "b").unwrap(), "report.pdf");
        // Completed here: nobody was asked.
        assert_eq!(save("report", "c").unwrap(), "report-2.pdf");
        let files = saved_files(dir.path());
        assert_eq!(files["report.pdf"], "b");
        assert_eq!(files["report-2.pdf"], "c");
    }
    #[test]
    fn a_report_without_a_free_name_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("report.pdf"), "earlier").unwrap();
        for n in 2..1000 {
            std::fs::write(dir.path().join(format!("report-{n}.pdf")), "earlier").unwrap();
        }
        let error = super::write_export(&dir.path().join("report"), "pdf", b"new").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        let files = saved_files(dir.path());
        assert_eq!(files.len(), 999);
        assert!(files.values().all(|text| text == "earlier"));
    }
    #[test]
    fn reports_saved_at_once_never_share_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let picked = dir.path().join("report");
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for n in 0..16 {
                let (picked, start) = (&picked, &start);
                scope.spawn(move || {
                    start.wait();
                    super::write_export(picked, "pdf", format!("report {n}").as_bytes()).unwrap();
                });
            }
        });
        let texts: std::collections::BTreeSet<String> =
            saved_files(dir.path()).into_values().collect();
        assert_eq!(texts.len(), 16);
    }
    #[cfg(unix)]
    #[test]
    fn a_link_with_the_completed_name_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("target");
        std::os::unix::fs::symlink(&target, dir.path().join("report.pdf")).unwrap();
        let saved = super::write_export(&dir.path().join("report"), "pdf", b"new").unwrap();
        assert!(saved.ends_with("report-2.pdf"));
        assert!(!target.exists());
    }
    #[test]
    fn the_next_start_removes_interrupted_sessions_and_keeps_active_ones() {
        use enigm_scan_runtime::session::{hold, private_dir};
        let temp = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let alternative = tempfile::tempdir().unwrap();
        let bases = vec![temp.path().to_path_buf(), alternative.path().to_path_buf()];
        // Interrupted: the lock file is there, nobody holds it any more.
        let interrupted = |base: &std::path::Path, prefix: &str| {
            let dir = private_dir(prefix, base).unwrap().keep();
            drop(hold(&dir).unwrap());
            std::fs::write(dir.join("adbkey"), "x").unwrap();
            dir
        };
        let dead_adb = interrupted(alternative.path(), "enigm-adb-");
        let dead_adb_temp = interrupted(temp.path(), "enigm-adb-");
        let dead_work = interrupted(work.path(), "enigm-scan-");
        // Active: another copy of the app holds the lock right now.
        let live_adb = private_dir("enigm-adb-", alternative.path()).unwrap();
        let _live_adb_lock = hold(live_adb.path()).unwrap();
        let live_work = private_dir("enigm-scan-", work.path()).unwrap();
        let _live_work_lock = hold(live_work.path()).unwrap();
        // This run's own browser profile.
        let keep = private_dir("enigm-scan-browser-", temp.path()).unwrap();
        // Not ours by name: never touched.
        let other = alternative.path().join("other-app");
        std::fs::create_dir(&other).unwrap();

        super::remove_leftovers_in(temp.path(), work.path(), &bases, keep.path());

        assert!(
            !dead_adb.exists(),
            "interrupted ADB session in the alternative folder"
        );
        assert!(
            !dead_adb_temp.exists(),
            "interrupted ADB session in the temporary folder"
        );
        assert!(!dead_work.exists(), "interrupted analysis workspace");
        assert!(live_adb.path().exists(), "active ADB session");
        assert!(live_work.path().exists(), "active analysis workspace");
        assert!(keep.path().exists());
        assert!(other.exists());
    }
    #[test]
    fn the_app_opens_its_own_links_in_the_browser() {
        for url in [
            "https://enigm.io",
            "https://enigm.io/es/legal",
            "https://scan.enigm.io/download",
            "https://scan.enigm.io/how-it-works",
            "https://docs.enigm.io",
            "https://github.com/enigm-llc/enigm-scan",
            "https://github.com/enigm-llc/enigm-scan/releases/tag/v1.1.4",
            "https://apps.microsoft.com/detail/9np83lwlpz9k",
        ] {
            assert!(super::external_link(url).is_some(), "{url}");
        }
        for url in [
            "http://enigm.io",
            "https://enigm.io.example.com",
            "https://example.com",
            "https://github.com/enigm-llc/enigm-scanner",
            "https://user@enigm.io",
            "https://enigm.io:8443",
            "file:///etc/hosts",
            "https://apps.microsoft.com/detail/9nblggh4nns1",
            "https://apps.microsoft.com.example.com/detail/9np83lwlpz9k",
        ] {
            assert!(super::external_link(url).is_none(), "{url}");
        }
    }

    use super::*;
    #[test]
    fn reads_only_a_consistent_count_of_mvt_modules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mvt-progress.json");
        assert_eq!(mvt_progress(dir.path()), None);
        for (text, expected) in [
            (r#"{"done": 3, "total": 40}"#, Some((3, 40))),
            (r#"{"done": 41, "total": 40}"#, None),
            (r#"{"done": 0, "total": 0}"#, None),
            (r#"{"done": "3"}"#, None),
            ("not json", None),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(mvt_progress(dir.path()), expected, "{text}");
        }
        std::fs::write(&path, " ".repeat(300)).unwrap();
        assert_eq!(mvt_progress(dir.path()), None);
    }
    #[test]
    fn the_window_fits_small_screens_without_going_below_its_minimum() {
        // A large screen: the usual size.
        assert_eq!(window_size((1920.0, 1040.0), (0.0, 32.0)), (1120.0, 700.0));
        // 1920 x 1080 at 150 %: 1280 x 672 free, 32 px of title bar.
        assert_eq!(window_size((1280.0, 672.0), (0.0, 32.0)), (1120.0, 640.0));
        // Smaller still: never below the minimum.
        assert_eq!(window_size((1024.0, 560.0), (0.0, 32.0)), (1100.0, 600.0));
    }
    #[test]
    fn quitting_waits_for_a_cancelled_scan_to_stop() {
        let running = Arc::new(AtomicBool::new(true));
        let worker = running.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            worker.store(false, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        assert!(wait_for_scan(&running, std::time::Duration::from_secs(5)));
        assert!(started.elapsed() >= std::time::Duration::from_millis(200));
        stopper.join().unwrap();
        // A scan that does not stop in time does not hold the app open.
        let stuck = AtomicBool::new(true);
        assert!(!wait_for_scan(
            &stuck,
            std::time::Duration::from_millis(100)
        ));
    }
    #[test]
    fn resources_are_found_through_the_real_path_of_a_linked_app() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        let exe = real.join("usr/bin/enigm-scan");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"").unwrap();
        let engines = real.join("usr/lib/Enigm Scan/resources/engines");
        std::fs::create_dir_all(&engines).unwrap();
        let linked = temp.path().join("linked");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        #[cfg(unix)]
        {
            // Tauri gave up (as it does on macOS for linked paths).
            let found = engines_root(None, Some(linked.join("usr/bin/enigm-scan")), "Enigm Scan");
            if std::env::consts::OS == "linux" {
                assert_eq!(found, Some(engines.canonicalize().unwrap()));
            }
        }
        // Tauri's own answer wins when it holds the engines.
        let tauri_dir = real.join("usr/lib/Enigm Scan");
        assert_eq!(
            engines_root(Some(tauri_dir), None, "x"),
            Some(engines.clone())
        );
        // Nowhere to be found: the caller shows the explanation and quits.
        assert_eq!(engines_root(Some(temp.path().into()), None, "x"), None);
    }
    #[test]
    fn exports_keep_the_dated_name_only_in_its_exact_shape() {
        assert_eq!(
            export_name(Some("enigm-scan-report-202611252154.pdf"), "pdf"),
            "enigm-scan-report-202611252154.pdf"
        );
        for odd in [
            "../../etc/passwd",
            "enigm-scan-report-2026.pdf",
            "enigm-scan-report-20261125215a.pdf",
            "other.pdf",
        ] {
            assert_eq!(export_name(Some(odd), "pdf"), "enigm-scan-report.pdf");
        }
    }
    #[test]
    fn only_plain_https_links_leave_the_app() {
        for allowed in [
            "https://scan.enigm.io/how-it-works",
            "https://github.com/enigm-llc/enigm-scan",
        ] {
            assert!(external_link(allowed).is_some(), "{allowed}");
        }
        for denied in [
            // Sources of findings are shown as text, never opened by the app.
            "https://github.com/AssoEchap/stalkerware-indicators",
            "http://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "tauri://localhost/index.html",
            "https://user:pass@example.com",
            "https://",
            "not a url",
        ] {
            assert!(external_link(denied).is_none(), "{denied}");
        }
        assert!(external_link(&format!("https://enigm.io/{}", "a".repeat(2100))).is_none());
    }
    #[test]
    fn each_packaging_keeps_resources_in_its_own_place() {
        let mac = Path::new("/private/tmp/m/Enigm Scan.app/Contents/MacOS/enigm-scan");
        assert_eq!(
            bundle_resources(mac, "Enigm Scan", "macos"),
            Some(PathBuf::from(
                "/private/tmp/m/Enigm Scan.app/Contents/Resources"
            ))
        );
        let linux = Path::new("/tmp/.mount_x/usr/bin/enigm-scan");
        assert_eq!(
            bundle_resources(linux, "Enigm Scan", "linux"),
            Some(PathBuf::from("/tmp/.mount_x/usr/lib/Enigm Scan"))
        );
        let windows = Path::new("/c/Enigm Scan/enigm-scan.exe");
        assert_eq!(
            bundle_resources(windows, "Enigm Scan", "windows"),
            Some(PathBuf::from("/c/Enigm Scan"))
        );
    }
    #[test]
    fn startup_problem_tells_mac_users_where_to_open_the_app() {
        assert!(startup_problem("es", "macos")
            .contains("Abre Enigm Scan desde el disco montado o desde Aplicaciones"));
        for language in ["en", "es", "fr", "de", "it", "pt", "zz"] {
            assert!(!startup_problem(language, "linux").is_empty());
            assert!(startup_problem(language, "macos").contains("Enigm Scan"));
        }
    }
    #[test]
    fn ending_a_session_forgets_the_report_and_selection() {
        let temp = tempfile::tempdir().unwrap();
        let catalog = Catalog::new(temp.path().into(), ENGINE_MANIFEST).unwrap();
        let agent = Agent {
            status: Arc::new(Mutex::new(Status {
                phase: "complete".into(),
                artifacts: 3,
                ..Status::default()
            })),
            selection: Mutex::new(Selection {
                evidence: Some(temp.path().into()),
                ..Selection::default()
            }),
            running: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
            skip_deep: Arc::new(AtomicBool::new(false)),
            start: Arc::new(AtomicU8::new(acquire::START_HOLD)),
            catalog: Arc::new(catalog),
            data: temp.path().into(),
        };
        end_session(&agent);
        let status = agent.status.lock().unwrap();
        assert!(status.phase.is_empty() && status.report.is_none() && status.artifacts == 0);
        assert!(agent.selection.lock().unwrap().evidence.is_none());
    }
    #[test]
    fn leftovers_of_a_killed_run_are_removed_at_start() {
        let temp = tempfile::tempdir().unwrap();
        let crashed = temp.path().join("enigm-scan-abc");
        std::fs::create_dir(&crashed).unwrap();
        drop(enigm_scan_runtime::session::hold(&crashed).unwrap());
        std::fs::write(crashed.join("Manifest.db"), b"x").unwrap();
        let live = temp.path().join("enigm-scan-live");
        std::fs::create_dir(&live).unwrap();
        let _held = enigm_scan_runtime::session::hold(&live).unwrap();
        enigm_scan_runtime::session::remove_abandoned(temp.path(), "enigm-scan-", None);
        assert!(!crashed.exists() && live.exists());
    }
}
