// Under `--no-default-features --features example-data,no-sync` the
// `use-node` flag is off, which makes large swathes of the WebSocket /
// contract-bridge code unreachable. Rather than gate hundreds of items
// individually, we suppress dead-code / unused-import warnings for the
// whole crate when running in offline mode. The default `use-node` build
// is still warning-clean and remains the source of truth for clippy.
#![cfg_attr(
    not(feature = "use-node"),
    allow(dead_code, unused_imports, unused_variables, unused_mut)
)]

// The in-page mail delegate (`local-delegate`, which `example-data` and
// `no-sync` turn on) answers its own prompts as a user would. It must never
// be linked into a node build, where the node runs the published delegate
// and the user answers.
#[cfg(all(feature = "local-delegate", feature = "use-node"))]
compile_error!(
    "`local-delegate` (and `example-data` / `no-sync`) cannot be combined with `use-node`; \
     build offline with --no-default-features --features example-data,no-sync"
);

extern crate core;

#[cfg(test)]
mod a11y_audit;
pub(crate) mod address;
pub(crate) mod aft;
mod api;
mod app;
pub(crate) mod clipboard;
pub(crate) mod contact_tier_cache;
pub(crate) mod ghostkeys;
pub(crate) mod inbox;
pub(crate) mod jobs;
pub(crate) mod legacy_registry;
pub(crate) mod local_state;
pub(crate) mod log;
pub(crate) mod mail_delegate;
pub(crate) mod migration;
pub(crate) mod modal_a11y;
pub(crate) mod pending_saves;
pub(crate) mod rng;
#[cfg(test)]
pub(crate) mod test_util;
pub(crate) mod testid;
pub(crate) mod toast;
pub(crate) mod v2;

#[allow(dead_code)] // TODO: wire into the Dioxus mount point
const MAIN_ELEMENT_ID: &str = "freenet-email-main";

/// Consumer-facing branding loaded once at init from
/// `ui/branding/app.json`. The JSON is the single source of truth
/// shared with the Playwright suite, which reads the same file at
/// test time.
mod branding {
    use std::sync::LazyLock;

    use serde::Deserialize;

    #[derive(Deserialize)]
    pub(crate) struct Branding {
        pub(crate) name: String,
    }

    static BRANDING: LazyLock<Branding> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../branding/app.json"))
            .expect("ui/branding/app.json failed to parse")
    });

    /// Consumer-facing product name. Consumed by `document::Title`
    /// in `app::app` and by the login screen heading.
    pub(crate) fn app_name() -> &'static str {
        BRANDING.name.as_str()
    }
}

pub(crate) use branding::app_name;

/// Build version string for the UI, shown in the header chip and the
/// sidebar connection card. Renders as `vX.Y.Z` from the
/// `freenet-email-ui` crate version. Useful when two peers run
/// different builds of the webapp — without a visible version it's
/// easy to chase ghost bugs from a stale published-contract on one
/// side. We deliberately keep this short (`v…`) so it fits next to
/// the existing chips; the `title=` attribute can carry build metadata
/// if we later want a longer string.
pub(crate) fn app_version() -> &'static str {
    concat!("v", env!("CARGO_PKG_VERSION"))
}

/// The base58-encoded `ContractInstanceId` of the production webapp
/// contract, committed in `published-contract/contract-id.txt`.
///
/// The webapp contract's WASM and parameters are frozen, so this id never
/// changes between releases (see `published-contract/README.md`). Logged at
/// startup only; no contract operation reads it. A test publish runs under
/// a different id (`target/webapp/contract-id.txt`), so a test build logs
/// the production id.
///
/// Under `--no-default-features --features example-data,no-sync` the
/// committed snapshot may be stale or absent, so we fall back to an empty
/// string in offline builds (mirroring how the other contract hashes are
/// handled in `ui/src/inbox.rs` and `ui/src/aft.rs`).
#[cfg(feature = "use-node")]
pub(crate) const WEB_CONTAINER_CONTRACT_ID: &str =
    include_str!("../../published-contract/contract-id.txt");
#[cfg(not(feature = "use-node"))]
pub(crate) const WEB_CONTAINER_CONTRACT_ID: &str = "";

/// Container contract id — the STABLE bookmarkable URL users hit (#200).
/// Populated by `ui/build.rs` from `published-contract/container-id.txt`,
/// or empty when the snapshot hasn't been committed yet (Phase 1
/// prereq) OR when the offline UI build skips build.rs entirely.
/// Phase 3 (this constant) only logs the value; the routing decision
/// remains in the browser URL.
pub(crate) const FACADE_CONTRACT_ID: &str = match option_env!("FREENET_EMAIL_FACADE_ID") {
    Some(s) => s,
    None => "",
};

type DynError = Box<dyn std::error::Error + Send + Sync>;

pub fn main() {
    #[cfg(not(target_family = "wasm"))]
    {
        use tracing_subscriber::{EnvFilter, filter::LevelFilter};
        let _e = tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::builder()
                    .with_default_directive(LevelFilter::INFO.into())
                    .from_env_lossy(),
            )
            .try_init();
    }
    #[cfg(target_family = "wasm")]
    {
        // Surface panics to devtools console with location + message
        // instead of the raw `RuntimeError: unreachable` that strips all
        // context. Cheap and safe to install at startup.
        std::panic::set_hook(Box::new(|info| {
            let msg = format!("WASM PANIC: {info}");
            web_sys::console::error_1(&serde_wasm_bindgen::to_value(&msg).unwrap_or_default());
        }));
    }

    // Log which committed contract ids this UI was built against. Only
    // meaningful under `use-node`; the offline build's constants are empty
    // strings (see WEB_CONTAINER_CONTRACT_ID above).
    #[cfg(feature = "use-node")]
    {
        let id = WEB_CONTAINER_CONTRACT_ID.trim();
        log::info(format!("web-container contract id (build-embedded): {id}"));
        let facade = FACADE_CONTRACT_ID.trim();
        if facade.is_empty() {
            log::info("container contract id: <not committed yet — issue #200 Phase 1 prereq>");
        } else {
            log::info(format!("container contract id (build-embedded): {facade}"));
        }
    }

    // A build that answers its own Ghost Key requests says so where it
    // starts, which also keeps the marker the release check reads.
    #[cfg(feature = "test-ghost-master")]
    log::info(ghostkeys::mock::MARKER);
    // The same for a build that still sends the v0.2.x way.
    #[cfg(feature = "v1-transition")]
    log::info(v2::V1_SEND_MARKER);

    // In offline mode (`no-sync` / `!use-node`), the WebSocket bridge never
    // runs, so WEB_API_SENDER is never populated. Initialize it with the
    // stub so that components like NewMessageWindow and OpenMessage don't
    // panic on `.get().unwrap()`.
    #[cfg(not(feature = "use-node"))]
    {
        let _ = api::WEB_API_SENDER.set(api::WebApiRequestClient);
    }

    dioxus::launch(app::app);
}
