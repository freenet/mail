//! The "still in development" notice under the top bar.
//!
//! Dismissing it lasts until the page is reloaded. The gateway serves the app
//! in a sandboxed frame without local storage, and the settings record of the
//! frozen local-state delegate has no field to keep the choice in.

use dioxus::prelude::*;

use crate::testid;

/// Whether the notice was dismissed. Provided by `app()`, so dismissing it on
/// one screen dismisses it on all of them.
#[derive(Clone, Copy)]
pub(crate) struct DevNoticeDismissed(pub(crate) Signal<bool>);

#[allow(non_snake_case)]
pub(crate) fn DevNotice() -> Element {
    let mut dismissed = use_context::<DevNoticeDismissed>().0;
    if dismissed() {
        return rsx! {};
    }
    rsx! {
        div { class: "dev-notice", role: "note", "data-testid": testid::FM_DEV_NOTICE,
            span {
                "Freenet Mail is still in development. Please don't use it for anything sensitive yet."
            }
            button {
                class: "dev-notice-dismiss",
                r#type: "button",
                "data-testid": testid::FM_DEV_NOTICE_DISMISS,
                onclick: move |_| dismissed.set(true),
                "Got it"
            }
        }
    }
}
