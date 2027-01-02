//! What the two lists that show contacts (on the identities page, and in
//! Settings, Contacts) have in common: the inline rename, and the rows of
//! contacts that can only be removed. They differ in their styles only.

use dioxus::prelude::*;

use super::address_book::{Contact, same_contact};
use crate::testid;

/// The rename a list has open. The list holds it, not the row, so that a contact
/// arriving above the row does not move the typed text to another contact.
#[derive(Clone, PartialEq)]
pub(crate) struct Renaming {
    contact: Contact,
    draft: String,
    error: Option<String>,
}

impl Renaming {
    pub(crate) fn of(contact: &Contact) -> Self {
        Self {
            contact: contact.clone(),
            draft: contact.local_alias.to_string(),
            error: None,
        }
    }

    pub(crate) fn is_for(&self, contact: &Contact) -> bool {
        same_contact(&self.contact, contact)
    }
}

pub(crate) fn rename_label(alias: &str) -> String {
    format!("Rename contact {}", alias.trim())
}

/// The editor, shown in place of the name of the contact being renamed.
#[component]
pub(crate) fn RenameContactForm(
    renaming: Signal<Option<Renaming>>,
    input_class: &'static str,
    cancel_class: &'static str,
    save_class: &'static str,
) -> Element {
    let save = use_callback(move |()| {
        let Some(now) = renaming.read().clone() else {
            return;
        };
        let result = super::contact_store::rename(&now.contact, &now.draft);
        renaming.set(result.err().map(|e| Renaming {
            error: Some(e),
            ..now
        }));
    });
    let Some(now) = renaming.read().clone() else {
        return rsx! {};
    };
    let edited = now.clone();
    rsx! {
        div { style: "flex: 1; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0;",
            input {
                class: input_class,
                style: "flex: 1 1 140px; min-width: 0; max-width: 240px;",
                "aria-label": format!("New name for {}", now.contact.local_alias),
                "data-testid": testid::FM_CONTACT_RENAME_INPUT,
                value: "{now.draft}",
                onkeydown: move |evt| {
                    if evt.key() == Key::Enter {
                        save.call(());
                    }
                },
                oninput: move |evt| {
                    renaming.set(Some(Renaming { draft: evt.value(), ..edited.clone() }));
                },
            }
            button {
                r#type: "button",
                class: cancel_class,
                onclick: move |_| renaming.set(None),
                "Cancel"
            }
            button {
                r#type: "button",
                class: save_class,
                "data-testid": testid::FM_CONTACT_RENAME_SUBMIT,
                onclick: move |_| save.call(()),
                "Save"
            }
            if let Some(error) = &now.error {
                span { role: "alert", style: "flex-basis: 100%; color: #b91c1c; font-size: 12.5px;", "{error}" }
            }
        }
    }
}

/// The stored contacts that carry an identity's own key: nothing can be sent to
/// them, so each row has only a Remove button. The list passes them in
/// (`address_book::contacts_set_aside`), so that they redraw with it.
#[component]
pub(crate) fn ContactsSetAside(
    contacts: Vec<Contact>,
    row_class: &'static str,
    name_class: &'static str,
    button_class: &'static str,
) -> Element {
    rsx! {
        for contact in contacts {
            div {
                class: row_class,
                style: "display: flex; align-items: center; gap: 12px;",
                "data-testid": testid::FM_CONTACT_SET_ASIDE,
                div { class: name_class, style: "flex: 1; min-width: 0;",
                    span { "{contact.local_alias}" }
                    span { style: "display: block; font-size: 12.5px; color: var(--ink3);",
                        "Carries the key of one of your identities, so it can't be used as a contact."
                    }
                }
                button {
                    r#type: "button",
                    class: button_class,
                    "aria-label": format!("Remove contact {}", contact.local_alias.trim()),
                    onclick: move |_| super::contact_store::remove_set_aside(&contact),
                    "Remove"
                }
            }
        }
    }
}
