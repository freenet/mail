//! Static accessibility audit for RSX `button { ... }` elements in `ui/src/`.
//!
//! Guards freenet/mail#388: every icon-only, symbol-only (e.g. `"✕"` / U+2715),
//! or empty button (such as `role="switch"` toggles) must have an explicit
//! `aria-label` or `aria-labelledby` so screen readers do not announce raw
//! Unicode symbol codes or unnamed buttons.
//!
//! Scope and limitations:
//! - Audits literal `button { ... }` elements across all RSX-bearing UI files
//!   (listed via `include_str!` so the guard-selection read scanner resolves
//!   every file statically, plus a drift check against `mod` declarations in
//!   `ui/src/app.rs`).
//! - Dynamic string interpolations (such as `"aria-label": "{label}"`) are
//!   accepted statically and verified at runtime by Playwright in
//!   `ui/tests/button-accessibility.spec.ts`.

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    FatArrow,
    Other(char),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

#[derive(Debug, Clone)]
struct ButtonViolation {
    file: String,
    line: usize,
    reason: String,
}

const AUDITED_UI_SOURCES: &[(&str, &str)] = &[
    ("ui/src/app.rs", include_str!("app.rs")),
    (
        "ui/src/app/backup_panel.rs",
        include_str!("app/backup_panel.rs"),
    ),
    (
        "ui/src/app/identity_store.rs",
        include_str!("app/identity_store.rs"),
    ),
    ("ui/src/app/login.rs", include_str!("app/login.rs")),
    (
        "ui/src/app/migration_view.rs",
        include_str!("app/migration_view.rs"),
    ),
    ("ui/src/app/settings.rs", include_str!("app/settings.rs")),
    ("ui/src/app/v2_view.rs", include_str!("app/v2_view.rs")),
    ("ui/src/toast.rs", include_str!("toast.rs")),
    ("ui/src/v2/send.rs", include_str!("v2/send.rs")),
];

/// Submodules of `ui/src/app.rs` that intentionally contain no `rsx!` UI markup.
const NON_RSX_APP_MODULES: &[&str] = &[
    "address_book",
    "backup_token",
    "contact_store",
    "migration_fixture",
];

fn lex_raw_string(bytes: &[u8], start: usize, line: &mut usize) -> Option<(String, usize)> {
    let mut j = start;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    let content_start = j;
    while j < bytes.len() {
        if bytes[j] == b'\n' {
            *line += 1;
        }
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                let s = String::from_utf8_lossy(&bytes[content_start..j]).into_owned();
                return Some((s, k));
            }
        }
        j += 1;
    }
    let s = String::from_utf8_lossy(&bytes[content_start..]).into_owned();
    Some((s, bytes.len()))
}

fn lex_quoted_string(bytes: &[u8], quote_idx: usize, line: &mut usize) -> (String, usize) {
    let mut i = quote_idx + 1;
    let start = i;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                *line += 1;
            }
            i += 2;
            continue;
        }
        if bytes[i] == b'\n' {
            *line += 1;
        }
        if bytes[i] == b'"' {
            let s = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            return (s, i + 1);
        }
        i += 1;
    }
    let s = String::from_utf8_lossy(&bytes[start..]).into_owned();
    (s, bytes.len())
}

/// Minimal Rust lexer sufficient to tokenize RSX blocks accurately while
/// ignoring line/block comments, char/byte literals, and raw/normal strings.
fn lex(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Raw byte/C string literal: `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
        if (b == b'b' || b == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
            let tok_line = line;
            let mut probe_line = line;
            if let Some((s, next)) = lex_raw_string(bytes, i + 2, &mut probe_line) {
                line = probe_line;
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    line: tok_line,
                });
                i = next;
                continue;
            }
        }

        // Byte/C normal string literal: `b"..."`, `c"..."`
        if (b == b'b' || b == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            let tok_line = line;
            let (s, next) = lex_quoted_string(bytes, i + 1, &mut line);
            tokens.push(Token {
                kind: TokenKind::Str(s),
                line: tok_line,
            });
            i = next;
            continue;
        }

        // Byte char literal: `b'a'`, `b'\''`
        if b == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let mut j = i + 2;
            if j < bytes.len() && bytes[j] == b'\\' {
                j += 2;
            } else if j < bytes.len() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'\'' {
                tokens.push(Token {
                    kind: TokenKind::Other('\''),
                    line,
                });
                i = j + 1;
                continue;
            }
        }

        // Raw string literal: `r"..."`, `r#"..."#`
        if b == b'r' {
            let tok_line = line;
            let mut probe_line = line;
            if let Some((s, next)) = lex_raw_string(bytes, i + 1, &mut probe_line) {
                line = probe_line;
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    line: tok_line,
                });
                i = next;
                continue;
            }
        }

        // Normal string literal
        if b == b'"' {
            let tok_line = line;
            let (s, next) = lex_quoted_string(bytes, i, &mut line);
            tokens.push(Token {
                kind: TokenKind::Str(s),
                line: tok_line,
            });
            i = next;
            continue;
        }

        // Char literal vs lifetime (`'a` vs `'x'`, `'\''`, `'\u{2715}'`)
        if b == b'\'' {
            let tok_line = line;
            let mut j = i + 1;
            let is_char = if j < bytes.len() && bytes[j] == b'\\' {
                j += 1;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                j < bytes.len() && bytes[j] == b'\''
            } else if let Some(ch) = src[j..].chars().next() {
                let next = j + ch.len_utf8();
                if next < bytes.len() && bytes[next] == b'\'' {
                    j = next;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if is_char {
                tokens.push(Token {
                    kind: TokenKind::Other('\''),
                    line: tok_line,
                });
                i = j + 1;
                continue;
            }
        }

        // Raw identifier: `r#type`, `r#match`, etc.
        if b == b'r'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'#'
            && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
        {
            let start = i;
            i += 2;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            tokens.push(Token {
                kind: TokenKind::Ident(ident),
                line,
            });
            continue;
        }

        // Regular identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            tokens.push(Token {
                kind: TokenKind::Ident(ident),
                line,
            });
            continue;
        }

        // Fat arrow `=>`
        if b == b'=' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            tokens.push(Token {
                kind: TokenKind::FatArrow,
                line,
            });
            i += 2;
            continue;
        }

        let kind = match b {
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            b':' => TokenKind::Colon,
            b',' => TokenKind::Comma,
            _ => TokenKind::Other(b as char),
        };
        tokens.push(Token { kind, line });
        i += 1;
    }

    tokens
}

fn find_matching_brace(tokens: &[Token], open_idx: usize) -> Option<usize> {
    if !matches!(
        tokens.get(open_idx).map(|t| &t.kind),
        Some(TokenKind::LBrace)
    ) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_matching_bracket(tokens: &[Token], open_idx: usize) -> Option<usize> {
    if !matches!(
        tokens.get(open_idx).map(|t| &t.kind),
        Some(TokenKind::LBracket)
    ) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokenKind::LBracket => depth += 1,
            TokenKind::RBracket => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Unescape Rust string escapes (`\u{...}`, `\xHH`, `\0`, `\n`, `\r`, `\t`,
/// `\\`, `\"`, `\'`, and line continuations) so symbol/control escapes like
/// `"\u{2715}"`, `"\x20"`, and `"\0"` are evaluated as their actual characters.
fn unescape_rust_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('u') if chars.peek() == Some(&'{') => {
                chars.next();
                let mut hex = String::new();
                for h in chars.by_ref() {
                    if h == '}' {
                        break;
                    }
                    if h != '_' {
                        hex.push(h);
                    }
                }
                if let Some(decoded) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(decoded);
                }
            }
            Some('x') => {
                let mut hex = String::with_capacity(2);
                if let Some(h1) = chars.next() {
                    hex.push(h1);
                }
                if let Some(h2) = chars.next() {
                    hex.push(h2);
                }
                if let Some(decoded) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(decoded);
                }
            }
            Some('0') => out.push('\0'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('\n') => {
                while matches!(chars.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                    chars.next();
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Returns true if a string literal (which may contain Dioxus format
/// interpolations like `"{label}"`) carries an accessible text label rather
/// than being empty, whitespace, or purely punctuation/symbols (`"✕"`, `"🗑"`,
/// `"\u{2715}"`, `"\x20"`, `"\0"`).
fn string_has_accessible_text(raw: &str) -> bool {
    let decoded = unescape_rust_string(raw);
    let mut chars = decoded.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            let mut inner = String::new();
            for ch in chars.by_ref() {
                if ch == '}' {
                    break;
                }
                inner.push(ch);
            }
            if inner.chars().any(|ch| ch.is_alphanumeric()) {
                return true;
            }
            continue;
        }
        if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
            continue;
        }
        if c.is_alphanumeric() {
            return true;
        }
    }
    false
}

fn is_aria_name_attr(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Str(s) if s == "aria-label" || s == "aria-labelledby"
    ) || matches!(
        kind,
        TokenKind::Ident(s) if s == "aria_label" || s == "aria_labelledby"
    )
}

fn is_aria_labelledby_attr(kind: &TokenKind) -> bool {
    matches!(kind, TokenKind::Str(s) if s == "aria-labelledby")
        || matches!(kind, TokenKind::Ident(s) if s == "aria_labelledby")
}

fn is_aria_hidden_attr(kind: &TokenKind) -> bool {
    matches!(kind, TokenKind::Str(s) if s == "aria-hidden")
        || matches!(kind, TokenKind::Ident(s) if s == "aria_hidden")
}

/// Skip the value expression of a `key: value,` attribute inside an RSX element
/// starting at `val_start`, returning the index of the next sibling item.
fn skip_attribute_value(body: &[Token], mut i: usize) -> usize {
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => {
                if brace_depth == 0 {
                    return i;
                }
                brace_depth -= 1;
            }
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokenKind::Comma if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                return i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Evaluate whether an attribute value expression provides a valid accessible
/// name (rejecting `None`, empty strings, and symbol-only literals).
fn aria_name_value_is_valid(val: &[Token], is_labelledby: bool) -> bool {
    // Strip trailing comma if present.
    let val = if matches!(val.last().map(|t| &t.kind), Some(TokenKind::Comma)) {
        &val[..val.len() - 1]
    } else {
        val
    };
    if val.is_empty() {
        return false;
    }
    // Single `None` token cannot provide a name.
    if val.len() == 1 && matches!(&val[0].kind, TokenKind::Ident(id) if id == "None") {
        return false;
    }
    // Single string literal.
    if val.len() == 1
        && let TokenKind::Str(s) = &val[0].kind
    {
        return if is_labelledby {
            !s.trim().is_empty()
        } else {
            string_has_accessible_text(s)
        };
    }
    // `Some(...)` wrapper: inspect inner expression.
    if val.len() >= 3
        && matches!(&val[0].kind, TokenKind::Ident(id) if id == "Some")
        && matches!(val[1].kind, TokenKind::LParen)
        && matches!(val.last().map(|t| &t.kind), Some(TokenKind::RParen))
    {
        return aria_name_value_is_valid(&val[2..val.len() - 1], is_labelledby);
    }
    // Dynamic expression (e.g. `format!(...)`, `remove_contact_label(&alias)`,
    // variable identifier). Accept as long as it contains an identifier or valid
    // string literal.
    val.iter().any(|t| match &t.kind {
        TokenKind::Str(s) => {
            if is_labelledby {
                !s.trim().is_empty()
            } else {
                string_has_accessible_text(s)
            }
        }
        TokenKind::Ident(id) => id != "None",
        _ => false,
    })
}

/// Returns true if an RSX element body has a top-level `aria-label`,
/// `aria-labelledby`, `aria_label`, or `aria_labelledby` attribute with a
/// non-empty, non-symbol value.
fn has_direct_aria_name(body: &[Token]) -> bool {
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            kind if brace_depth == 0
                && paren_depth == 0
                && bracket_depth == 0
                && is_aria_name_attr(kind)
                && i + 2 < body.len()
                && matches!(body[i + 1].kind, TokenKind::Colon) =>
            {
                let next = skip_attribute_value(body, i + 2);
                if aria_name_value_is_valid(&body[i + 2..next], is_aria_labelledby_attr(kind)) {
                    return true;
                }
                i = next;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Returns true if an RSX `img` element has a top-level non-empty `alt`
/// attribute.
fn has_img_alt(body: &[Token]) -> bool {
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokenKind::Ident(s)
                if brace_depth == 0
                    && paren_depth == 0
                    && bracket_depth == 0
                    && s == "alt"
                    && i + 2 < body.len()
                    && matches!(body[i + 1].kind, TokenKind::Colon) =>
            {
                let next = skip_attribute_value(body, i + 2);
                if aria_name_value_is_valid(&body[i + 2..next], false) {
                    return true;
                }
                i = next;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Returns true if an RSX element body has `"aria-hidden": "true"` or
/// `aria_hidden: true` / `aria_hidden: "true"` at top level.
fn is_aria_hidden(body: &[Token]) -> bool {
    let mut i = 0;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while i < body.len() {
        match &body[i].kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            kind if brace_depth == 0
                && paren_depth == 0
                && bracket_depth == 0
                && is_aria_hidden_attr(kind)
                && i + 2 < body.len()
                && matches!(body[i + 1].kind, TokenKind::Colon)
                && (matches!(&body[i + 2].kind, TokenKind::Str(v) if v == "true")
                    || matches!(&body[i + 2].kind, TokenKind::Ident(v) if v == "true")) =>
            {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Evaluate an `if ... { ... } [else if ... { ... }]* [else { ... }]` chain.
/// Requires a final `else` branch AND requires every branch to render
/// accessible text (so `if loading { "Saving" } else { "✕" }` and branchless
/// `if show { "Save" }` both fail).
fn eval_if_chain(tokens: &[Token], start: usize, in_rsx: bool) -> (bool, usize) {
    let mut i = start;
    let mut all_ok = true;
    let mut has_else = false;

    loop {
        // Advance past condition to the branch's `{`.
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut j = i + 1;
        while j < tokens.len() {
            match tokens[j].kind {
                TokenKind::LParen => paren_depth += 1,
                TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                TokenKind::LBracket => bracket_depth += 1,
                TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                TokenKind::LBrace if paren_depth == 0 && bracket_depth == 0 => break,
                _ => {}
            }
            j += 1;
        }
        let Some(close) = find_matching_brace(tokens, j) else {
            return (false, tokens.len());
        };
        let branch = &tokens[j + 1..close];
        let branch_ok = if in_rsx {
            element_has_accessible_child_text(branch)
        } else {
            eval_rust_value_expr(branch)
        };
        if !branch_ok {
            all_ok = false;
        }
        i = close + 1;

        if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Ident(kw)) if kw == "else") {
            if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Ident(kw)) if kw == "if")
            {
                i += 1;
                continue;
            }
            // Final `else { ... }`
            let Some(else_close) = find_matching_brace(tokens, i + 1) else {
                return (false, tokens.len());
            };
            let else_branch = &tokens[i + 2..else_close];
            let else_ok = if in_rsx {
                element_has_accessible_child_text(else_branch)
            } else {
                eval_rust_value_expr(else_branch)
            };
            if !else_ok {
                all_ok = false;
            }
            has_else = true;
            i = else_close + 1;
            break;
        }
        break;
    }

    (all_ok && has_else, i)
}

/// Evaluate a `match expr { pat => body, ... }` expression.
/// Inspects only the arm body after `=>` (never pattern strings before `=>`)
/// and requires at least one arm with every arm rendering accessible text.
fn eval_match_expr(tokens: &[Token], start: usize, in_rsx: bool) -> (bool, usize) {
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut j = start + 1;
    while j < tokens.len() {
        match tokens[j].kind {
            TokenKind::LParen => paren_depth += 1,
            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokenKind::LBrace if paren_depth == 0 && bracket_depth == 0 => break,
            _ => {}
        }
        j += 1;
    }
    let Some(close) = find_matching_brace(tokens, j) else {
        return (false, tokens.len());
    };
    let arms = &tokens[j + 1..close];
    let mut k = 0usize;
    let mut arm_count = 0usize;
    let mut all_ok = true;

    while k < arms.len() {
        // Find top-level `=>` separating pattern from arm body.
        let mut bd = 0usize;
        let mut pd = 0usize;
        let mut kd = 0usize;
        let mut arrow = None;
        while k < arms.len() {
            match arms[k].kind {
                TokenKind::LBrace => bd += 1,
                TokenKind::RBrace => bd = bd.saturating_sub(1),
                TokenKind::LParen => pd += 1,
                TokenKind::RParen => pd = pd.saturating_sub(1),
                TokenKind::LBracket => kd += 1,
                TokenKind::RBracket => kd = kd.saturating_sub(1),
                TokenKind::FatArrow if bd == 0 && pd == 0 && kd == 0 => {
                    arrow = Some(k);
                    break;
                }
                _ => {}
            }
            k += 1;
        }
        let Some(arrow_idx) = arrow else {
            break;
        };
        let body_start = arrow_idx + 1;
        // Arm body ends either after a braced block `{ ... }` (with optional comma)
        // or at a top-level `,` or end of `arms`.
        let (body_end, next_k) = if matches!(
            arms.get(body_start).map(|t| &t.kind),
            Some(TokenKind::LBrace)
        ) {
            let Some(arm_close) = find_matching_brace(arms, body_start) else {
                return (false, close + 1);
            };
            let mut nk = arm_close + 1;
            if matches!(arms.get(nk).map(|t| &t.kind), Some(TokenKind::Comma)) {
                nk += 1;
            }
            (arm_close + 1, nk)
        } else {
            let mut m = body_start;
            let mut b2 = 0usize;
            let mut p2 = 0usize;
            let mut k2 = 0usize;
            while m < arms.len() {
                match arms[m].kind {
                    TokenKind::LBrace => b2 += 1,
                    TokenKind::RBrace => b2 = b2.saturating_sub(1),
                    TokenKind::LParen => p2 += 1,
                    TokenKind::RParen => p2 = p2.saturating_sub(1),
                    TokenKind::LBracket => k2 += 1,
                    TokenKind::RBracket => k2 = k2.saturating_sub(1),
                    TokenKind::Comma if b2 == 0 && p2 == 0 && k2 == 0 => break,
                    _ => {}
                }
                m += 1;
            }
            let nk = if m < arms.len() { m + 1 } else { m };
            (m, nk)
        };

        arm_count += 1;
        let arm_body = &arms[body_start..body_end];
        let arm_ok = if in_rsx {
            // In RSX `match`, arms may be `rsx! { ... }`, `{ ... }`, or direct RSX.
            eval_rust_value_expr(arm_body)
        } else {
            eval_rust_value_expr(arm_body)
        };
        if !arm_ok {
            all_ok = false;
        }
        k = next_k;
    }

    (arm_count > 0 && all_ok, close + 1)
}

/// Evaluate a Rust expression inside `{ ... }` or a `match` arm that renders
/// into a button child.
fn eval_rust_value_expr(expr: &[Token]) -> bool {
    if expr.is_empty() {
        return false;
    }

    // Unwrap a single outer `{ ... }` block.
    if matches!(expr[0].kind, TokenKind::LBrace)
        && find_matching_brace(expr, 0) == Some(expr.len() - 1)
    {
        return eval_rust_value_expr(&expr[1..expr.len() - 1]);
    }

    // `rsx! { ... }` anywhere at top level: evaluate the RSX body directly
    // instead of scanning raw tokens (which would falsely accept `class: "icon"`).
    if matches!(&expr[0].kind, TokenKind::Ident(id) if id == "rsx")
        && expr.len() >= 3
        && matches!(expr[1].kind, TokenKind::Other('!'))
        && matches!(expr[2].kind, TokenKind::LBrace)
        && let Some(close) = find_matching_brace(expr, 2)
    {
        return element_has_accessible_child_text(&expr[3..close]);
    }

    // Conditional value expression: `{ if cond { "A" } else { "B" } }`
    if matches!(&expr[0].kind, TokenKind::Ident(kw) if kw == "if") {
        let (ok, end) = eval_if_chain(expr, 0, false);
        return ok && end == expr.len();
    }

    // Match value expression: `{ match x { A => "Save", B => "Cancel" } }`
    if matches!(&expr[0].kind, TokenKind::Ident(kw) if kw == "match") {
        let (ok, end) = eval_match_expr(expr, 0, false);
        return ok && end == expr.len();
    }

    // Block with statements followed by a tail expression (e.g. `let x = ...; rsx! { ... }`):
    // if `rsx! { ... }` appears in the block, evaluate the last `rsx! { ... }` body.
    if let Some(rsx_pos) = (0..expr.len().saturating_sub(2)).rev().find(|&idx| {
        matches!(&expr[idx].kind, TokenKind::Ident(id) if id == "rsx")
            && matches!(expr[idx + 1].kind, TokenKind::Other('!'))
            && matches!(expr[idx + 2].kind, TokenKind::LBrace)
    }) && let Some(close) = find_matching_brace(expr, rsx_pos + 2)
    {
        return element_has_accessible_child_text(&expr[rsx_pos + 3..close]);
    }

    // Single string literal child value: `{ "Save" }` vs `{ "✕" }`
    if expr.len() == 1
        && let TokenKind::Str(s) = &expr[0].kind
    {
        return string_has_accessible_text(s);
    }

    // Reject obvious icon/logo helper calls like `{brand_logo()}` or `{close_icon()}`
    // that render SVG/symbols without text.
    if expr.len() >= 3
        && let TokenKind::Ident(fn_name) = &expr[0].kind
        && matches!(expr[1].kind, TokenKind::LParen)
        && {
            let lower = fn_name.to_ascii_lowercase();
            lower.contains("icon") || lower.contains("logo") || lower.contains("svg")
        }
    {
        return false;
    }

    // Direct RSX child element inside an arm (e.g. `span { "Save" }`):
    if let TokenKind::Ident(tag) = &expr[0].kind
        && expr.len() >= 3
        && matches!(expr[1].kind, TokenKind::LBrace)
        && let Some(close) = find_matching_brace(expr, 1)
    {
        let child_body = &expr[2..close];
        if is_aria_hidden(child_body) {
            return false;
        }
        if tag == "img" && has_img_alt(child_body) {
            return true;
        }
        return element_has_accessible_child_text(child_body);
    }

    // Bare dynamic text expression like `{label}` or `{f.label()}`.
    expr.iter().any(|t| matches!(t.kind, TokenKind::Ident(_)))
        || expr
            .iter()
            .any(|t| matches!(&t.kind, TokenKind::Str(s) if string_has_accessible_text(s)))
}

/// Returns true if an RSX element body contains accessible (non-aria-hidden)
/// child text or child text expressions. Attribute values (`title:`, `class:`,
/// `onclick:`, etc.) are skipped so `title: "Remove contact"` does NOT satisfy
/// this check.
fn element_has_accessible_child_text(body: &[Token]) -> bool {
    let mut i = 0;
    while i < body.len() {
        // 1. Attribute assignment: `ident: expr,` or `"attr-name": expr,`
        let is_attr = matches!(&body[i].kind, TokenKind::Ident(_) | TokenKind::Str(_))
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::Colon)
            && !matches!(
                body.get(i + 2).map(|t| &t.kind),
                Some(TokenKind::Colon) // skip `path::to`
            );
        if is_attr {
            i = skip_attribute_value(body, i + 2);
            continue;
        }

        // 2. Direct string literal child: `"Save"`, `"{label}"`, `"✕"`
        if let TokenKind::Str(s) = &body[i].kind {
            if string_has_accessible_text(s) {
                return true;
            }
            i += 1;
            continue;
        }

        // 3. Conditional / loop RSX children:
        //    - `if ... { A } else { B }` requires `else` and all branches named.
        //    - `match ... { pat => body }` requires all arms named (ignoring patterns).
        //    - `for ... { ... }` may iterate zero times, so it does not guarantee a name.
        if let TokenKind::Ident(kw) = &body[i].kind {
            if kw == "if" {
                let (ok, next) = eval_if_chain(body, i, true);
                if ok {
                    return true;
                }
                i = next;
                continue;
            }
            if kw == "match" {
                let (ok, next) = eval_match_expr(body, i, true);
                if ok {
                    return true;
                }
                i = next;
                continue;
            }
            if kw == "for" {
                let mut j = i + 1;
                while j < body.len() && !matches!(body[j].kind, TokenKind::LBrace) {
                    j += 1;
                }
                if let Some(close) = find_matching_brace(body, j) {
                    i = close + 1;
                    continue;
                }
            }
        }

        // 4. Child RSX element: `span { ... }`, `div { ... }`, `img { ... }`, etc.
        //    Note: `aria-label` on generic elements like `span`/`div` is ignored by
        //    browsers/NVDA under ARIA 1.2, so only non-hidden child text or
        //    `img { alt: ... }` satisfies this check.
        if let TokenKind::Ident(tag) = &body[i].kind
            && i + 1 < body.len()
            && matches!(body[i + 1].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(body, i + 1)
        {
            let child_body = &body[i + 2..close];
            if !is_aria_hidden(child_body)
                && ((tag == "img" && has_img_alt(child_body))
                    || element_has_accessible_child_text(child_body))
            {
                return true;
            }
            i = close + 1;
            continue;
        }

        // 5. Dynamic RSX child block `{ expr }`
        if matches!(body[i].kind, TokenKind::LBrace)
            && let Some(close) = find_matching_brace(body, i)
        {
            let block = &body[i + 1..close];
            if eval_rust_value_expr(block) {
                return true;
            }
            i = close + 1;
            continue;
        }

        i += 1;
    }
    false
}

/// Returns true if the attribute tokens inside `#[ ... ]` gate on `test`
/// (i.e. `cfg(test)` or `cfg(all(test, ...))`).
fn is_cfg_test_attr(attr_inner: &[Token]) -> bool {
    if attr_inner.len() < 4
        || !matches!(&attr_inner[0].kind, TokenKind::Ident(s) if s == "cfg")
        || !matches!(attr_inner[1].kind, TokenKind::LParen)
        || !matches!(attr_inner.last().map(|t| &t.kind), Some(TokenKind::RParen))
    {
        return false;
    }
    let cond = &attr_inner[2..attr_inner.len() - 1];
    // `#[cfg(test)]`
    if cond.len() == 1 && matches!(&cond[0].kind, TokenKind::Ident(s) if s == "test") {
        return true;
    }
    // `#[cfg(all(test, ...))]` (check top-level `test` argument inside `all(...)`)
    if cond.len() >= 3
        && matches!(&cond[0].kind, TokenKind::Ident(s) if s == "all")
        && matches!(cond[1].kind, TokenKind::LParen)
        && matches!(cond.last().map(|t| &t.kind), Some(TokenKind::RParen))
    {
        let args = &cond[2..cond.len() - 1];
        let mut depth = 0usize;
        for (idx, tok) in args.iter().enumerate() {
            match &tok.kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => depth = depth.saturating_sub(1),
                TokenKind::Ident(s)
                    if depth == 0
                        && s == "test"
                        && (idx == 0 || matches!(args[idx - 1].kind, TokenKind::Comma))
                        && (idx + 1 == args.len()
                            || matches!(args[idx + 1].kind, TokenKind::Comma)) =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

/// Strip `#[cfg(test)]` and `#[cfg(all(test, ...))]` items (modules, functions,
/// statements) from a token stream so only production UI code is audited.
fn strip_cfg_test_items(tokens: &[Token]) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if matches!(tokens[i].kind, TokenKind::Other('#'))
            && i + 1 < tokens.len()
            && matches!(tokens[i + 1].kind, TokenKind::LBracket)
            && let Some(attr_close) = find_matching_bracket(tokens, i + 1)
            && is_cfg_test_attr(&tokens[i + 2..attr_close])
        {
            let mut j = attr_close + 1;
            // Skip any stacked outer attributes (`#[allow(...)]`, `#[test]`, etc.)
            // immediately preceding the gated item.
            while j + 1 < tokens.len()
                && matches!(tokens[j].kind, TokenKind::Other('#'))
                && matches!(tokens[j + 1].kind, TokenKind::LBracket)
            {
                if let Some(next_close) = find_matching_bracket(tokens, j + 1) {
                    j = next_close + 1;
                } else {
                    break;
                }
            }
            // Skip through the annotated item's balanced `{ ... }` or top-level `;`
            // (tracking `()` and `[]` so `[u8; 32]` does not terminate early).
            let mut paren_depth = 0usize;
            let mut bracket_depth = 0usize;
            while j < tokens.len() {
                match tokens[j].kind {
                    TokenKind::LParen => paren_depth += 1,
                    TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                    TokenKind::LBracket => bracket_depth += 1,
                    TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                    TokenKind::LBrace if paren_depth == 0 && bracket_depth == 0 => {
                        if let Some(close) = find_matching_brace(tokens, j) {
                            j = close + 1;
                            // Handle `#[cfg(test)] if cond { ... } else { ... }`.
                            while matches!(
                                tokens.get(j).map(|t| &t.kind),
                                Some(TokenKind::Ident(kw)) if kw == "else"
                            ) {
                                j += 1;
                                while j < tokens.len()
                                    && !matches!(tokens[j].kind, TokenKind::LBrace)
                                {
                                    j += 1;
                                }
                                if let Some(ec) = find_matching_brace(tokens, j) {
                                    j = ec + 1;
                                } else {
                                    j = tokens.len();
                                    break;
                                }
                            }
                        } else {
                            j = tokens.len();
                        }
                        break;
                    }
                    TokenKind::Other(';') if paren_depth == 0 && bracket_depth == 0 => {
                        j += 1;
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

fn is_control_or_decl_keyword(tok: Option<&TokenKind>) -> bool {
    matches!(
        tok,
        Some(TokenKind::Ident(kw))
            if matches!(
                kw.as_str(),
                "if" | "while" | "match" | "in" | "return" | "else" | "for" | "let" | "struct"
                    | "enum" | "fn"
            )
    )
}

/// Audit a single Rust source string and return `(button_count, violations)`.
fn audit_source(file: &str, src: &str) -> (usize, Vec<ButtonViolation>) {
    let tokens = strip_cfg_test_items(&lex(src));
    let mut button_count = 0usize;
    let mut violations = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let prev = i
            .checked_sub(1)
            .and_then(|p| tokens.get(p))
            .map(|t| &t.kind);
        let is_button_el = matches!(&tokens[i].kind, TokenKind::Ident(s) if s == "button")
            && i + 1 < tokens.len()
            && matches!(tokens[i + 1].kind, TokenKind::LBrace)
            && !matches!(prev, Some(TokenKind::Colon | TokenKind::Other('.')))
            && !is_control_or_decl_keyword(prev);
        if is_button_el && let Some(close) = find_matching_brace(&tokens, i + 1) {
            button_count += 1;
            let body = &tokens[i + 2..close];
            if !has_direct_aria_name(body) && !element_has_accessible_child_text(body) {
                violations.push(ButtonViolation {
                    file: file.to_string(),
                    line: tokens[i].line,
                    reason: "button has no aria-label/aria-labelledby and no accessible text content (icon-only, symbol-only, or empty)"
                        .to_string(),
                });
            }
        }
        i += 1;
    }

    (button_count, violations)
}

/// Extract `mod <name>;` submodule declarations from a Rust file.
fn declared_submodules(src: &str) -> Vec<String> {
    let tokens = strip_cfg_test_items(&lex(src));
    let mut mods = Vec::new();
    let mut i = 0;
    while i + 2 < tokens.len() {
        if matches!(&tokens[i].kind, TokenKind::Ident(kw) if kw == "mod")
            && let TokenKind::Ident(name) = &tokens[i + 1].kind
            && matches!(tokens[i + 2].kind, TokenKind::Other(';'))
        {
            mods.push(name.clone());
            i += 3;
            continue;
        }
        i += 1;
    }
    mods
}

#[test]
fn scanner_catches_unlabelled_icon_symbol_and_empty_buttons() {
    let bad = r#"
        fn view() -> Element {
            rsx! {
                button { class: "icon-btn danger", title: "Remove contact", "✕" }
                button { class: "modal-x", onclick: close, "\u{2715}" }
                button { class: "fm-toggle", r#type: "button", role: "switch", "aria-checked": "{on}" }
                button { class: "icon-btn", span { "🗑" } }
                button { class: "icon-btn", "aria-label": "✕", "✕" }
                button { class: "icon-btn", "aria-label": "", "✕" }
                button { class: "icon-btn", "aria-label": "   ", "✕" }
                button { class: "icon-btn", "aria-label": None, "✕" }
                button { span { "aria-hidden": "true", "Save" } }
                button { span { aria_hidden: true, "Save" } }
                button { span { "aria-label": "Close", "✕" } }
                button { { rsx! { span { class: "icon", "✕" } } } }
                button { { rsx! { span { "aria-hidden": "true", "✕" } } } }
                button { { if expanded { "▾" } else { "▸" } } }
                button { if loading { "Loading" } else { "✕" } }
                button { if show_label { "Save" } }
                button { match mode { "a" => "✕", _ => "✕" } }
                button { class: ["icon-btn", "danger"].join(" "), "✕" }
                button { "\x20" }
                button { "\0" }
                button { {brand_logo()} }
            }
        }
    "#;
    let (count, violations) = audit_source("bad.rs", bad);
    assert_eq!(count, 21, "scanner must find all 21 bad buttons");
    assert_eq!(
        violations.len(),
        21,
        "every bad button must fail: {violations:?}"
    );

    let good = r##"
        // button { "✕" } inside a comment is ignored
        const IGNORED: &str = "button { \"✕\" }";
        const RAW_BYTES: &[u8] = br#"\"#;

        #[cfg(test)]
        fn helper_with_array_sig(k: [u8; 32]) {
            let _ = rsx! { button { "✕" } };
        }

        #[cfg(all(test, feature = "example-data"))]
        mod extra_tests {
            fn t() {
                let _ = rsx! { button { "✕" } };
            }
        }

        fn view(button: bool) -> Element {
            if button {
                let _ = 1;
            }
            rsx! {
                button { class: "icon-btn danger", title: "Remove contact Alice", "aria-label": "Remove contact Alice", span { "aria-hidden": "true", "✕" } }
                button { class: "modal-x", "aria-label": "Close dialog", span { "aria-hidden": "true", "✕" } }
                button { class: "modal-x", aria_label: "Close dialog", span { aria_hidden: true, "✕" } }
                button { class: "modal-x", "aria-labelledby": "dlg-title", span { "aria-hidden": "true", "✕" } }
                button { class: "fm-toggle", r#type: "button", role: "switch", "aria-label": "{label}", "aria-checked": "{on}" }
                button { class: "btn", "Save" }
                button { class: "btn", if saved { "Saved" } else { "Save" } }
                button { class: "btn", match mode { "a" => "Alpha", _ => "Beta" } }
                button { class: "btn", { rsx! { span { "Open" } } } }
                button { class: "btn", img { alt: "Open menu", src: "icon.svg" } }
            }
        }
    "##;
    let (good_count, good_violations) = audit_source("good.rs", good);
    assert_eq!(good_count, 10, "expected exactly 10 production buttons");
    assert!(
        good_violations.is_empty(),
        "labelled and text buttons must pass: {good_violations:?}"
    );
}

#[test]
fn mid_file_cfg_test_does_not_skip_subsequent_production_buttons() {
    let src = r#"
        #[cfg(test)]
        mod mid_tests {
            fn t(a: [u8; 4]) {
                let _ = rsx! { button { "✕" } };
            }
        }

        fn after_tests() -> Element {
            rsx! {
                button { "✕" }
            }
        }
    "#;
    let (count, violations) = audit_source("mid.rs", src);
    assert_eq!(count, 1);
    assert_eq!(violations.len(), 1);
}

#[test]
fn all_app_submodules_are_accounted_for_in_a11y_audit() {
    let app_src = AUDITED_UI_SOURCES
        .iter()
        .find(|(name, _)| *name == "ui/src/app.rs")
        .expect("app.rs must be in AUDITED_UI_SOURCES")
        .1;
    let mods = declared_submodules(app_src);
    assert!(
        !mods.is_empty(),
        "expected submodule declarations in ui/src/app.rs"
    );
    for m in mods {
        let audited_path = format!("ui/src/app/{m}.rs");
        let in_audited = AUDITED_UI_SOURCES.iter().any(|(p, _)| *p == audited_path);
        let in_non_rsx = NON_RSX_APP_MODULES.contains(&m.as_str());
        assert!(
            in_audited || in_non_rsx,
            "ui/src/app/{m}.rs is not listed in AUDITED_UI_SOURCES or NON_RSX_APP_MODULES in ui/src/a11y_audit.rs"
        );
    }
}

#[test]
fn every_ui_button_has_an_accessible_name_388() {
    let mut total_buttons = 0usize;
    let mut all_violations = Vec::new();
    for (file, src) in AUDITED_UI_SOURCES {
        let (count, violations) = audit_source(file, src);
        total_buttons += count;
        all_violations.extend(violations);
    }

    assert!(
        total_buttons >= 50,
        "audit scanned only {total_buttons} buttons; scanner may have drifted"
    );
    assert!(
        all_violations.is_empty(),
        "Found {} button(s) without an accessible name (freenet/mail#388):\n{}",
        all_violations.len(),
        all_violations
            .iter()
            .map(|v| format!("  {}:{}: {}", v.file, v.line, v.reason))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
