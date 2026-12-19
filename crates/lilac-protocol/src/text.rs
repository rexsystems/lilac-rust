//! Chat components and how each protocol version wants them encoded.

use crate::nbt::Tag;
use crate::version::{self, ProtocolVersion};
use serde_json::{json, Map, Value};

/// The 16 classic chat colors, in legacy code order (0-9, a-f).
pub const NAMED: [(&str, char, u32); 16] = [
    ("black", '0', 0x000000),
    ("dark_blue", '1', 0x0000AA),
    ("dark_green", '2', 0x00AA00),
    ("dark_aqua", '3', 0x00AAAA),
    ("dark_red", '4', 0xAA0000),
    ("dark_purple", '5', 0xAA00AA),
    ("gold", '6', 0xFFAA00),
    ("gray", '7', 0xAAAAAA),
    ("dark_gray", '8', 0x555555),
    ("blue", '9', 0x5555FF),
    ("green", 'a', 0x55FF55),
    ("aqua", 'b', 0x55FFFF),
    ("red", 'c', 0xFF5555),
    ("light_purple", 'd', 0xFF55FF),
    ("yellow", 'e', 0xFFFF55),
    ("white", 'f', 0xFFFFFF),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Named(u8),
    Rgb(u32),
}

impl Color {
    pub fn from_name(name: &str) -> Option<Color> {
        let name = name.to_ascii_lowercase();
        let name = match name.as_str() {
            "grey" => "gray",
            "dark_grey" => "dark_gray",
            other => other,
        };
        NAMED
            .iter()
            .position(|(n, _, _)| *n == name)
            .map(|i| Color::Named(i as u8))
    }

    pub fn from_hex(s: &str) -> Option<Color> {
        let s = s.strip_prefix('#')?;
        if s.len() != 6 {
            return None;
        }
        u32::from_str_radix(s, 16).ok().map(Color::Rgb)
    }

    pub fn parse(s: &str) -> Option<Color> {
        Self::from_hex(s).or_else(|| Self::from_name(s))
    }

    pub fn rgb(self) -> u32 {
        match self {
            Color::Named(i) => NAMED[i as usize].2,
            Color::Rgb(v) => v,
        }
    }

    /// Closest of the 16 classic colors (for clients older than 1.16).
    pub fn nearest_named(self) -> u8 {
        match self {
            Color::Named(i) => i,
            Color::Rgb(v) => {
                let (r, g, b) = (
                    (v >> 16) as i32 & 0xFF,
                    (v >> 8) as i32 & 0xFF,
                    v as i32 & 0xFF,
                );
                (0..16u8)
                    .min_by_key(|i| {
                        let c = NAMED[*i as usize].2;
                        let (cr, cg, cb) = (
                            (c >> 16) as i32 & 0xFF,
                            (c >> 8) as i32 & 0xFF,
                            c as i32 & 0xFF,
                        );
                        (r - cr).pow(2) + (g - cg).pow(2) + (b - cb).pow(2)
                    })
                    .unwrap()
            }
        }
    }

    fn to_string_for(self, v: ProtocolVersion) -> String {
        match self {
            Color::Named(i) => NAMED[i as usize].0.to_string(),
            Color::Rgb(c) if v >= version::V1_16 => format!("#{c:06X}"),
            c => NAMED[c.nearest_named() as usize].0.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Style {
    pub color: Option<Color>,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub underlined: Option<bool>,
    pub strikethrough: Option<bool>,
    pub obfuscated: Option<bool>,
    pub click: Option<Click>,
    pub hover: Option<Box<Component>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Click {
    RunCommand(String),
    SuggestCommand(String),
    OpenUrl(String),
    CopyToClipboard(String),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Component {
    pub text: String,
    pub style: Style,
    pub extra: Vec<Component>,
}

impl Component {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            text: s.into(),
            ..Default::default()
        }
    }

    /// Text without any formatting.
    pub fn plain(&self) -> String {
        let mut s = self.text.clone();
        for e in &self.extra {
            s.push_str(&e.plain());
        }
        s
    }

    /// JSON value for this version (1.8 to 1.20.2 send this as a string).
    pub fn to_json(&self, v: ProtocolVersion) -> Value {
        let mut m = Map::new();
        m.insert("text".into(), Value::String(self.text.clone()));
        let st = &self.style;
        if let Some(c) = st.color {
            m.insert("color".into(), Value::String(c.to_string_for(v)));
        }
        for (k, val) in [
            ("bold", st.bold),
            ("italic", st.italic),
            ("underlined", st.underlined),
            ("strikethrough", st.strikethrough),
            ("obfuscated", st.obfuscated),
        ] {
            if let Some(b) = val {
                m.insert(k.into(), Value::Bool(b));
            }
        }
        let snake = v >= version::V1_21_5;
        if let Some(click) = &st.click {
            let (action, value) = match click {
                Click::RunCommand(s) => ("run_command", s),
                Click::SuggestCommand(s) => ("suggest_command", s),
                Click::OpenUrl(s) => ("open_url", s),
                Click::CopyToClipboard(s) => ("copy_to_clipboard", s),
            };
            if snake {
                let field = match click {
                    Click::RunCommand(_) | Click::SuggestCommand(_) => "command",
                    Click::OpenUrl(_) => "url",
                    Click::CopyToClipboard(_) => "value",
                };
                m.insert(
                    "click_event".into(),
                    json!({ "action": action, field: value }),
                );
            } else {
                m.insert(
                    "clickEvent".into(),
                    json!({ "action": action, "value": value }),
                );
            }
        }
        if let Some(h) = &st.hover {
            let inner = h.to_json(v);
            if snake {
                m.insert(
                    "hover_event".into(),
                    json!({ "action": "show_text", "value": inner }),
                );
            } else if v >= version::V1_16 {
                m.insert(
                    "hoverEvent".into(),
                    json!({ "action": "show_text", "contents": inner }),
                );
            } else {
                m.insert(
                    "hoverEvent".into(),
                    json!({ "action": "show_text", "value": inner }),
                );
            }
        }
        if !self.extra.is_empty() {
            m.insert(
                "extra".into(),
                Value::Array(self.extra.iter().map(|e| e.to_json(v)).collect()),
            );
        }
        Value::Object(m)
    }

    pub fn to_json_string(&self, v: ProtocolVersion) -> String {
        self.to_json(v).to_string()
    }

    /// NBT form used from 1.20.3.
    pub fn to_nbt(&self, v: ProtocolVersion) -> Tag {
        json_to_nbt(&self.to_json(v))
    }

    /// Encode as the protocol's "text component" field for play/configuration packets.
    pub fn write_field(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        use crate::buf::Writer;
        if v >= version::V1_20_3 {
            self.to_nbt(v).write_network(out);
        } else {
            out.put_string(&self.to_json_string(v));
        }
    }

    /// Text with legacy section-sign codes, for places that still want them.
    pub fn to_legacy(&self) -> String {
        let mut out = String::new();
        self.legacy_into(&Style::default(), &mut out);
        out
    }

    fn legacy_into(&self, parent: &Style, out: &mut String) {
        let st = merge(parent, &self.style);
        if !self.text.is_empty() {
            if let Some(c) = st.color {
                out.push('§');
                out.push(NAMED[c.nearest_named() as usize].1);
            } else {
                out.push_str("§r");
            }
            for (on, code) in [
                (st.obfuscated, 'k'),
                (st.bold, 'l'),
                (st.strikethrough, 'm'),
                (st.underlined, 'n'),
                (st.italic, 'o'),
            ] {
                if on == Some(true) {
                    out.push('§');
                    out.push(code);
                }
            }
            out.push_str(&self.text);
        }
        for e in &self.extra {
            e.legacy_into(&st, out);
        }
    }
}

/// Style a child ends up with when inheriting from `parent`.
pub fn merge(parent: &Style, child: &Style) -> Style {
    Style {
        color: child.color.or(parent.color),
        bold: child.bold.or(parent.bold),
        italic: child.italic.or(parent.italic),
        underlined: child.underlined.or(parent.underlined),
        strikethrough: child.strikethrough.or(parent.strikethrough),
        obfuscated: child.obfuscated.or(parent.obfuscated),
        click: child.click.clone().or_else(|| parent.click.clone()),
        hover: child.hover.clone().or_else(|| parent.hover.clone()),
    }
}

fn json_to_nbt(v: &Value) -> Tag {
    match v {
        Value::Object(m) => {
            Tag::Compound(m.iter().map(|(k, v)| (k.clone(), json_to_nbt(v))).collect())
        }
        Value::Array(a) => Tag::List(a.iter().map(json_to_nbt).collect()),
        Value::Bool(b) => Tag::Byte(*b as i8),
        Value::String(s) => Tag::String(s.clone()),
        Value::Number(n) => Tag::String(n.to_string()),
        Value::Null => Tag::String(String::new()),
    }
}

/// Visible text of a JSON text component.
pub fn json_plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(json_plain).collect(),
        Value::Object(m) => {
            let mut s = String::new();
            if let Some(t) = m.get("text").and_then(|t| t.as_str()) {
                s.push_str(t);
            } else if let Some(t) = m.get("translate").and_then(|t| t.as_str()) {
                s.push_str(t);
            }
            if let Some(extra) = m.get("extra") {
                s.push_str(&json_plain(extra));
            }
            s
        }
        _ => String::new(),
    }
}

/// Visible text of a component field as found in a packet (JSON string or NBT).
pub fn field_plain(r: &mut crate::Reader, v: ProtocolVersion, json_string: bool) -> String {
    if v >= version::V1_20_3 && !json_string {
        crate::nbt::component_text(r).unwrap_or_default()
    } else {
        match r.string(262144) {
            Ok(s) => serde_json::from_str::<Value>(s)
                .map(|j| json_plain(&j))
                .unwrap_or_else(|_| s.to_string()),
            Err(_) => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_downsamples_for_old_clients() {
        let mut c = Component::text("hi");
        c.style.color = Some(Color::Rgb(0xFF5555));
        assert_eq!(c.to_json(version::V1_8)["color"], "red");
        assert_eq!(c.to_json(version::V1_16)["color"], "#FF5555");
    }

    #[test]
    fn click_format_changes_in_1_21_5() {
        let mut c = Component::text("x");
        c.style.click = Some(Click::RunCommand("/server lobby".into()));
        assert_eq!(
            c.to_json(version::V1_21_4)["clickEvent"]["value"],
            "/server lobby"
        );
        assert_eq!(
            c.to_json(version::V1_21_5)["click_event"]["command"],
            "/server lobby"
        );
    }
}
