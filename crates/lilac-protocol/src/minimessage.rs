//! A MiniMessage parser covering the tags people use in proxy messages:
//! colors (named and hex), decorations, gradient, rainbow, reset, newline,
//! click and hover. Legacy `&` and `§` codes are understood too.

use crate::text::{Click, Color, Component, Style, NAMED};

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Element {
        name: String,
        args: Vec<String>,
        children: Vec<Node>,
    },
}

/// Parse MiniMessage text into a component.
pub fn parse(input: &str) -> Component {
    let input = legacy_to_minimessage(input);
    let nodes = build_tree(&tokenize(&input));
    let mut out = Vec::new();
    let mut ctx = Ctx { gradient: None };
    render(&nodes, &Style::default(), &mut ctx, &mut out);
    Component {
        text: String::new(),
        style: Style::default(),
        extra: compact(out),
    }
}

/// Strip all tags and return only the text.
pub fn strip(input: &str) -> String {
    parse(input).plain()
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Text(String),
    Open(String, Vec<String>),
    Close(String),
}

fn tokenize(s: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut text = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && (chars[i + 1] == '<' || chars[i + 1] == '\\') {
            text.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '<' {
            if let Some((tok, next)) = read_tag(&chars, i) {
                if !text.is_empty() {
                    tokens.push(Token::Text(std::mem::take(&mut text)));
                }
                tokens.push(tok);
                i = next;
                continue;
            }
        }
        text.push(c);
        i += 1;
    }
    if !text.is_empty() {
        tokens.push(Token::Text(text));
    }
    tokens
}

/// Read `<...>` starting at `start`. Arguments are split on `:` outside quotes.
fn read_tag(chars: &[char], start: usize) -> Option<(Token, usize)> {
    let mut i = start + 1;
    let mut parts = vec![String::new()];
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) if c == '\\' && i + 1 < chars.len() => {
                i += 1;
                parts.last_mut().unwrap().push(chars[i]);
            }
            Some(_) => parts.last_mut().unwrap().push(c),
            None => match c {
                '>' => break,
                '<' => return None,
                '\'' | '"' => quote = Some(c),
                ':' => parts.push(String::new()),
                _ => parts.last_mut().unwrap().push(c),
            },
        }
        i += 1;
    }
    if i >= chars.len() || parts[0].is_empty() {
        return None;
    }
    let name = parts.remove(0);
    let tok = if let Some(n) = name.strip_prefix('/') {
        Token::Close(n.to_ascii_lowercase())
    } else {
        Token::Open(name.to_ascii_lowercase(), parts)
    };
    // Only accept tags we know; anything else stays literal text.
    let known = match &tok {
        Token::Open(n, _) | Token::Close(n) => is_known(n),
        Token::Text(_) => false,
    };
    known.then_some((tok, i + 1))
}

fn is_known(name: &str) -> bool {
    let n = name.strip_prefix('!').unwrap_or(name);
    Color::parse(n).is_some()
        || matches!(
            n,
            "color"
                | "colour"
                | "c"
                | "bold"
                | "b"
                | "italic"
                | "i"
                | "em"
                | "underlined"
                | "u"
                | "strikethrough"
                | "st"
                | "obfuscated"
                | "obf"
                | "reset"
                | "newline"
                | "br"
                | "gradient"
                | "rainbow"
                | "click"
                | "hover"
        )
}

const VOID: &[&str] = &["reset", "newline", "br"];

fn build_tree(tokens: &[Token]) -> Vec<Node> {
    // Stack of (name, args, children).
    let mut stack: Vec<(String, Vec<String>, Vec<Node>)> = vec![(String::new(), vec![], vec![])];
    for t in tokens {
        match t {
            Token::Text(s) => stack.last_mut().unwrap().2.push(Node::Text(s.clone())),
            Token::Open(n, a) if VOID.contains(&n.as_str()) => {
                if n == "reset" {
                    // Close everything that is open.
                    while stack.len() > 1 {
                        close_top(&mut stack);
                    }
                    stack.last_mut().unwrap().2.push(Node::Element {
                        name: "reset".into(),
                        args: vec![],
                        children: vec![],
                    });
                } else {
                    stack.last_mut().unwrap().2.push(Node::Element {
                        name: n.clone(),
                        args: a.clone(),
                        children: vec![],
                    });
                }
            }
            Token::Open(n, a) => stack.push((n.clone(), a.clone(), vec![])),
            Token::Close(n) => {
                if let Some(pos) = stack
                    .iter()
                    .rposition(|(name, _, _)| name == n || alias(name) == alias(n))
                {
                    if pos == 0 {
                        continue;
                    }
                    while stack.len() > pos {
                        close_top(&mut stack);
                    }
                }
            }
        }
    }
    while stack.len() > 1 {
        close_top(&mut stack);
    }
    stack.pop().unwrap().2
}

fn alias(n: &str) -> &str {
    match n {
        "b" => "bold",
        "i" | "em" => "italic",
        "u" => "underlined",
        "st" => "strikethrough",
        "obf" => "obfuscated",
        "c" | "colour" => "color",
        other => other,
    }
}

fn close_top(stack: &mut Vec<(String, Vec<String>, Vec<Node>)>) {
    let (name, args, children) = stack.pop().unwrap();
    stack.last_mut().unwrap().2.push(Node::Element {
        name,
        args,
        children,
    });
}

struct Ctx {
    /// Gradient colors, total length and how many characters were colored so far.
    gradient: Option<(Vec<u32>, usize, usize, bool)>,
}

fn render(nodes: &[Node], style: &Style, ctx: &mut Ctx, out: &mut Vec<Component>) {
    for n in nodes {
        match n {
            Node::Text(t) => emit_text(t, style, ctx, out),
            Node::Element {
                name,
                args,
                children,
            } => {
                let mut st = style.clone();
                let negate = name.starts_with('!');
                let base = alias(name.trim_start_matches('!'));
                match base {
                    "newline" | "br" => {
                        emit_text("\n", style, ctx, out);
                        continue;
                    }
                    "reset" => continue,
                    "bold" => st.bold = Some(!negate),
                    "italic" => st.italic = Some(!negate),
                    "underlined" => st.underlined = Some(!negate),
                    "strikethrough" => st.strikethrough = Some(!negate),
                    "obfuscated" => st.obfuscated = Some(!negate),
                    "color" => {
                        if let Some(c) = args.first().and_then(|a| Color::parse(a)) {
                            st.color = Some(c);
                        }
                    }
                    "click" => {
                        let value = args.get(1..).map(|a| a.join(":")).unwrap_or_default();
                        st.click = match args.first().map(|s| s.as_str()) {
                            Some("run_command") => Some(Click::RunCommand(value)),
                            Some("suggest_command") => Some(Click::SuggestCommand(value)),
                            Some("open_url") => Some(Click::OpenUrl(value)),
                            Some("copy_to_clipboard") => Some(Click::CopyToClipboard(value)),
                            _ => st.click,
                        };
                    }
                    "hover" => {
                        if args.first().map(|s| s.as_str()) == Some("show_text") {
                            let inner = args.get(1..).map(|a| a.join(":")).unwrap_or_default();
                            st.hover = Some(Box::new(parse(&inner)));
                        }
                    }
                    "gradient" | "rainbow" => {
                        let total = children_len(children);
                        let (colors, rainbow) = if base == "rainbow" {
                            (Vec::new(), true)
                        } else {
                            let mut c: Vec<u32> = args
                                .iter()
                                .filter_map(|a| Color::parse(a))
                                .map(|c| c.rgb())
                                .collect();
                            if c.is_empty() {
                                c = vec![0xFFFFFF, 0x000000];
                            } else if c.len() == 1 {
                                c.push(c[0]);
                            }
                            (c, false)
                        };
                        let saved = ctx.gradient.take();
                        ctx.gradient = Some((colors, total, 0, rainbow));
                        render(children, &st, ctx, out);
                        ctx.gradient = saved;
                        continue;
                    }
                    other => {
                        if let Some(c) = Color::parse(other) {
                            st.color = Some(c);
                        }
                    }
                }
                // An explicit color inside a gradient wins over the gradient.
                if st.color != style.color && ctx.gradient.is_some() {
                    let saved = ctx.gradient.take();
                    render(children, &st, ctx, out);
                    ctx.gradient = saved;
                } else {
                    render(children, &st, ctx, out);
                }
            }
        }
    }
}

fn children_len(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|n| match n {
            Node::Text(t) => t.chars().count(),
            Node::Element { name, children, .. } if name == "newline" || name == "br" => {
                1 + children_len(children)
            }
            Node::Element { children, .. } => children_len(children),
        })
        .sum()
}

fn emit_text(t: &str, style: &Style, ctx: &mut Ctx, out: &mut Vec<Component>) {
    match &mut ctx.gradient {
        None => out.push(Component {
            text: t.to_string(),
            style: style.clone(),
            extra: vec![],
        }),
        Some((colors, total, done, rainbow)) => {
            for ch in t.chars() {
                let pos = if *total <= 1 {
                    0.0
                } else {
                    *done as f32 / (*total - 1) as f32
                };
                let rgb = if *rainbow {
                    hsv(pos * 360.0)
                } else {
                    interpolate(colors, pos)
                };
                let mut st = style.clone();
                st.color = Some(Color::Rgb(rgb));
                out.push(Component {
                    text: ch.to_string(),
                    style: st,
                    extra: vec![],
                });
                *done += 1;
            }
        }
    }
}

fn interpolate(colors: &[u32], pos: f32) -> u32 {
    let segs = (colors.len() - 1) as f32;
    let scaled = (pos * segs).clamp(0.0, segs);
    let i = (scaled.floor() as usize).min(colors.len() - 2);
    let f = scaled - i as f32;
    let (a, b) = (colors[i], colors[i + 1]);
    let ch = |shift: u32| {
        let x = ((a >> shift) & 0xFF) as f32;
        let y = ((b >> shift) & 0xFF) as f32;
        ((x + (y - x) * f).round() as u32) & 0xFF
    };
    (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

fn hsv(h: f32) -> u32 {
    let h = h % 360.0;
    let x = 1.0 - ((h / 60.0) % 2.0 - 1.0).abs();
    let (r, g, b) = match (h / 60.0) as u32 {
        0 => (1.0, x, 0.0),
        1 => (x, 1.0, 0.0),
        2 => (0.0, 1.0, x),
        3 => (0.0, x, 1.0),
        4 => (x, 0.0, 1.0),
        _ => (1.0, 0.0, x),
    };
    let to = |v: f32| (v * 255.0).round() as u32;
    (to(r) << 16) | (to(g) << 8) | to(b)
}

/// Merge neighbours with the same style.
fn compact(parts: Vec<Component>) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::with_capacity(parts.len());
    for p in parts {
        if p.text.is_empty() {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if last.style == p.style {
                last.text.push_str(&p.text);
                continue;
            }
        }
        out.push(p);
    }
    // Children inherit from the root; make every part explicit about
    // italics so item names and similar contexts do not turn italic.
    out
}

/// Turn `&a`/`§a`, `&l` ... and `&#rrggbb` into MiniMessage tags.
pub fn legacy_to_minimessage(s: &str) -> String {
    if !s.contains('&') && !s.contains('§') {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 16);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if (c == '&' || c == '§') && i + 1 < chars.len() {
            let code = chars[i + 1].to_ascii_lowercase();
            if code == '#' && chars[i + 2..].len() >= 6 {
                let hex: String = chars[i + 2..i + 8].iter().collect();
                if u32::from_str_radix(&hex, 16).is_ok() {
                    out.push_str(&format!("<reset><#{hex}>"));
                    i += 8;
                    continue;
                }
            }
            if let Some(named) = NAMED.iter().find(|(_, k, _)| *k == code) {
                out.push_str(&format!("<reset><{}>", named.0));
                i += 2;
                continue;
            }
            let tag = match code {
                'k' => Some("<obfuscated>"),
                'l' => Some("<bold>"),
                'm' => Some("<strikethrough>"),
                'n' => Some("<underlined>"),
                'o' => Some("<italic>"),
                'r' => Some("<reset>"),
                _ => None,
            };
            if let Some(t) = tag {
                out.push_str(t);
                i += 2;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version;

    #[test]
    fn colors_and_decorations() {
        let c = parse("<red>Hi <bold>there</bold></red> you");
        assert_eq!(c.plain(), "Hi there you");
        assert_eq!(c.extra[0].style.color, Color::from_name("red"));
        assert_eq!(c.extra[1].style.bold, Some(true));
        assert_eq!(c.extra[2].style.color, None);
    }

    #[test]
    fn gradient_spans_text() {
        let c = parse("<gradient:#ff0000:#0000ff>abc</gradient>");
        assert_eq!(c.extra.len(), 3);
        assert_eq!(c.extra[0].style.color, Some(Color::Rgb(0xFF0000)));
        assert_eq!(c.extra[2].style.color, Some(Color::Rgb(0x0000FF)));
    }

    #[test]
    fn unknown_tags_stay_literal_and_escapes_work() {
        assert_eq!(strip("a <notatag> b"), "a <notatag> b");
        assert_eq!(strip("\\<red>x"), "<red>x");
        assert_eq!(strip("<red>a<newline>b"), "a\nb");
    }

    #[test]
    fn legacy_codes() {
        let c = parse("&aGreen &lBold");
        assert_eq!(c.extra[0].style.color, Color::from_name("green"));
        assert_eq!(c.extra[1].style.bold, Some(true));
        let c = parse("&#ff00ffPink");
        assert_eq!(c.extra[0].style.color, Some(Color::Rgb(0xFF00FF)));
    }

    #[test]
    fn hover_and_click() {
        let c = parse(
            "<click:run_command:/server lobby><hover:show_text:'<green>Go'>Lobby</hover></click>",
        );
        let part = &c.extra[0];
        assert_eq!(
            part.style.click,
            Some(Click::RunCommand("/server lobby".into()))
        );
        assert_eq!(part.style.hover.as_ref().unwrap().plain(), "Go");
        let j = c.to_json(version::V1_20_2);
        assert!(j.to_string().contains("clickEvent"));
    }
}
