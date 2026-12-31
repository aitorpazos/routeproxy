use crate::{
    Action, Matcher, Rule, Source,
    config::{ApprovedExit, DirectMode, Feed, compile_regex, proxy_token},
};
use anyhow::{Context, Result, bail, ensure};
use regex_automata::{
    Input,
    dfa::{Automaton, StartKind, dense},
};
use std::{fmt::Write, time::UNIX_EPOCH};

pub(crate) fn import(text: &str, feed: &Feed, index: usize) -> Result<Source> {
    let mut parser = Parser::new(text.strip_prefix('\u{feff}').unwrap_or(text));
    parser.expect("function")?;
    parser.expect("FindProxyForURL")?;
    parser.expect("(")?;
    parser.expect("url")?;
    parser.expect(",")?;
    parser.expect("host")?;
    parser.expect(")")?;
    parser.expect("{")?;
    let mut rules = Vec::new();
    while parser.eat("if")? {
        ensure!(
            rules.len() < 256,
            "too many PAC branches at {}",
            parser.location(parser.pos)
        );
        parser.expect("(")?;
        let matcher = parser.condition()?;
        parser.expect(")")?;
        rules.push(parser.branch(matcher, feed, index, true)?);
        if parser.eat("else")? && !parser.peek("if")? {
            break;
        }
    }
    rules.push(parser.branch(Matcher::Always, feed, index, true)?);
    parser.expect("}")?;
    parser.eat(";")?;
    parser.skip()?;
    ensure!(
        parser.rest().is_empty(),
        "unexpected code at {}",
        parser.location(parser.pos)
    );
    Ok(Source {
        rules,
        expires: None,
    })
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }
    fn location(&self, pos: usize) -> String {
        let prefix = &self.text[..pos];
        let line = prefix.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
        let column = prefix
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        format!("line {line}, column {column}")
    }

    fn skip(&mut self) -> Result<()> {
        loop {
            let rest = self.rest();
            let bytes = rest
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
            self.pos += bytes;
            if self.rest().starts_with("//") {
                self.pos += self
                    .rest()
                    .find(['\n', '\r', '\u{2028}', '\u{2029}'])
                    .unwrap_or(self.rest().len());
            } else if let Some(comment) = self.rest().strip_prefix("/*") {
                let size = comment.find("*/").with_context(|| {
                    format!("unterminated comment at {}", self.location(self.pos))
                })?;
                self.pos += size + 4;
            } else {
                return Ok(());
            }
        }
    }

    fn peek(&mut self, token: &str) -> Result<bool> {
        self.skip()?;
        Ok(self.rest().strip_prefix(token).is_some_and(|suffix| {
            !token.starts_with(|c: char| c.is_ascii_alphabetic())
                || !suffix
                    .starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '\\'))
        }))
    }

    fn eat(&mut self, token: &str) -> Result<bool> {
        if self.peek(token)? {
            self.pos += token.len();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect(&mut self, token: &str) -> Result<()> {
        ensure!(
            self.eat(token)?,
            "expected {token:?} at {}",
            self.location(self.pos)
        );
        Ok(())
    }

    fn literal(&mut self) -> Result<&'a str> {
        self.skip()?;
        let pos = self.pos;
        let rest = self.rest().as_bytes();
        let quote = *rest
            .first()
            .filter(|&&b| matches!(b, b'\'' | b'"'))
            .with_context(|| format!("expected string literal at {}", self.location(pos)))?;
        for (i, &byte) in rest.iter().enumerate().skip(1) {
            if byte == quote {
                let value = &self.rest()[1..i];
                self.pos += i + 1;
                return Ok(value);
            }
            ensure!(
                (b' '..=b'~').contains(&byte) && byte != b'\\',
                "only printable ASCII without escapes is supported in PAC literals at {}",
                self.location(pos)
            );
        }
        bail!("unterminated string at {}", self.location(pos))
    }

    fn condition(&mut self) -> Result<Matcher> {
        let pos = self.pos;
        let r = (|| {
            if self.eat("host")? {
                if !self.eat("===")? {
                    self.expect("==")?;
                }
                return Ok(Matcher::Exact(self.literal()?.to_owned()));
            }
            let glob = if self.eat("dnsDomainIs")? {
                false
            } else if self.eat("shExpMatch")? {
                true
            } else {
                bail!(
                    "unsupported PAC predicate; use host equality, dnsDomainIs or host shExpMatch"
                );
            };
            self.expect("(")?;
            self.expect("host")?;
            self.expect(",")?;
            let value = self.literal()?;
            self.expect(")")?;
            ensure!(
                value.len() <= 253
                    && value.bytes().all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-')
                        || (glob && matches!(b, b'*' | b'?'))),
                "unsupported PAC suffix or glob (allow ASCII host characters and, for glob, '*' and '?')"
            );
            if !glob {
                return Ok(Matcher::RawSuffix(value.to_owned()));
            }
            let mut pattern = String::from("^");
            for char in value.chars() {
                match char {
                    '*' => pattern.push_str(".*"),
                    '?' => pattern.push('.'),
                    '.' => pattern.push_str("\\."),
                    c => pattern.push(c),
                }
            }
            pattern.push('$');
            compile_regex(&pattern).map(Matcher::Regex)
        })();
        r.with_context(|| format!("predicate at {}", self.location(pos)))
    }

    fn branch(
        &mut self,
        matcher: Matcher,
        feed: &Feed,
        index: usize,
        allow_block: bool,
    ) -> Result<Rule> {
        let block = allow_block && self.eat("{")?;
        self.skip()?;
        let pos = self.pos;
        self.expect("return")?;
        let after_return = self.pos;
        let value = self.literal()?;
        let literal_start = self.pos - value.len() - 2;
        ensure!(
            !self.text[after_return..literal_start].contains(['\n', '\r', '\u{2028}', '\u{2029}']),
            "line break after return at {}",
            self.location(pos)
        );
        ensure!(
            self.eat(";")? || self.peek("}")?,
            "expected semicolon at {}",
            self.location(self.pos)
        );
        if block {
            self.expect("}")?;
        }
        let (action, next_source) = alternatives(value, feed)
            .with_context(|| format!("result at {}", self.location(pos)))?;
        let line = self.text.as_bytes()[..pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        let id = format!("pac.sources[{}]:{line}", index + 1);
        Ok(Rule {
            matcher,
            action,
            id,
            next_source,
        })
    }
}

fn alternatives(value: &str, feed: &Feed) -> Result<(Action, bool)> {
    let value = value.trim();
    if value == "DIRECT" {
        return Ok((
            Action {
                exits: if feed.direct == DirectMode::Continue {
                    Vec::new()
                } else {
                    vec![feed.direct_exit.clone()]
                },
                skip: feed.direct == DirectMode::Skip,
            },
            feed.direct == DirectMode::Continue,
        ));
    }
    let mut selected: Vec<&ApprovedExit> = Vec::new();
    let mut tokens = value.split(';').map(str::trim).peekable();
    while let Some(token) = tokens.next() {
        ensure!(selected.len() < 16, "too many PAC alternatives");
        let e = if token == "DIRECT" {
            ensure!(
                !selected.is_empty() && tokens.peek().is_none(),
                "DIRECT must be the trailing alternative"
            );
            feed.fallback
                .as_ref()
                .context("trailing DIRECT requires explicit fallback_direct")?
        } else {
            let (key, _, _, _) = proxy_token(token)?;
            feed.map
                .get(&key)
                .context("PAC return uses an unmapped endpoint")?
        };
        ensure!(
            selected
                .first()
                .is_none_or(|first| same_dns_boundary(first, e)),
            "PAC alternatives cross DNS trust boundaries"
        );
        selected.push(e);
    }
    Ok((
        Action {
            exits: selected.into_iter().map(|e| e.exit.clone()).collect(),
            skip: false,
        },
        false,
    ))
}

fn same_dns_boundary(a: &ApprovedExit, b: &ApprovedExit) -> bool {
    if a.exit.kind == "android_vpn" || b.exit.kind == "android_vpn" {
        return a.exit.name == b.exit.name && a.exit.kind == b.exit.kind;
    }
    if a.exit.kind == "wireguard" || b.exit.kind == "wireguard" {
        return a.exit.name == b.exit.name && a.exit.kind == b.exit.kind;
    }
    if a.exit.kind == "iroh" || b.exit.kind == "iroh" {
        return a.exit.kind == b.exit.kind && a.exit.peer_id == b.exit.peer_id;
    }
    if a.exit.kind == b.exit.kind && a.exit.address == b.exit.address && a.exit.dns == b.exit.dns {
        return true;
    }
    a.trust.is_some() && a.trust == b.trust
}

const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-.";
const MAX_STATES: usize = 192;
const MAX_PROGRAM: usize = 512 * 1024;

// Export transitions on the canonical hostname alphabet only. A table walk avoids
// differences in regex dialects and exponential backtracking in a browser's JS engine.
fn transitions(pattern: &str) -> Result<Vec<Vec<i16>>> {
    let dfa = dense::Builder::new()
        .configure(
            dense::Config::new()
                .start_kind(StartKind::Unanchored)
                .minimize(true)
                .dfa_size_limit(Some(512 * 1024))
                .determinize_size_limit(Some(1024 * 1024)),
        )
        .build(pattern)?;
    let mut states = vec![dfa.start_state_forward(&Input::new(b""))?];
    let mut rows = Vec::new();
    while rows.len() < states.len() {
        let state = states[rows.len()];
        let mut row = vec![i16::from(dfa.is_match_state(dfa.next_eoi_state(state)))];
        for &byte in ALPHABET {
            let next = dfa.next_state(state, byte);
            ensure!(
                !dfa.is_quit_state(next),
                "regex can quit on the hostname alphabet"
            );
            row.push(if dfa.is_match_state(next) {
                -2
            } else if dfa.is_dead_state(next) {
                -1
            } else {
                let existing = states.iter().position(|&s| s == next);
                if let Some(i) = existing {
                    i as i16
                } else {
                    ensure!(states.len() < MAX_STATES, "PAC regex has too many states");
                    states.push(next);
                    (states.len() - 1) as i16
                }
            });
        }
        rows.push(row);
    }
    Ok(rows)
}

fn js_string(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

fn emit_rule(out: &mut String, rule: &Rule, feed: Option<usize>) -> Result<()> {
    let condition = match &rule.matcher {
        Matcher::Exact(s) => format!("h === {}", js_string(s)),
        Matcher::Suffix(s) => format!(
            "h === {} || tail(h, {})",
            js_string(s),
            js_string(&format!(".{s}"))
        ),
        Matcher::RawSuffix(s) => format!("tail(h, {})", js_string(s)),
        Matcher::Always => "true".to_owned(),
        Matcher::Cidr(_) => return Ok(()),
        Matcher::Regex(re) => {
            let table = transitions(re.as_str()).map_err(|_| anyhow::anyhow!("{} cannot be translated safely before a PAC skip; replace with exact/suffix or enable all_through", rule.id))?;
            format!("walk(h, {})", serde_json::to_string(&table)?)
        }
    };
    if rule.next_source {
        let source = feed.context("invalid PAC source rule")?;
        writeln!(out, "    if ({condition}) break feed{source};")?;
    } else {
        writeln!(
            out,
            "    if ({condition}) return {};",
            if rule.action.skip {
                "\"DIRECT\""
            } else {
                "proxy"
            }
        )?;
    }
    ensure!(
        out.len() <= MAX_PROGRAM,
        "PAC program exceeds size limit; simplify rules or enable all_through"
    );
    Ok(())
}

pub(crate) fn emit(
    local: &[Rule],
    sources: &[Source],
    default: &Action,
    advertised: &str,
    all_through: bool,
) -> Result<String> {
    let proxy = js_string(&format!("PROXY {advertised}"));
    let mut out = format!("function FindProxyForURL(url, host) {{\n    var proxy = {proxy};\n");
    let last_source_skip = sources
        .iter()
        .rposition(|s| s.rules.iter().any(|r| r.action.skip));
    let last_local_skip = local
        .iter()
        .rposition(|r| r.action.skip && !matches!(r.matcher, Matcher::Cidr(_)));
    if all_through || (!default.skip && last_source_skip.is_none() && last_local_skip.is_none()) {
        out.push_str("    return proxy;\n}\n");
        return Ok(out);
    }
    out.push_str(r#"    // Browsers provide a canonical URL host, never do DNS in this PAC.
    if (typeof host !== "string") return proxy;
    var h = host.toLowerCase();
    if (h.charAt(h.length - 1) === ".") h = h.slice(0, -1);
    if (!h || h.length > 253 || /[^a-z0-9.\-]/.test(h)) return proxy;
    var labels = h.split(".");
    for (var i = 0; i < labels.length; ++i) {
        var label = labels[i];
        if (!label || label.length > 63 || label.charAt(0) === "-" || label.slice(-1) === "-") return proxy;
        if (label.slice(2, 4) === "--" && label.slice(0, 4) !== "xn--") return proxy;
    }
    if (/^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels[labels.length - 1])) return proxy;
    function tail(s, suffix) { return s.length >= suffix.length && s.slice(s.length - suffix.length) === suffix; }
    function walk(s, rows) {
        var state = 0;
        for (var j = 0; j < s.length; ++j) {
            state = rows[state][1 + "abcdefghijklmnopqrstuvwxyz0123456789-.".indexOf(s.charAt(j))];
            if (state < 0) return state === -2;
        }
        return rows[state][0] === 1;
    }
"#);
    debug_assert_eq!(ALPHABET, b"abcdefghijklmnopqrstuvwxyz0123456789-.");
    for rule in local
        .iter()
        .take(if default.skip || last_source_skip.is_some() {
            local.len()
        } else {
            last_local_skip.map_or(0, |i| i + 1)
        })
    {
        emit_rule(&mut out, rule, None)?;
    }
    for (i, source) in sources.iter().enumerate().take(if default.skip {
        sources.len()
    } else {
        last_source_skip.map_or(0, |i| i + 1)
    }) {
        if let Some((_, until)) = source.expires {
            let until = until
                .duration_since(UNIX_EPOCH)
                .context("invalid PAC expiry")?
                .as_millis();
            writeln!(
                out,
                "    if (!((new Date()).getTime() < {until})) return proxy;"
            )?;
        }
        writeln!(out, "    feed{i}: {{")?;
        let limit = if default.skip || last_source_skip.is_some_and(|j| i < j) {
            source.rules.len()
        } else {
            source
                .rules
                .iter()
                .rposition(|rule| rule.action.skip)
                .map_or(0, |j| j + 1)
        };
        for rule in source.rules.iter().take(limit) {
            emit_rule(&mut out, rule, Some(i))?;
        }
        out.push_str("    }\n");
    }
    writeln!(
        out,
        "    return {};\n}}",
        if default.skip { "\"DIRECT\"" } else { "proxy" }
    )?;
    ensure!(
        out.len() <= MAX_PROGRAM,
        "PAC program exceeds size limit; simplify rules or enable all_through"
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_javascript_is_not_interpreted() {
        let feed = Feed {
            location: crate::fetch::Location::File("unused".into()),
            direct: DirectMode::Continue,
            map: Default::default(),
            direct_exit: crate::Exit {
                name: "local".into(),
                kind: "direct".into(),
                dns: "system".into(),
                address: None,
                peer_id: None,
            },
            fallback: None,
            max_age: None,
        };
        for body in [
            "if (dnsResolve(host)) return 'DIRECT'; return 'DIRECT';",
            "if (shExpMatch(url, '*')) return 'DIRECT'; return 'DIRECT';",
            "if (shExpMatch(host, '[a-z]*')) return 'DIRECT'; return 'DIRECT';",
            "if (host == 'a' || host == 'b') return 'DIRECT'; return 'DIRECT';",
            "if (host == 'only.test') return 'DIRECT';",
            "return 'DIR' + 'ECT';",
            "return /*\n*/ 'DIRECT';",
            "return 'DIRECT'; } unexpected(); {",
        ] {
            let error = import(
                &format!("function FindProxyForURL(url, host) {{\n{body}\n}}"),
                &feed,
                0,
            )
            .err()
            .unwrap();
            assert!(format!("{error:#}").contains("line "), "{body}: {error:#}");
        }
    }

    #[test]
    fn exported_regex_tables_match_rust_without_backtracking() {
        for pattern in [
            r"(^|\.)home\.test$",
            r"a|ab",
            r"(?i)Host",
            r"^(a|aa)+z$",
            r"[[:digit:]]{2}",
            r"^$",
            r"^.*$",
        ] {
            let re = compile_regex(pattern).unwrap();
            let table = transitions(pattern).unwrap();
            for h in [
                "home.test",
                "x.home.test",
                "nothome.test",
                "a",
                "ab",
                "zabz",
                "host.test",
                "99x",
                "",
                "aaaaaaaaaaaaaaaaaz",
                "aaaaaaaaaaaaaaaaat",
            ] {
                let mut state = 0;
                for b in h.bytes() {
                    state =
                        table[state as usize][1 + ALPHABET.iter().position(|&x| x == b).unwrap()];
                    if state < 0 {
                        break;
                    }
                }
                let result = if state < 0 {
                    state == -2
                } else {
                    table[state as usize][0] == 1
                };
                assert_eq!(result, re.is_match(h), "{pattern:?} on {h:?}");
            }
        }
    }
}
