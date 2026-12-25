use crate::proto::JsonField;
use crate::sink::{fold, fold_case, fold_letter, is_json};

/// The most arrays and objects around a value. The condition matches a deeper document.
const MAX_DEPTH: usize = 128;

/// The condition `jsonFields` of a guard. It matches a document that has one of the
/// members at any depth, a body that is not one valid JSON document, and a NUL in a name
/// or in a value with a pattern.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JsonFields(Vec<Field>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Field {
    /// The result of [`fold`].
    name: String,
    /// Empty if each value matches.
    values: Vec<Pattern>,
}

/// A pattern in which `*` stands for any text and `?` for one character. The states of
/// its comparison with a text have one bit for each position in the pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pattern {
    text: Vec<char>,
    stars: u128,
}

impl JsonFields {
    /// Prepares the fields of a guard.
    #[must_use]
    pub fn new(fields: &[JsonField]) -> Self {
        let mut all = Vec::<Field>::new();
        for field in fields {
            let name: String = fold(&field.name).collect();
            // If a pattern is too long, the field matches with each value.
            let values: Option<Vec<_>> = field.values.iter().map(|v| Pattern::new(v)).collect();
            let values = values.unwrap_or_default();
            match all.iter_mut().find(|f| f.name == name) {
                Some(same) if same.values.is_empty() || values.is_empty() => same.values.clear(),
                Some(same) => same.values.extend(values),
                None => all.push(Field { name, values }),
            }
        }
        Self(all)
    }

    /// Reports whether the guard has no such condition.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reports whether the condition matches a request with this body. It matches if the
    /// evaluator does not have the complete body. `headers` are those of [`is_json`].
    #[must_use]
    pub fn matches<'a>(
        &self,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        body: Option<&[u8]>,
    ) -> bool {
        match body {
            Some([]) => false,
            Some(body) if is_json(headers) => {
                let mut scan = Scan::default();
                scan.push(self, body);
                scan.finish();
                scan.is_match()
            }
            _ => true,
        }
    }
}

impl Pattern {
    /// Returns `None` if the pattern has more positions than the bits of a state.
    fn new(pattern: &str) -> Option<Self> {
        let mut text: Vec<char> = pattern.chars().map(fold_case).collect();
        text.dedup_by(|a, b| *a == '*' && *b == '*');
        let is_star = |(at, c): (usize, &char)| u128::from(*c == '*') << at;
        (text.len() < u128::BITS as usize).then(|| Self {
            stars: text.iter().enumerate().map(is_star).sum(),
            text,
        })
    }

    fn start(&self) -> u128 {
        self.skip_stars(1)
    }

    fn next(&self, states: u128, c: char) -> u128 {
        let mut next = states & self.stars;
        let mut rest = states & !self.stars;
        while rest != 0 {
            let at = rest.trailing_zeros();
            rest &= rest - 1;
            if self
                .text
                .get(at as usize)
                .is_some_and(|p| *p == '?' || *p == c)
            {
                next |= 2 << at;
            }
        }
        self.skip_stars(next)
    }

    /// Adds the positions after a `*` that stands for no text.
    fn skip_stars(&self, states: u128) -> u128 {
        states | (states & self.stars) << 1
    }

    fn accepts(&self, states: u128) -> bool {
        states >> self.text.len() & 1 == 1
    }
}

/// Compares a JSON document with [`JsonFields`]. The document can come in parts, and the
/// necessary memory does not depend on its size.
#[derive(Clone, Debug, Default)]
pub struct Scan {
    state: State,
    /// For each open array and object, whether it is an object, and the field with the
    /// array as its value.
    open: Vec<(bool, Option<usize>)>,
    /// The field with the current value.
    field: Option<usize>,
    /// The current text is the name of a member.
    is_name: bool,
    /// The current text can still match.
    compares: bool,
    /// The folded start of the current name.
    name: String,
    /// The states of each pattern for the current value.
    states: Vec<u128>,
    /// The rest of `true`, `false`, or `null`.
    literal: &'static [u8],
    /// The first bytes of a character.
    bytes: [u8; 4],
    length: usize,
    /// The digits of a `\u` escape, and the first half of a surrogate pair.
    unit: u16,
    high: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum State {
    #[default]
    Value,
    /// A value, or the end of the array.
    FirstValue,
    Name,
    /// A name, or the end of the object.
    FirstName,
    Colon,
    /// A comma, or the end of the array or object.
    Next,
    Text,
    Escape,
    /// The number of digits that a `\u` escape still needs.
    Unicode(u8),
    Literal,
    Number(Number),
    /// The document is complete.
    End,
    /// A field matched, or the document is not valid.
    Match,
}

/// The last part of a number.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Number {
    Start,
    Minus,
    Zero,
    Integer,
    Point,
    Fraction,
    E,
    Sign,
    Exponent,
}

impl Number {
    fn next(self, byte: u8) -> Option<Self> {
        Some(match (self, byte) {
            (Self::Start, b'-') => Self::Minus,
            (Self::Start | Self::Minus, b'0') => Self::Zero,
            (Self::Start | Self::Minus, b'1'..=b'9') | (Self::Integer, b'0'..=b'9') => {
                Self::Integer
            }
            (Self::Zero | Self::Integer, b'.') => Self::Point,
            (Self::Point | Self::Fraction, b'0'..=b'9') => Self::Fraction,
            (Self::Zero | Self::Integer | Self::Fraction, b'e' | b'E') => Self::E,
            (Self::E, b'+' | b'-') => Self::Sign,
            (Self::E | Self::Sign | Self::Exponent, b'0'..=b'9') => Self::Exponent,
            _ => return None,
        })
    }

    fn is_complete(self) -> bool {
        matches!(
            self,
            Self::Zero | Self::Integer | Self::Fraction | Self::Exponent
        )
    }
}

impl Scan {
    /// Reads the next part of the document.
    pub fn push(&mut self, fields: &JsonFields, mut bytes: &[u8]) {
        while let [byte, rest @ ..] = bytes {
            if self.state == State::Match {
                return;
            }
            let is_idle = !self.compares && self.length == 0 && self.high.is_none();
            if self.state == State::Text && is_idle {
                let is_special = |b: &u8| matches!(b, b'"' | b'\\' | ..0x20);
                let end = bytes.iter().position(is_special).unwrap_or(bytes.len());
                let valid = match std::str::from_utf8(&bytes[..end]) {
                    Ok(_) => end,
                    // The rest of the last character can be in the next part.
                    Err(e) => e.valid_up_to(),
                };
                if valid > 0 {
                    bytes = &bytes[valid..];
                    continue;
                }
            }
            self.state = self.step(fields, *byte).unwrap_or(State::Match);
            bytes = rest;
        }
    }

    /// Reads the end of the document. An incomplete document matches.
    pub fn finish(&mut self) {
        let is_complete = match self.state {
            State::End => true,
            State::Number(number) => self.open.is_empty() && number.is_complete(),
            _ => false,
        };
        if !is_complete {
            self.state = State::Match;
        }
    }

    /// Reports whether the condition matches the parts until now.
    #[must_use]
    pub fn is_match(&self) -> bool {
        self.state == State::Match
    }

    /// Returns `None` if a field matches or the document is not valid.
    fn step(&mut self, fields: &JsonFields, byte: u8) -> Option<State> {
        Some(match (self.state, byte) {
            (State::Text, _) => return self.text(fields, byte),
            (State::Escape, b'u') => {
                self.unit = 0;
                State::Unicode(4)
            }
            (State::Escape, _) => {
                let c = match byte {
                    b'"' | b'\\' | b'/' => byte.into(),
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => return None,
                };
                self.character(fields, c)?
            }
            (State::Unicode(needed), _) => {
                self.unit = self.unit << 4 | char::from(byte).to_digit(16)? as u16;
                match needed {
                    1 => self.unit(fields)?,
                    _ => State::Unicode(needed - 1),
                }
            }
            (State::Literal, _) => {
                self.literal = self.literal.strip_prefix(&[byte])?;
                self.character(fields, byte.into());
                match self.literal {
                    [] => self.end_text(fields)?,
                    _ => State::Literal,
                }
            }
            (State::Number(number), _) => match number.next(byte) {
                Some(number) => State::Number(number),
                None if number.is_complete() => {
                    self.state = self.after_value();
                    return self.step(fields, byte);
                }
                None => return None,
            },
            (state, b' ' | b'\t' | b'\n' | b'\r') => state,
            (State::Value | State::FirstValue, b'"') => {
                self.start_value(fields);
                State::Text
            }
            (State::Value | State::FirstValue, b't' | b'f' | b'n') => {
                self.literal = match byte {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                self.start_value(fields);
                self.state = State::Literal;
                return self.step(fields, byte);
            }
            (State::Value | State::FirstValue, b'{' | b'[') => {
                if self.open.len() == MAX_DEPTH {
                    return None;
                }
                self.open.push((byte == b'{', self.field));
                match byte {
                    b'{' => State::FirstName,
                    _ => State::FirstValue,
                }
            }
            // One number can have more than one text, so each pattern matches it.
            (State::Value | State::FirstValue, b'-' | b'0'..=b'9') if self.field.is_none() => {
                State::Number(Number::Start.next(byte)?)
            }
            (State::FirstValue | State::Next, b']') => self.close(false)?,
            (State::FirstName | State::Next, b'}') => self.close(true)?,
            (State::FirstName | State::Name, b'"') => {
                self.is_name = true;
                self.compares = true;
                self.name.clear();
                State::Text
            }
            (State::Colon, b':') => State::Value,
            (State::Next, b',') => match *self.open.last()? {
                (true, _) => State::Name,
                (false, field) => {
                    self.field = field;
                    State::Value
                }
            },
            _ => return None,
        })
    }

    fn after_value(&self) -> State {
        if self.open.is_empty() {
            State::End
        } else {
            State::Next
        }
    }

    fn close(&mut self, object: bool) -> Option<State> {
        let (is_object, _) = self.open.pop()?;
        (is_object == object).then(|| self.after_value())
    }

    fn start_value(&mut self, fields: &JsonFields) {
        let patterns = self.field.map_or(&[][..], |f| &fields.0[f].values);
        self.states.clear();
        self.states.extend(patterns.iter().map(Pattern::start));
        self.compares = !patterns.is_empty();
        self.is_name = false;
    }

    fn text(&mut self, fields: &JsonFields, byte: u8) -> Option<State> {
        if self.high.is_some() && byte != b'\\' {
            return None;
        }
        if self.length == 0 && byte < 0x80 {
            return match byte {
                b'"' => self.end_text(fields),
                b'\\' => Some(State::Escape),
                ..0x20 => None,
                _ => self.character(fields, byte.into()),
            };
        }
        self.bytes[self.length] = byte;
        self.length += 1;
        match std::str::from_utf8(&self.bytes[..self.length]) {
            Ok(text) => {
                let c = text.chars().next()?;
                self.length = 0;
                self.character(fields, c)
            }
            // The character is not complete.
            Err(e) if e.error_len().is_none() => Some(State::Text),
            Err(_) => None,
        }
    }

    fn unit(&mut self, fields: &JsonFields) -> Option<State> {
        let high = self.high.take();
        match char::decode_utf16(high.into_iter().chain([self.unit])).next()? {
            Ok(c) => self.character(fields, c),
            Err(_) if high.is_none() && self.unit < 0xdc00 => {
                self.high = Some(self.unit);
                Some(State::Text)
            }
            Err(_) => None,
        }
    }

    /// Compares one character of a text.
    fn character(&mut self, fields: &JsonFields, c: char) -> Option<State> {
        // A server with strings of C reads only the part of a text before a NUL.
        let is_short = c == '\0' && (self.is_name || !self.states.is_empty());
        if self.high.is_some() || is_short {
            return None;
        }
        if self.compares && self.is_name {
            self.name.extend(fold_letter(c));
            let can_match = |f: &Field| f.name.starts_with(&self.name);
            self.compares = fields.0.iter().any(can_match);
        } else if self.compares && !is_ignored(c) {
            let c = fold_case(c);
            let patterns = self.field.map_or(&[][..], |f| &fields.0[f].values);
            self.compares = false;
            for (states, pattern) in self.states.iter_mut().zip(patterns) {
                *states = pattern.next(*states, c);
                self.compares |= *states != 0;
            }
        }
        Some(State::Text)
    }

    fn end_text(&mut self, fields: &JsonFields) -> Option<State> {
        if self.is_name {
            let same = |f: &Field| self.compares && f.name == self.name;
            self.field = fields.0.iter().position(same);
            let has_values = |f: usize| !fields.0[f].values.is_empty();
            return self.field.is_none_or(has_values).then_some(State::Colon);
        }
        let patterns = self.field.map_or(&[][..], |f| &fields.0[f].values);
        let mut states = self.states.iter().zip(patterns);
        let is_match = states.any(|(states, pattern)| pattern.accepts(*states));
        (!is_match).then(|| self.after_value())
    }
}

/// Parsers of URLs remove such characters, so a pattern is compared without them.
fn is_ignored(c: char) -> bool {
    c.is_whitespace() || c.is_control() || c == '\u{feff}'
}
