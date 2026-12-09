//! Lightweight VT/ANSI screen tail buffer for hosted CLI harnesses.
//!
//! Feeds Herdr's `detect::detect_agent_with_osc` with the live stripped screen
//! text and OSC 0/2 window title without pulling in a full TUI framework.

const MAX_RECENT_LINES: usize = 200;

#[derive(Debug, Default, Clone)]
pub struct ScreenBuffer {
    lines: Vec<String>,
    current_line: String,
    osc_title: String,
    osc_progress: String,
}

impl ScreenBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\x1b' => match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        // CSI sequence: consume parameter/intermediate bytes until final byte (0x40..=0x7E)
                        let mut params = String::new();
                        let mut final_ch = None;
                        for c in chars.by_ref() {
                            if ('@'..='~').contains(&c) {
                                final_ch = Some(c);
                                break;
                            }
                            params.push(c);
                        }
                        if matches!(final_ch, Some('H' | 'f' | 'E' | 'B')) {
                            self.commit_line();
                        } else if matches!(final_ch, Some('K')) && params == "2" {
                            self.current_line.clear();
                        }
                    }
                    Some(']') => {
                        chars.next();
                        // OSC sequence: `]<code>;<payload>(|\)`
                        let mut osc = String::new();
                        while let Some(c) = chars.next() {
                            if c == '\x07' {
                                break;
                            }
                            if c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                            osc.push(c);
                        }
                        if let Some((code, payload)) = osc.split_once(';') {
                            match code {
                                "0" | "2" => self.osc_title = payload.to_string(),
                                "9;4" => self.osc_progress = payload.to_string(),
                                _ => {}
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                },
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                        self.commit_line();
                    } else {
                        self.current_line.clear();
                    }
                }
                '\n' => {
                    self.commit_line();
                }
                '\x08' => {
                    self.current_line.pop();
                }
                c if c.is_control() && c != '\t' => {}
                c => {
                    self.current_line.push(c);
                }
            }
        }
    }

    fn commit_line(&mut self) {
        let line = std::mem::take(&mut self.current_line);
        self.lines.push(line);
        if self.lines.len() > MAX_RECENT_LINES {
            let overflow = self.lines.len() - MAX_RECENT_LINES;
            self.lines.drain(0..overflow);
        }
    }

    pub fn snapshot(&self) -> String {
        let mut out = self.lines.join("\n");
        if !self.current_line.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&self.current_line);
        }
        out
    }

    pub fn osc_title(&self) -> &str {
        &self.osc_title
    }

    pub fn osc_progress(&self) -> &str {
        &self.osc_progress
    }
}
