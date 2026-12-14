//! Fake SMTP submission sink (RFC 6409 subset: EHLO, AUTH PLAIN, MAIL, RCPT,
//! DATA, RSET, NOOP, QUIT). It records each accepted message and refuses
//! MAIL before a successful AUTH, as a submission port does.
//!
//! A test can also make it refuse recipients or messages (`reject_rcpt`,
//! `fail_next_data`), close the connection at `DATA` (`drop_next_data`),
//! answer the end of the data late (`delay_next_data`),
//! advertise `STARTTLS` with a scripted answer (`starttls`; there is no TLS
//! here), and count `AUTH` attempts.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{Running, listen};

/// One message accepted after DATA. `data` has dot-stuffing undone and the
/// terminating `.` line removed; line ends are as the client sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    pub auth_user: String,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub data: Vec<u8>,
}

struct State {
    user: String,
    password: String,
    messages: Vec<Submitted>,
    /// RCPT address -> whole reply line(s) to send instead of 250.
    rcpt_replies: std::collections::HashMap<String, Vec<u8>>,
    /// Replies used, one each, at the end of the next DATAs instead of 250.
    data_replies: std::collections::VecDeque<Vec<u8>>,
    /// Next DATAs to answer by closing the connection.
    data_drops: usize,
    /// Delays used, one each, before the reply to the end of the next DATAs.
    data_delays: std::collections::VecDeque<std::time::Duration>,
    /// When set, EHLO offers STARTTLS and the command gets these bytes.
    starttls: Option<Vec<u8>>,
    auth_attempts: usize,
    sessions: usize,
}

pub struct FakeSmtp {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
    _running: Running,
}

impl FakeSmtp {
    pub async fn start(user: &str, password: &str) -> Self {
        let state = Arc::new(Mutex::new(State {
            user: user.into(),
            password: password.into(),
            messages: Vec::new(),
            rcpt_replies: Default::default(),
            data_replies: Default::default(),
            data_delays: Default::default(),
            data_drops: 0,
            starttls: None,
            auth_attempts: 0,
            sessions: 0,
        }));
        let shared = state.clone();
        let (addr, running) = listen(move |s| session(s, shared.clone())).await;
        Self {
            addr,
            state,
            _running: running,
        }
    }

    pub fn messages(&self) -> Vec<Submitted> {
        self.state.lock().unwrap().messages.clone()
    }

    /// Answer `RCPT TO:<addr>` with `reply` (e.g. `550 5.1.1 no such user`).
    pub fn reject_rcpt(&self, addr: &str, reply: &str) {
        self.state
            .lock()
            .unwrap()
            .rcpt_replies
            .insert(addr.into(), format!("{reply}\r\n").into_bytes());
    }

    /// Take `RCPT TO:<addr>` again (undo [`Self::reject_rcpt`]).
    pub fn accept_rcpt(&self, addr: &str) {
        self.state.lock().unwrap().rcpt_replies.remove(addr);
    }

    /// Answer the end of the next DATA with `reply` and drop that message.
    pub fn fail_next_data(&self, reply: &str) {
        self.state
            .lock()
            .unwrap()
            .data_replies
            .push_back(format!("{reply}\r\n").into_bytes());
    }

    /// Close the connection at the next `DATA` command, with no reply and
    /// no message taken.
    pub fn drop_next_data(&self) {
        self.state.lock().unwrap().data_drops += 1;
    }

    /// Take the next message, then wait `delay` before answering the end of
    /// its data. The message is recorded whether or not the client waits.
    pub fn delay_next_data(&self, delay: std::time::Duration) {
        self.state.lock().unwrap().data_delays.push_back(delay);
    }

    /// Offer STARTTLS; the command is answered with `raw` as is.
    pub fn starttls(&self, raw: &[u8]) {
        self.state.lock().unwrap().starttls = Some(raw.to_vec());
    }

    /// AUTH commands seen, successful or not.
    pub fn auth_attempts(&self) -> usize {
        self.state.lock().unwrap().auth_attempts
    }

    /// Connections accepted.
    pub fn sessions(&self) -> usize {
        self.state.lock().unwrap().sessions
    }
}

const MAX_DATA: usize = 16 * 1024 * 1024;

async fn session(stream: TcpStream, state: Arc<Mutex<State>>) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    let mut auth: Option<String> = None;
    let mut from: Option<String> = None;
    let mut rcpts: Vec<String> = Vec::new();
    state.lock().unwrap().sessions += 1;
    if w.write_all(b"220 fake.smtp ESMTP ready\r\n").await.is_err() {
        return;
    }
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let cmd = line.trim_end_matches(['\r', '\n']);
        let upper = cmd.to_ascii_uppercase();
        if upper.starts_with("AUTH ") {
            state.lock().unwrap().auth_attempts += 1;
        }
        let owned: Vec<u8>;
        let reply: &[u8] = if upper.starts_with("EHLO ") {
            if state.lock().unwrap().starttls.is_some() {
                b"250-fake.smtp\r\n250-STARTTLS\r\n250-AUTH PLAIN\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n"
            } else {
                b"250-fake.smtp\r\n250-AUTH PLAIN\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES\r\n"
            }
        } else if upper == "STARTTLS" && state.lock().unwrap().starttls.is_some() {
            owned = state.lock().unwrap().starttls.clone().unwrap();
            &owned
        } else if upper.starts_with("AUTH ") && auth.is_some() {
            b"503 5.5.1 already authenticated\r\n"
        } else if upper.starts_with("AUTH PLAIN") {
            let initial = match cmd.get(10..).map(str::trim).filter(|s| !s.is_empty()) {
                Some(ir) => ir.to_string(),
                None => {
                    if w.write_all(b"334 \r\n").await.is_err() {
                        return;
                    }
                    let mut ir = String::new();
                    if r.read_line(&mut ir).await.unwrap_or(0) == 0 {
                        return;
                    }
                    ir.trim_end().to_string()
                }
            };
            let st = state.lock().unwrap();
            let creds = B64.decode(initial).ok().and_then(|b| {
                let parts: Vec<&[u8]> = b.split(|c| *c == 0).collect();
                match parts.as_slice() {
                    [_, u, p] => Some((String::from_utf8(u.to_vec()).ok()?, p.to_vec())),
                    _ => None,
                }
            });
            match creds {
                Some((u, p)) if u == st.user && p == st.password.as_bytes() => {
                    auth = Some(u);
                    b"235 2.7.0 authenticated\r\n"
                }
                _ => b"535 5.7.8 authentication failed\r\n",
            }
        } else if upper.starts_with("MAIL FROM:") {
            if auth.is_none() {
                b"530 5.7.0 authentication required\r\n"
            } else {
                from = Some(path(&cmd[10..]));
                rcpts.clear();
                b"250 2.1.0 ok\r\n"
            }
        } else if upper.starts_with("RCPT TO:") {
            if from.is_none() {
                b"503 5.5.1 MAIL first\r\n"
            } else {
                let to = path(&cmd[8..]);
                match state.lock().unwrap().rcpt_replies.get(&to) {
                    Some(r) => {
                        owned = r.clone();
                    }
                    None => {
                        rcpts.push(to);
                        owned = b"250 2.1.5 ok\r\n".to_vec();
                    }
                }
                &owned
            }
        } else if upper == "DATA" {
            {
                let mut st = state.lock().unwrap();
                if st.data_drops > 0 {
                    st.data_drops -= 1;
                    return;
                }
            }
            if rcpts.is_empty() {
                b"503 5.5.1 RCPT first\r\n"
            } else {
                if w.write_all(b"354 end with <CRLF>.<CRLF>\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let Some(data) = read_data(&mut r).await else {
                    return;
                };
                let rcpt_to = std::mem::take(&mut rcpts);
                let mail_from = from.take().unwrap_or_default();
                let delay = {
                    let mut st = state.lock().unwrap();
                    match st.data_replies.pop_front() {
                        Some(r) => owned = r,
                        None => {
                            st.messages.push(Submitted {
                                auth_user: auth.clone().unwrap_or_default(),
                                mail_from,
                                rcpt_to,
                                data,
                            });
                            owned = b"250 2.0.0 queued\r\n".to_vec();
                        }
                    }
                    st.data_delays.pop_front()
                };
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                &owned
            }
        } else if upper == "RSET" {
            from = None;
            rcpts.clear();
            b"250 2.0.0 ok\r\n"
        } else if upper == "NOOP" {
            b"250 2.0.0 ok\r\n"
        } else if upper == "QUIT" {
            let _ = w.write_all(b"221 2.0.0 bye\r\n").await;
            return;
        } else {
            b"502 5.5.2 command not recognised\r\n"
        };
        if w.write_all(reply).await.is_err() {
            return;
        }
    }
}

/// `<addr> [params]` -> `addr`.
fn path(arg: &str) -> String {
    let arg = arg.trim();
    let end = arg.find('>').map_or(arg.len(), |i| i + 1);
    arg[..end]
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

async fn read_data<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut *r)
            .take(MAX_DATA as u64)
            .read_until(b'\n', &mut line)
            .await
            .ok()?
            == 0
        {
            return None;
        }
        if line == b".\r\n" || line == b".\n" {
            return Some(data);
        }
        let body = line.strip_prefix(b".").unwrap_or(&line);
        data.extend_from_slice(body);
        if data.len() > MAX_DATA {
            return None;
        }
    }
}
