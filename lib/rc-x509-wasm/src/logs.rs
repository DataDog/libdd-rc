// Copyright 2026-Present Datadog, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Console logging for the client library, bridged to the JS host.
//!
//! The client library emits its logs (including the connection ID once the
//! handshake completes) through `tracing`. On the web no subscriber exists by
//! default, so nothing is printed; [`init_console_logs`] installs a
//! subscriber that writes to the JS console (`console.log` / `console.error`).
//!
//! Timestamps are omitted: the standard-library clock is unimplemented on
//! `wasm32-unknown-unknown`, and the JS host can timestamp console lines
//! itself.

use std::io::Write;

use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::{MakeWriter, SubscriberBuilder};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

// The JS console functions, declared by hand to avoid pulling in web-sys
// (which does not exist in Node).
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn log(message: &str);

    #[wasm_bindgen(js_namespace = console)]
    fn error(message: &str);
}

/// A writer that forwards complete lines to the JS console.
struct ConsoleWriter {
    /// Bytes buffered until the next newline.
    line: String,
    /// True to use console.error instead of console.log.
    error: bool,
}

impl Write for ConsoleWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // The fmt layer writes whole lines, but be defensive about partial
        // writes anyway: buffer until a newline is seen.
        let mut consumed = 0;
        for chunk in buf.split_inclusive(|b| *b == b'\n') {
            if chunk.last() == Some(&b'\n') {
                self.line
                    .push_str(&String::from_utf8_lossy(&chunk[..chunk.len() - 1]));

                if self.error {
                    error(&self.line);
                } else {
                    log(&self.line);
                }
                self.line.clear();
            } else {
                self.line.push_str(&String::from_utf8_lossy(chunk));
            }
            consumed += chunk.len();
        }
        Ok(consumed)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Flush any trailing partial line.
        if !self.line.is_empty() {
            log(&self.line);
            self.line.clear();
        }
        Ok(())
    }
}

/// Produce console writers for `tracing_subscriber::fmt`.
#[derive(Clone, Copy, Default)]
struct ConsoleMaker;

impl<'a> MakeWriter<'a> for ConsoleMaker {
    type Writer = ConsoleWriter;

    fn make_writer(&'a self) -> Self::Writer {
        ConsoleWriter {
            line: String::new(),
            error: false,
        }
    }
}

/// Install a console-log subscriber for the client library's `tracing` output.
///
/// `level` is one of `trace`, `debug`, `info`, `warn` or `error` (see
/// `tracing::level_filters::LevelFilter`). Call this before constructing an
/// [`RcX509Client`](crate::RcX509Client) to capture the handshake logs —
/// notably the `connection_id` logged when the handshake completes, which the
/// JS host needs to register itself with a Magic Tunnel service.
///
/// No timestamps are written (the std clock is unimplemented on
/// wasm32-unknown-unknown); prefix console lines with host-side time if
/// needed. Only the first call has an effect.
#[wasm_bindgen]
pub fn init_console_logs(level: &str) -> Result<(), JsError> {
    let level = level.trim();
    let level: LevelFilter = level.parse().map_err(|_| {
        JsError::new(&format!(
            "unknown log level: {level} (expected trace/debug/info/warn/error)"
        ))
    })?;

    let builder = SubscriberBuilder::default()
        // The std clock is unimplemented on wasm32-unknown-unknown.
        .without_time()
        .with_max_level(level)
        .with_writer(ConsoleMaker)
        .with_ansi(false);

    // ANSI escape sequences would render as garbage in the JS console; the
    // level prefix is still emitted.
    tracing::subscriber::set_global_default(builder.finish())
        .map_err(|_| JsError::new("a tracing subscriber is already installed"))
}
