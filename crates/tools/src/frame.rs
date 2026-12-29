use std::{io, mem};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

pub(crate) enum Frame {
    Line(Vec<u8>),
    /// The line exceeded the limit; its bytes were discarded.
    TooLong,
}

/// Newline-delimited frames with a bounded line length.
pub(crate) struct Frames<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
    limit: usize,
    overflow: bool,
}

impl<R: AsyncRead + Unpin> Frames<R> {
    pub(crate) fn new(reader: R, limit: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            line: Vec::new(),
            limit,
            overflow: false,
        }
    }

    /// Cancel safe: a partially read line stays in `self`.
    pub(crate) async fn next(&mut self) -> io::Result<Option<Frame>> {
        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                let pending = self.overflow || !self.line.is_empty();
                return Ok(pending.then(|| self.take()));
            }
            let newline = chunk.iter().position(|&byte| byte == b'\n');
            let length = newline.unwrap_or(chunk.len());
            if !self.overflow {
                if self.line.len() + length > self.limit {
                    self.overflow = true;
                    self.line = Vec::new();
                } else {
                    self.line.extend_from_slice(&chunk[..length]);
                }
            }
            self.reader.consume(length + usize::from(newline.is_some()));
            if newline.is_some() {
                return Ok(Some(self.take()));
            }
        }
    }

    fn take(&mut self) -> Frame {
        if mem::take(&mut self.overflow) {
            Frame::TooLong
        } else {
            Frame::Line(mem::take(&mut self.line))
        }
    }
}
