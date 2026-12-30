use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{BufRead, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

pub const DEFAULT_SOCKET_PATH: &str = "/run/straylightd.sock";
pub const PROTOCOL_VERSION: u32 = 1;
pub const INTERFACE_NAME: &str = "org.freeside.straylight";
pub const MAX_REQUEST_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_REPLY_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub const INTERFACE_DESCRIPTION: &str =
    include_str!("../../../varlink/org.freeside.straylight.varlink");

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VarlinkRequest {
    pub method: String,
    #[serde(default)]
    pub parameters: serde_json::Value,
    #[serde(default)]
    pub more: bool,
    #[serde(default)]
    pub oneway: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VarlinkReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continues: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn send_fd(stream: &UnixStream, fd: BorrowedFd<'_>) -> Result<(), String> {
    let fds = [fd];
    let mut cmsg_space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut anc = SendAncillaryBuffer::new(&mut cmsg_space);
    if !anc.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err("Failed to encode SCM_RIGHTS ancillary buffer".to_string());
    }
    let marker = *b"F";
    let iov = [IoSlice::new(&marker)];
    sendmsg(stream, &iov, &mut anc, SendFlags::empty())
        .map_err(|e| format!("sendmsg(SCM_RIGHTS) failed: {}", e))?;
    Ok(())
}

pub fn recv_fd(stream: &UnixStream) -> Result<OwnedFd, String> {
    let mut marker = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut marker)];
    let mut cmsg_space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
    let res = recvmsg(stream, &mut iov, &mut anc, RecvFlags::CMSG_CLOEXEC)
        .map_err(|e| format!("recvmsg(SCM_RIGHTS) failed: {}", e))?;
    if res.bytes == 0 {
        return Err("Peer closed socket before sending file descriptor".to_string());
    }
    for msg in anc.drain() {
        if let RecvAncillaryMessage::ScmRights(mut iter) = msg
            && let Some(fd) = iter.next()
        {
            return Ok(fd);
        }
    }
    Err("No file descriptor received in SCM_RIGHTS ancillary data".to_string())
}

pub fn write_message<T: Serialize>(stream: &mut UnixStream, msg: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| format!("Failed to serialize Varlink message: {}", e))?;
    bytes.push(0);
    stream
        .write_all(&bytes)
        .map_err(|e| format!("Failed to write Varlink message: {}", e))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush Varlink stream: {}", e))?;
    Ok(())
}

pub fn read_message_with_limit<R: BufRead, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(0, &mut buf)
        .map_err(|e| format!("Failed to read Varlink message: {}", e))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(format!(
            "Varlink frame exceeded maximum size of {} bytes",
            max_bytes
        ));
    }
    if buf.last() == Some(&0) {
        buf.pop();
    }
    if buf.is_empty() {
        return Ok(None);
    }
    let parsed =
        serde_json::from_slice(&buf).map_err(|e| format!("Failed to parse Varlink JSON: {}", e))?;
    Ok(Some(parsed))
}

pub fn read_message<R: BufRead, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, String> {
    read_message_with_limit(reader, MAX_REQUEST_FRAME_BYTES)
}

pub fn error_reply(error_name: &str, message: &str) -> VarlinkReply {
    VarlinkReply {
        parameters: Some(serde_json::json!({ "message": message })),
        continues: None,
        error: Some(error_name.to_string()),
    }
}

pub fn ok_reply(params: serde_json::Value, continues: bool) -> VarlinkReply {
    VarlinkReply {
        parameters: Some(params),
        continues: if continues { Some(true) } else { None },
        error: None,
    }
}
