use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// An agent that only speaks https, sends `packguard` as its name and follows at most `redirects` redirects.
pub fn agent(redirects: u32) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .user_agent("packguard")
        .max_redirects(redirects)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_recv_body(Some(Duration::from_secs(60 * 60)))
        .build()
        .into()
}

/// Copies the body of `url` into `to`, at most `cap` bytes, calling `progress`
/// with the bytes done and the total (0 when unknown). Stops with
/// `Err("cancelled")` once `cancel` is set. `chunk` sees every block written.
pub fn download(
    agent: &ureq::Agent,
    url: &str,
    to: &mut impl Write,
    cap: u64,
    cancel: &AtomicBool,
    mut chunk: impl FnMut(&[u8]),
    mut progress: impl FnMut(u64, u64),
) -> Result<u64, String> {
    let response = agent
        .get(url)
        .call()
        .map_err(|e| format!("The download failed: {e}"))?;
    let total = response.body().content_length().unwrap_or(0);
    let too_large = || {
        format!(
            "The download is larger than {} MB and was stopped.",
            cap >> 20
        )
    };
    if total > cap {
        return Err(too_large());
    }
    let mut body = response.into_body().into_reader();
    let mut block = vec![0; 64 * 1024];
    let mut done = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let n = body
            .read(&mut block)
            .map_err(|e| format!("The download broke off: {e}"))?;
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > cap {
            return Err(too_large());
        }
        to.write_all(&block[..n])
            .map_err(|e| format!("The download could not be saved: {e}"))?;
        chunk(&block[..n]);
        progress(done, total);
    }
    if total > 0 && done != total {
        return Err("The download ended early.".into());
    }
    Ok(done)
}
