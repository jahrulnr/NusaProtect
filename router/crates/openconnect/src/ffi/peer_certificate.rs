use std::{
  ffi::{CStr, c_char, c_int, c_uchar, c_void},
  panic::{AssertUnwindSafe, catch_unwind},
};

use crate::Vpn;

/// Decides about a gateway certificate that OpenConnect could not verify by
/// itself. It gets the certificates that the gateway sent, its own one first.
pub(crate) type CertificateVerifier = dyn Fn(&[Vec<u8>]) -> Result<(), String> + Send + Sync;

/// Matches the start of OpenConnect's struct oc_cert.
#[repr(C)]
pub(crate) struct CertificateRaw {
  der_len: c_int,
  der_data: *const c_uchar,
  reserved: *mut c_void,
}

/// Returns 0 to go on with the connection. A gateway stays rejected when nobody
/// was asked to decide, because whoever answers gets the session cookie.
///
/// # Safety
/// `data` must point to a live `Vpn`, `reason` to a C string and `chain` to
/// `count` certificates, all valid for this call.
pub(crate) unsafe extern "C" fn verify_peer_certificate(
  data: *mut c_void,
  reason: *const c_char,
  chain: *const CertificateRaw,
  count: c_int,
) -> c_int {
  let result = catch_unwind(AssertUnwindSafe(|| {
    // SAFETY: the caller supplies the live Vpn registered for this connection.
    let vpn = unsafe { &*(data as *const Vpn) };
    // SAFETY: the caller supplies a valid C string.
    let reason = unsafe { CStr::from_ptr(reason) }.to_string_lossy();
    let certificates: Vec<Vec<u8>> = (0..usize::try_from(count).unwrap_or(0))
      .map(|index| {
        // SAFETY: the caller supplies `count` entries, each with `der_len` readable bytes.
        unsafe {
          let certificate = &*chain.add(index);
          std::slice::from_raw_parts(certificate.der_data, certificate.der_len as usize).to_vec()
        }
      })
      .collect();
    match vpn.certificate_verifier.as_ref() {
      Some(verify) if !certificates.is_empty() => verify(&certificates),
      _ => Err(reason.into_owned()),
    }
  }));
  match result {
    Ok(Ok(())) => 0,
    Ok(Err(reason)) => {
      log::error!("The gateway certificate is not trusted: {reason}");
      -libc::EINVAL
    }
    Err(_) => {
      log::error!("The certificate check panicked");
      -libc::EINVAL
    }
  }
}
