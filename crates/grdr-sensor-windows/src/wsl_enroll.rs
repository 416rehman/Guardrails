// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::Read;

use grdr_windows_wire::wsl_frame::{WSL_FRAME_HEADER_BYTES, frame_body_len};
use zeroize::{Zeroize, Zeroizing};

use crate::WindowsSensorError;
use crate::win_wsl_host::{WslGuestStreamRecord, decode_wsl_guest_vsock_frame};
use crate::wsl_tokens::{TokenRedemption, WslEnrollmentTokenStore};

/// Reads one `GWSL` frame from a guest connection. The body length is taken from the header
/// and bounded before any allocation.
pub fn read_enrollment_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, WindowsSensorError> {
    let mut header = [0u8; WSL_FRAME_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .map_err(|err| WindowsSensorError::Enroll(format!("WSL guest frame header: {err}")))?;
    let body_len =
        frame_body_len(&header).map_err(|err| WindowsSensorError::Enroll(err.to_string()))?;
    let mut frame = Vec::with_capacity(WSL_FRAME_HEADER_BYTES.saturating_add(body_len));
    frame.extend_from_slice(&header);
    frame.resize(WSL_FRAME_HEADER_BYTES.saturating_add(body_len), 0);
    let body = frame
        .get_mut(WSL_FRAME_HEADER_BYTES..)
        .ok_or_else(|| WindowsSensorError::Enroll("WSL guest frame body slice".to_string()))?;
    reader
        .read_exact(body)
        .map_err(|err| WindowsSensorError::Enroll(format!("WSL guest frame body: {err}")))?;
    Ok(frame)
}

/// Accepts one guest enrollment: reads its frame and redeems the token it carries. `vm_id` is
/// the Hyper-V id the host read from the connection, never a value the guest claims. The
/// record returned to the daemon never keeps the token.
pub fn accept_enrollment<R: Read>(
    reader: &mut R,
    store: &WslEnrollmentTokenStore,
    vm_id: &str,
) -> Result<WslGuestStreamRecord, WindowsSensorError> {
    let frame = Zeroizing::new(read_enrollment_frame(reader)?);
    let mut record = decode_wsl_guest_vsock_frame(&frame, vm_id)?;
    let verdict = store.redeem(&record.payload, record.session_id);
    record.payload.zeroize();
    record.payload.clear();
    match verdict {
        TokenRedemption::Accepted => Ok(record),
        TokenRedemption::Rejected => Err(WindowsSensorError::Enroll(
            "WSL guest presented an unknown, expired or already used token".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_windows_wire::wsl_frame::{WslFrame, encode_wsl_frame};
    use std::time::Duration;

    fn enrollment_frame(token: &[u8]) -> Vec<u8> {
        encode_wsl_frame(&WslFrame {
            session_id: 3,
            pid_namespace: 4_026_531_836,
            distro: "Ubuntu-24.04",
            payload: token,
        })
        .expect("encode")
    }

    fn store_with_issued(token: &[u8]) -> WslEnrollmentTokenStore {
        let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
        store.register_token(token.to_vec()).expect("register");
        store.dispense_token(3).expect("dispense");
        store
    }

    #[test]
    fn a_dispensed_token_enrols_once_and_the_replay_is_refused() {
        let store = store_with_issued(b"tok-enrol");
        let frame = enrollment_frame(b"tok-enrol");
        let record = accept_enrollment(&mut &frame[..], &store, "vm-a").expect("first enrolment");
        assert_eq!(record.distro_name, "Ubuntu-24.04");
        assert_eq!((record.session_id, record.vm_id.as_str()), (3, "vm-a"));
        assert!(record.payload.is_empty(), "token is not retained");
        assert!(accept_enrollment(&mut &frame[..], &store, "vm-a").is_err());
    }

    #[test]
    fn a_token_presented_for_another_session_is_refused() {
        let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
        store
            .register_token(b"tok-bound".to_vec())
            .expect("register");
        store.dispense_token(9).expect("dispense for session 9");
        let frame = enrollment_frame(b"tok-bound");
        assert!(accept_enrollment(&mut &frame[..], &store, "vm-a").is_err());
        assert_eq!(
            store.issued_count(),
            1,
            "the right session can still redeem it"
        );
    }

    #[test]
    fn an_unissued_token_is_refused() {
        let store = store_with_issued(b"tok-real");
        let frame = enrollment_frame(b"tok-fake");
        assert!(accept_enrollment(&mut &frame[..], &store, "vm-a").is_err());
        assert_eq!(store.issued_count(), 1, "the real token stays redeemable");
    }

    #[test]
    fn oversized_or_truncated_frames_fail_before_any_redemption() {
        let store = store_with_issued(b"tok-x");
        let mut huge_header = enrollment_frame(b"tok-x");
        huge_header[12..14].copy_from_slice(&u16::MAX.to_le_bytes());
        huge_header[14..16].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(accept_enrollment(&mut &huge_header[..], &store, "vm-a").is_err());
        let truncated = &enrollment_frame(b"tok-x")[..20];
        assert!(accept_enrollment(&mut &truncated[..], &store, "vm-a").is_err());
        assert_eq!(store.issued_count(), 1);
    }
}
