use crate::error::GatewayError;

/// Maximum input size accepted by [`decode_base64`] (16 MiB).
const MAX_BASE64_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Decodes standard RFC 4648 base64 (ignoring ASCII whitespace) iteratively with explicit bounds.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, GatewayError> {
    if input.len() > MAX_BASE64_INPUT_BYTES {
        return Err(GatewayError::Base64(
            "input exceeds 16 MiB limit".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut quad = [0u8; 4];
    let mut quad_len: usize = 0;
    let mut pad_count: usize = 0;
    let mut seen_pad = false;

    for &byte in input.as_bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if seen_pad && byte != b'=' {
            return Err(GatewayError::Base64(
                "unexpected non-padding character after '='".to_string(),
            ));
        }
        if byte == b'=' {
            seen_pad = true;
            pad_count += 1;
            if pad_count > 2 {
                return Err(GatewayError::Base64("excessive '=' padding".to_string()));
            }
            quad[quad_len] = 0;
            quad_len += 1;
        } else {
            let val = decode_sextet(byte)?;
            quad[quad_len] = val;
            quad_len += 1;
        }

        if quad_len == 4 {
            flush_quad(quad, pad_count, &mut out)?;
            quad_len = 0;
            pad_count = 0;
        }
    }

    if quad_len != 0 {
        return Err(GatewayError::Base64(
            "base64 length must be a multiple of 4".to_string(),
        ));
    }

    Ok(out)
}

fn decode_sextet(byte: u8) -> Result<u8, GatewayError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(GatewayError::Base64(format!(
            "invalid base64 byte 0x{byte:02x}"
        ))),
    }
}

fn flush_quad(quad: [u8; 4], pad_count: usize, out: &mut Vec<u8>) -> Result<(), GatewayError> {
    let bits = (u32::from(quad[0]) << 18)
        | (u32::from(quad[1]) << 12)
        | (u32::from(quad[2]) << 6)
        | u32::from(quad[3]);

    match pad_count {
        0 => {
            out.push(((bits >> 16) & 0xff) as u8);
            out.push(((bits >> 8) & 0xff) as u8);
            out.push((bits & 0xff) as u8);
            Ok(())
        }
        1 => {
            if (quad[2] & 0x03) != 0 {
                return Err(GatewayError::Base64(
                    "non-zero trailing bits before '='".to_string(),
                ));
            }
            out.push(((bits >> 16) & 0xff) as u8);
            out.push(((bits >> 8) & 0xff) as u8);
            Ok(())
        }
        2 => {
            if (quad[1] & 0x0f) != 0 {
                return Err(GatewayError::Base64(
                    "non-zero trailing bits before '=='".to_string(),
                ));
            }
            out.push(((bits >> 16) & 0xff) as u8);
            Ok(())
        }
        _ => Err(GatewayError::Base64("invalid padding count".to_string())),
    }
}
