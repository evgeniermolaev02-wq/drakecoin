use pyo3::prelude::*;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use sha2::{Sha512, Digest};
use rand::rngs::OsRng;
use rand::RngCore;

const MAX_SUPPLY_UNITS: u64 = 100_000_000_000_000_000;

fn hash_to_scalar(data: &[u8]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&result);
    Scalar::from_bytes_mod_order_wide(&bytes)
}

fn hash_to_point(data: &[u8]) -> EdwardsPoint {
    EdwardsPoint::nonspec_map_to_curve::<Sha512>(data)
}

fn decode_point(hex_str: &str) -> PyResult<EdwardsPoint> {
    let bytes = hex::decode(hex_str)
        .map_err(|_| PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid hex"))?;
    let point = CompressedEdwardsY::from_slice(&bytes)
        .map_err(|_| PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid point length"))?
        .decompress()
        .ok_or_else(|| PyErr::new::<pyo3::exceptions::PyValueError, _>("Point not on curve"))?;

    if point.is_identity() || !point.is_torsion_free() {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>("Point is identity or has torsion"));
    }
    Ok(point)
}

fn decode_scalar(hex_str: &str) -> PyResult<Scalar> {
    let bytes = hex::decode(hex_str)
        .map_err(|_| PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid hex"))?;
    if bytes.len() != 32 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>("Scalar must be 32 bytes"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(Scalar::from_bytes_mod_order(arr))
}

#[pyfunction]
fn generate_wallet() -> PyResult<(String, String, String, String)> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);

    let spend_sk = hash_to_scalar(&seed);
    let view_sk = hash_to_scalar(spend_sk.as_bytes());

    let spend_pk = (&spend_sk * ED25519_BASEPOINT_TABLE).compress();
    let view_pk = (&view_sk * ED25519_BASEPOINT_TABLE).compress();

    Ok((
        hex::encode(spend_sk.as_bytes()),
        hex::encode(view_sk.as_bytes()),
        hex::encode(spend_pk.as_bytes()),
        hex::encode(view_pk.as_bytes()),
    ))
}

#[pyfunction]
fn create_stealth_address(recipient_spend_pk_hex: &str, recipient_view_pk_hex: &str) -> PyResult<(String, String)> {
    let spend_point = decode_point(recipient_spend_pk_hex)?;
    let view_point = decode_point(recipient_view_pk_hex)?;

    let mut r_seed = [0u8; 32];
    OsRng.fill_bytes(&mut r_seed);
    let r = hash_to_scalar(&r_seed);

    let tx_pub_key = (&r * ED25519_BASEPOINT_TABLE).compress();
    let shared_secret = (r * view_point).compress();
    let derivation = hash_to_scalar(shared_secret.as_bytes());
    let one_time_pk = ((&derivation * ED25519_BASEPOINT_TABLE) + spend_point).compress();

    Ok((hex::encode(one_time_pk.as_bytes()), hex::encode(tx_pub_key.as_bytes())))
}

#[pyfunction]
fn recover_stealth_privkey(
    one_time_pk_hex: &str,
    tx_pub_key_hex: &str,
    view_sk_hex: &str,
    spend_sk_hex: &str,
) -> PyResult<Option<String>> {
    let tx_pub_point = decode_point(tx_pub_key_hex)?;
    let view_sk = decode_scalar(view_sk_hex)?;
    let spend_sk = decode_scalar(spend_sk_hex)?;

    let shared_secret = (view_sk * tx_pub_point).compress();
    let derivation = hash_to_scalar(shared_secret.as_bytes());
    let one_time_sk = derivation + spend_sk;
    let derived_pk = (&one_time_sk * ED25519_BASEPOINT_TABLE).compress();

    if hex::encode(derived_pk.as_bytes()) == one_time_pk_hex {
        Ok(Some(hex::encode(one_time_sk.as_bytes())))
    } else {
        Ok(None)
    }
}

#[pyfunction]
fn sign_ring_ct(
    message_hex: &str,
    ring_pks_hex: Vec<String>,
    ring_commits_hex: Vec<String>,
    secret_index: usize,
    secret_sk_hex: &str,
    secret_blind_hex: &str,
    pseudo_blind_hex: &str,
) -> PyResult<(String, String, Vec<String>, Vec<String>)> {
    let n = ring_pks_hex.len();
    if n == 0 || ring_commits_hex.len() != n || secret_index >= n {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid ring parameters"));
    }

    let msg_bytes = hex::decode(message_hex)
        .map_err(|_| PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid message hex"))?;
    let x = decode_scalar(secret_sk_hex)?;
    let r_in = decode_scalar(secret_blind_hex)?;
    let r_pseudo = decode_scalar(pseudo_blind_hex)?;
    let z = r_in - r_pseudo;

    let mut ring_p = Vec::with_capacity(n);
    let mut ring_c = Vec::with_capacity(n);
    for i in 0..n {
        ring_p.push(decode_point(&ring_pks_hex[i])?);
        ring_c.push(decode_point(&ring_commits_hex[i])?);
    }

    let pseudo_out = ring_c[secret_index] - (&z * ED25519_BASEPOINT_TABLE);

    let hp_ps = hash_to_point(ring_p[secret_index].compress().as_bytes());
    let key_image = x * hp_ps;
    let key_image_bytes = key_image.compress().to_bytes();

    let mut c = vec![Scalar::ZERO; n];
    let mut s_p = vec![Scalar::ZERO; n];
    let mut s_z = vec![Scalar::ZERO; n];

    let mut seed1 = [0u8; 32];
    let mut seed2 = [0u8; 32];
    OsRng.fill_bytes(&mut seed1);
    OsRng.fill_bytes(&mut seed2);
    let alpha_p = hash_to_scalar(&seed1);
    let alpha_z = hash_to_scalar(&seed2);

    let l1_s = (&alpha_p * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let r1_s = (alpha_p * hp_ps).compress().to_bytes();
    let l2_s = (&alpha_z * ED25519_BASEPOINT_TABLE).compress().to_bytes();

    let mut idx = (secret_index + 1) % n;
    let mut h = Sha512::new();
    h.update(&msg_bytes);
    h.update(pseudo_out.compress().as_bytes());
    h.update(&l1_s);
    h.update(&r1_s);
    h.update(&l2_s);
    let mut cb = [0u8; 64];
    cb.copy_from_slice(&h.finalize());
    c[idx] = Scalar::from_bytes_mod_order_wide(&cb);

    while idx != secret_index {
        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        OsRng.fill_bytes(&mut b1);
        OsRng.fill_bytes(&mut b2);
        s_p[idx] = hash_to_scalar(&b1);
        s_z[idx] = hash_to_scalar(&b2);

        let l1_i = ((&s_p[idx] * ED25519_BASEPOINT_TABLE) + (c[idx] * ring_p[idx])).compress().to_bytes();
        let hp_pi = hash_to_point(ring_p[idx].compress().as_bytes());
        let r1_i = ((s_p[idx] * hp_pi) + (c[idx] * key_image)).compress().to_bytes();

        let diff_c = ring_c[idx] - pseudo_out;
        let l2_i = ((&s_z[idx] * ED25519_BASEPOINT_TABLE) + (c[idx] * diff_c)).compress().to_bytes();

        let next_idx = (idx + 1) % n;
        let mut h = Sha512::new();
        h.update(&msg_bytes);
        h.update(pseudo_out.compress().as_bytes());
        h.update(&l1_i);
        h.update(&r1_i);
        h.update(&l2_i);
        let mut cb = [0u8; 64];
        cb.copy_from_slice(&h.finalize());
        c[next_idx] = Scalar::from_bytes_mod_order_wide(&cb);

        idx = next_idx;
    }

    s_p[secret_index] = alpha_p - (c[secret_index] * x);
    s_z[secret_index] = alpha_z - (c[secret_index] * z);

    Ok((
        hex::encode(key_image_bytes),
        hex::encode(c[0].as_bytes()),
        s_p.iter().map(|sc| hex::encode(sc.as_bytes())).collect(),
        s_z.iter().map(|sc| hex::encode(sc.as_bytes())).collect(),
    ))
}

#[pyfunction]
fn verify_ring_ct(
    message_hex: &str,
    ring_pks_hex: Vec<String>,
    ring_commits_hex: Vec<String>,
    pseudo_out_hex: &str,
    key_image_hex: &str,
    c0_hex: &str,
    s_p_hex: Vec<String>,
    s_z_hex: Vec<String>,
) -> PyResult<bool> {
    let n = ring_pks_hex.len();
    if n == 0 || ring_commits_hex.len() != n || s_p_hex.len() != n || s_z_hex.len() != n {
        return Ok(false);
    }

    let msg_bytes = match hex::decode(message_hex) { Ok(b) => b, _ => return Ok(false) };
    let pseudo_out = match decode_point(pseudo_out_hex) { Ok(p) => p, _ => return Ok(false) };
    let key_image = match decode_point(key_image_hex) { Ok(p) => p, _ => return Ok(false) };
    let c0 = match decode_scalar(c0_hex) { Ok(sc) => sc, _ => return Ok(false) };

    let mut ring_p = Vec::with_capacity(n);
    let mut ring_c = Vec::with_capacity(n);
    let mut s_p = Vec::with_capacity(n);
    let mut s_z = Vec::with_capacity(n);

    for i in 0..n {
        match (
            decode_point(&ring_pks_hex[i]),
            decode_point(&ring_commits_hex[i]),
            decode_scalar(&s_p_hex[i]),
            decode_scalar(&s_z_hex[i]),
        ) {
            (Ok(p), Ok(cm), Ok(sp), Ok(sz)) => {
                ring_p.push(p);
                ring_c.push(cm);
                s_p.push(sp);
                s_z.push(sz);
            }
            _ => return Ok(false),
        }
    }

    let mut current_c = c0;
    for i in 0..n {
        let l1_i = ((&s_p[i] * ED25519_BASEPOINT_TABLE) + (current_c * ring_p[i])).compress().to_bytes();
        let hp_pi = hash_to_point(ring_p[i].compress().as_bytes());
        let r1_i = ((s_p[i] * hp_pi) + (current_c * key_image)).compress().to_bytes();

        let diff_c = ring_c[i] - pseudo_out;
        let l2_i = ((&s_z[i] * ED25519_BASEPOINT_TABLE) + (current_c * diff_c)).compress().to_bytes();

        let mut h = Sha512::new();
        h.update(&msg_bytes);
        h.update(pseudo_out.compress().as_bytes());
        h.update(&l1_i);
        h.update(&r1_i);
        h.update(&l2_i);
        let mut cb = [0u8; 64];
        cb.copy_from_slice(&h.finalize());
        current_c = Scalar::from_bytes_mod_order_wide(&cb);
    }

    Ok(current_c == c0)
}

#[pyfunction]
fn sign_node_msg(sk_hex: &str, msg_hex: &str) -> PyResult<String> {
    let sk = decode_scalar(sk_hex)?;
    let pk = (&sk * ED25519_BASEPOINT_TABLE).compress();
    let msg_bytes = hex::decode(msg_hex).map_err(|_| PyErr::new::<pyo3::exceptions::PyValueError, _>("Invalid msg hex"))?;
    let mut k_seed = [0u8; 32];
    OsRng.fill_bytes(&mut k_seed);
    let k = hash_to_scalar(&k_seed);
    let r_point = (&k * ED25519_BASEPOINT_TABLE).compress();

    let mut h = Sha512::new();
    h.update(r_point.as_bytes());
    h.update(pk.as_bytes());
    h.update(&msg_bytes);
    let mut cb = [0u8; 64];
    cb.copy_from_slice(&h.finalize());
    let e = Scalar::from_bytes_mod_order_wide(&cb);
    let s = k + (e * sk);

    let mut sig = Vec::with_capacity(64);
    sig.extend_from_slice(r_point.as_bytes());
    sig.extend_from_slice(s.as_bytes());
    Ok(hex::encode(sig))
}

#[pyfunction]
fn verify_node_msg(pk_hex: &str, msg_hex: &str, sig_hex: &str) -> PyResult<bool> {
    let pk = match decode_point(pk_hex) { Ok(p) => p, _ => return Ok(false) };
    let msg_bytes = match hex::decode(msg_hex) { Ok(b) => b, _ => return Ok(false) };
    let sig_bytes = match hex::decode(sig_hex) { Ok(b) if b.len() == 64 => b, _ => return Ok(false) };
    let r_point = match CompressedEdwardsY::from_slice(&sig_bytes[..32]).ok().and_then(|c| c.decompress()) {
        Some(p) if !p.is_identity() && p.is_torsion_free() => p,
        _ => return Ok(false)
    };
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&sig_bytes[32..64]);
    let s = Scalar::from_bytes_mod_order(s_arr);

    let mut h = Sha512::new();
    h.update(&sig_bytes[..32]);
    h.update(pk.compress().as_bytes());
    h.update(&msg_bytes);
    let mut cb = [0u8; 64];
    cb.copy_from_slice(&h.finalize());
    let e = Scalar::from_bytes_mod_order_wide(&cb);

    let lhs = &s * ED25519_BASEPOINT_TABLE;
    let rhs = r_point + (e * pk);
    Ok(lhs == rhs)
}

#[pyfunction]
fn create_commitment(amount_units: u64, blinding_hex: &str) -> PyResult<String> {
    if amount_units > MAX_SUPPLY_UNITS {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>("Amount exceeds max supply"));
    }
    let r = decode_scalar(blinding_hex)?;
    let h_point = hash_to_point(b"DRAKE_PEDERSEN_H_GENERATOR");
    let a_scalar = Scalar::from(amount_units);
    let commit = (&r * ED25519_BASEPOINT_TABLE) + (a_scalar * h_point);
    Ok(hex::encode(commit.compress().as_bytes()))
}

#[pyfunction]
fn verify_commitment_balance(pseudo_outs_hex: Vec<String>, out_commits_hex: Vec<String>, fee_units: u64) -> PyResult<bool> {
    if fee_units > MAX_SUPPLY_UNITS {
        return Ok(false);
    }
    let mut sum_in = EdwardsPoint::default();
    for c_hex in pseudo_outs_hex {
        sum_in += decode_point(&c_hex)?;
    }
    let mut sum_out = EdwardsPoint::default();
    for c_hex in out_commits_hex {
        sum_out += decode_point(&c_hex)?;
    }
    let h_point = hash_to_point(b"DRAKE_PEDERSEN_H_GENERATOR");
    let fee_point = Scalar::from(fee_units) * h_point;
    Ok(sum_in == (sum_out + fee_point))
}

#[pymodule]
fn drake_crypto(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(generate_wallet, m)?)?;
    m.add_function(wrap_pyfunction!(create_stealth_address, m)?)?;
    m.add_function(wrap_pyfunction!(recover_stealth_privkey, m)?)?;
    m.add_function(wrap_pyfunction!(sign_ring_ct, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ring_ct, m)?)?;
    m.add_function(wrap_pyfunction!(sign_node_msg, m)?)?;
    m.add_function(wrap_pyfunction!(verify_node_msg, m)?)?;
    m.add_function(wrap_pyfunction!(create_commitment, m)?)?;
    m.add_function(wrap_pyfunction!(verify_commitment_balance, m)?)?;
    Ok(())
}
