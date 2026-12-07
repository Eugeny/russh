use ssh_key::PrivateKey;

use crate::keys::Error;

/// Decode a secret key given in the OpenSSH format, deciphering it if
/// needed using the supplied password.
pub fn decode_openssh(
    secret: &[u8],
    #[cfg_attr(not(feature = "key-encryption"), allow(unused_variables))] password: Option<&str>,
) -> Result<PrivateKey, Error> {
    let pk = PrivateKey::from_bytes(secret)?;
    if pk.is_encrypted() {
        #[cfg(feature = "key-encryption")]
        if let Some(password) = password {
            return Ok(pk.decrypt(password)?);
        }
        return Err(Error::KeyIsEncrypted);
    }
    Ok(pk)
}
