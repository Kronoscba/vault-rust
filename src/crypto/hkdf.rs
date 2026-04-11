use hkdf::Hkdf;
use sha2::Sha256;

pub struct HkdfDerive;

impl HkdfDerive {
    pub fn derive(master: &[u8], context: &[u8], len: usize) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, master);
        let mut okm = vec![0u8; len];
        hk.expand(context, &mut okm).expect("len <= 255*HashLen");
        let mut key = [0u8; 32];
        key.copy_from_slice(&okm[..len]);
        key
    }
}
