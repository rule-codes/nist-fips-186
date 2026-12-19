# nist-fips-186-5

Use this package to check an ECDSA signature over the curve P-256 or P-384 (FIPS 186-5, section 6.4.2), such as a passkey's signature in WebAuthn or an ES256 JSON Web Signature. Make an `NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey` from the signer's coordinates, an `NIST.FIPS.`186`.`5`.ECDSA.P256.Signature` from `r` and `s`, and call `isValidSignature(_:for:)` with the message, or `isValidSignature(_:digest:)` with its hash. To sign, make an `NIST.FIPS.`186`.`5`.ECDSA.P256.PrivateKey` from its 32-byte scalar and call `signature(for:)` with the message, or `signature(digest:)` with its hash. For P-384, `NIST.FIPS.`186`.`5`.ECDSA.P384.PublicKey` and `NIST.FIPS.`186`.`5`.ECDSA.P384.Signature` verify in the same way, over SHA-384 and 48-byte coordinates; P-384 has no signing. For a Diffie-Hellman key agreement, `multiplied(by:)` gives a P-256 public key times a private key; nist-sp-800-56a takes the shared secret from it.

## Laws

- Verification agrees with every one of the 262 Wycheproof `ecdsa_secp256r1_sha256_p1363` vectors, valid and invalid.
- A public key is refused unless both coordinates are 32 bytes, less than the field prime, and on the curve. P-256 has cofactor 1, so every key that is made is valid.
- A signature with `r` or `s` outside `[1, n - 1]` never verifies. Components may be given shorter than 32 bytes, as DER integers are, and are padded on the left; longer than 32 significant bytes is refused.
- `isValidSignature(_:for:)` hashes with SHA-256 from fips-180-4. With `isValidSignature(_:digest:)`, `e` is the leftmost 256 bits of the digest, or the whole digest when it is shorter.
- Signing is deterministic ECDSA (FIPS 186-5, section 6.3.2): the per-message secret `k` is made from the key and the hash with HMAC-SHA-256 as RFC 6979 section 3.2 gives, so one key and one message always give one signature. It agrees with the P-256 SHA-256 vectors of RFC 6979 appendix A.2.5.
- P-384 verification accepts the P-384 SHA-384 signatures of RFC 6979 appendix A.2.6 and refuses them with one flipped byte. `isValidSignature(_:for:)` hashes with SHA-384; with `isValidSignature(_:digest:)`, `e` is the leftmost 384 bits of the digest.
- A private key is refused unless its scalar is 32 bytes and in `[1, n - 1]`.
- Scalar multiplication takes the same steps for every scalar: a Montgomery ladder of 256 steps that swaps its points by mask, over the complete addition formulas of Renes, Costello and Batina (2016), so infinity needs no branch. Field and order arithmetic reduce by mask, not by branch. Verification handles only public values.
- `multiplied(by:)` throws `infinity` for a product at infinity. P-256 has cofactor 1, so no key that can be made gives one.
- The domain parameters of P-256 and P-384 are those of NIST SP 800-186. Other curves are not supported yet.
