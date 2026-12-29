import Byte
import NIST_FIPS_180
import Testing

@testable import NIST_FIPS_186

@Suite
struct `NIST.FIPS.186 ACVP Tests` {

    typealias P256 = NIST.FIPS.`186`.ECDSA.P256

    typealias P384 = NIST.FIPS.`186`.ECDSA.P384

    static func digest(_ message: String, _ hash: ACVP.Hash) -> [UInt8] {
        let bytes = hex(message).map(Byte.init(_:))
        let digest =
            switch hash {
            case .sha224: NIST.FIPS.`180`.SHA224.digest(bytes)
            case .sha256: NIST.FIPS.`180`.SHA256.digest(bytes)
            case .sha384: NIST.FIPS.`180`.SHA384.digest(bytes)
            case .sha512: NIST.FIPS.`180`.SHA512.digest(bytes)
            }
        return digest.bytes.map(\.underlying)
    }

    static func verifies(
        curve: ACVP.Curve,
        x: String,
        y: String,
        r: String,
        s: String,
        digest: [UInt8]
    ) throws -> Bool {
        switch curve {
        case .p256:
            let key = try P256.PublicKey(x: hex(x), y: hex(y))
            do throws(P256.Error) {
                return key.isValidSignature(try P256.Signature(r: hex(r), s: hex(s)), digest: digest)
            } catch {
                return false
            }

        case .p384:
            let key = try P384.PublicKey(x: hex(x), y: hex(y))
            do throws(P384.Error) {
                return key.isValidSignature(try P384.Signature(r: hex(r), s: hex(s)), digest: digest)
            } catch {
                return false
            }
        }
    }

    static func verifies(_ test: ACVP.Signing) throws -> Bool {
        try verifies(
            curve: test.curve,
            x: test.x,
            y: test.y,
            r: test.r,
            s: test.s,
            digest: digest(test.message, test.hash)
        )
    }

    @Test(arguments: ACVP.Signature.verification)
    func `a signature is accepted exactly when NIST states that it passes`(test: ACVP.Verification) throws {
        let verified = try Self.verifies(
            curve: test.curve,
            x: test.x,
            y: test.y,
            r: test.r,
            s: test.s,
            digest: Self.digest(test.message, test.hash)
        )
        #expect(verified == test.valid)
    }

    @Test(arguments: ACVP.Signature.generation)
    func `NIST's sample signature verifies, and P-256 gives it back from the nonce`(test: ACVP.Signing) throws {
        #expect(try Self.verifies(test))
        guard test.curve == .p256 else { return }
        let key = try P256.PrivateKey(rawRepresentation: hex(test.d))
        let e = P256.PrivateKey.integer(Self.digest(test.message, test.hash))
        let signature = try #require(key.signature(of: e, nonce: P256.Limbs(bigEndian: hex(test.k))))
        #expect(signature.r == hex(test.r))
        #expect(signature.s == hex(test.s))
    }

    @Test(arguments: ACVP.Signature.deterministic)
    func `NIST's deterministic signature verifies, and P-256 with SHA-256 signs it`(test: ACVP.Signing) throws {
        #expect(try Self.verifies(test))
        guard test.curve == .p256, test.hash == .sha256 else { return }
        let key = try P256.PrivateKey(rawRepresentation: hex(test.d))
        let signature = key.signature(for: hex(test.message))
        #expect(signature.r == hex(test.r))
        #expect(signature.s == hex(test.s))
    }

    @Test(arguments: ACVP.Key.checks)
    func `a public key is accepted exactly when NIST states that it passes`(test: ACVP.KeyCheck) {
        var accepted = true
        switch test.curve {
        case .p256:
            do throws(P256.Error) { _ = try P256.PublicKey(x: hex(test.x), y: hex(test.y)) } catch { accepted = false }

        case .p384:
            do throws(P384.Error) { _ = try P384.PublicKey(x: hex(test.x), y: hex(test.y)) } catch { accepted = false }
        }
        #expect(accepted == test.valid)
    }

    @Test(arguments: ACVP.Key.pairs)
    func `a private key has the public key NIST states`(test: ACVP.KeyPair) throws {
        let publicKey =
            switch test.curve {
            case .p256: try P256.PrivateKey(rawRepresentation: hex(test.d)).publicKey.uncompressed
            case .p384: try P384.PrivateKey(rawRepresentation: hex(test.d)).publicKey.uncompressed
            }
        #expect(publicKey == [0x04] + hex(test.x) + hex(test.y))
    }
}
