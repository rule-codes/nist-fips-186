import Byte
import NIST_FIPS_180
import NIST_FIPS_186
import Testing

extension NIST.FIPS.`186`.ECDSA.P256 {
    @Suite
    struct Test {

        @Test(arguments: Wycheproof.P256.sha256)
        func `Wycheproof ECDSA P-256 SHA-256 vectors`(_ test: Wycheproof.Test) throws {
            let key = try PublicKey(x: hex(test.x), y: hex(test.y))
            let verified: Bool
            do {
                let signature = try Signature(rawRepresentation: hex(test.signature))
                verified = key.isValidSignature(signature, for: hex(test.message))
            } catch {
                verified = false
            }
            #expect(verified == test.valid)
        }

        @Test(arguments: Wycheproof.P256.sha512)
        func `Wycheproof ECDSA P-256 SHA-512 vectors`(_ test: Wycheproof.Test) throws {
            let key = try PublicKey(x: hex(test.x), y: hex(test.y))
            let digest = NIST.FIPS.`180`.SHA512.digest(hex(test.message).map(Byte.init(_:))).bytes.map(\.underlying)
            let verified: Bool
            do {
                let signature = try Signature(rawRepresentation: hex(test.signature))
                verified = key.isValidSignature(signature, digest: digest)
            } catch {
                verified = false
            }
            #expect(verified == test.valid)
        }

        static let x = hex("2927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838")
        static let y = hex("c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e")

        @Test
        func `a key is read from its uncompressed encoding and written back`() throws {
            let key = try PublicKey(uncompressed: [0x04] + Self.x + Self.y)
            #expect(key == (try PublicKey(x: Self.x, y: Self.y)))
            #expect(key.uncompressed == [0x04] + Self.x + Self.y)
            #expect(throws: Error.encoding) { try PublicKey(uncompressed: [0x03] + Self.x + Self.y) }
            #expect(throws: Error.encoding) { try PublicKey(uncompressed: [0x04] + Self.x) }
        }

        @Test
        func `a key off the curve, or with a coordinate of p or more, is refused`() {
            var y = Self.y
            y[31] ^= 1
            #expect(throws: Error.notOnCurve) { try PublicKey(x: Self.x, y: y) }
            let p = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
            #expect(throws: Error.coordinate) { try PublicKey(x: p, y: Self.y) }
            #expect(throws: Error.coordinate) { try PublicKey(x: Self.x, y: p) }
            #expect(throws: Error.coordinateLength(31)) { try PublicKey(x: Array(Self.x.dropFirst()), y: Self.y) }
            #expect(throws: Error.coordinateLength(33)) { try PublicKey(x: Self.x, y: [0] + Self.y) }
        }

        @Test
        func `the base point is a valid key`() throws {
            let gx = hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
            let gy = hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            #expect(throws: Never.self) { try PublicKey(x: gx, y: gy) }
        }

        @Test
        func `signature components are padded on the left and may not exceed 32 bytes`() throws {
            let signature = try Signature(r: [0x00, 0x01], s: [0x02])
            #expect(signature.r == [UInt8](repeating: 0, count: 31) + [0x01])
            #expect(signature.rawRepresentation.count == 64)
            #expect(try Signature(r: Self.x, s: [0] + Self.y).rawRepresentation == Self.x + Self.y)
            #expect(throws: Error.signatureLength(33)) {
                try Signature(r: [UInt8](repeating: 1, count: 33), s: [1])
            }
            #expect(throws: Error.signatureLength(63)) {
                try Signature(rawRepresentation: [UInt8](repeating: 1, count: 63))
            }
        }

        @Test
        func `a hash longer than 256 bits is cut to its leftmost 256`() throws {
            let key = try PublicKey(x: Self.x, y: Self.y)
            let test = try #require(Wycheproof.P256.sha256.first)
            let signature = try Signature(rawRepresentation: hex(test.signature))
            let digest = hex("bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023")
            #expect(key.isValidSignature(signature, digest: digest))
            #expect(key.isValidSignature(signature, digest: digest + [0xff, 0xff]))
            #expect(!key.isValidSignature(signature, digest: Array(digest.dropLast())))
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {
    @Suite
    struct Test {

        typealias Key = NIST.FIPS.`186`.ECDSA.P256.PrivateKey

        static let key = hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")

        @Test
        func `the RFC 6979 key has the public key of appendix A.2.5`() throws {
            let key = try Key(rawRepresentation: Self.key)
            let ux = hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
            let uy = hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
            #expect(key.publicKey == (try NIST.FIPS.`186`.ECDSA.P256.PublicKey(x: ux, y: uy)))
            #expect(key.rawRepresentation == Self.key)
        }

        @Test(arguments: [
            (
                "sample",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
            ),
            (
                "test",
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
                "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
            ),
            (
                "wv[vnX",
                "efd9073b652e76da1b5a019c0e4a2e3fa529b035a6abb91ef67f0ed7a1f21234",
                "3db4706c9d9f4a4fe13bb5e08ef0fab53a57dbab2061c83a35fa411c68d2ba33"
            ),
        ])
        func `signing gives the signatures of RFC 6979 appendix A.2.5, also when the first nonce is above n`(
            _ message: String,
            _ r: String,
            _ s: String
        ) throws {
            let key = try Key(rawRepresentation: Self.key)
            let signature = key.signature(for: Array(message.utf8))
            #expect(signature.r == hex(r))
            #expect(signature.s == hex(s))
            #expect(key.publicKey.isValidSignature(signature, for: Array(message.utf8)))
        }

        @Test
        func `two keys are equal when their scalars are equal`() throws {
            let key = try Key(rawRepresentation: Self.key)
            let other = try Key(rawRepresentation: [UInt8](repeating: 0, count: 31) + [1])
            #expect(key == (try Key(rawRepresentation: Self.key)))
            #expect(key != other)
            #expect(Set([key, key, other]).count == 2)
        }

        @Test
        func `a signature of a digest verifies against that digest only`() throws {
            let key = try Key(rawRepresentation: hex("0000000000000000000000000000000000000000000000000000000000000001"))
            let digest = hex("bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023")
            let signature = key.signature(digest: digest)
            #expect(key.signature(digest: digest) == signature)
            #expect(key.publicKey.isValidSignature(signature, digest: digest))
            var other = digest
            other[0] ^= 1
            #expect(!key.publicKey.isValidSignature(signature, digest: other))
        }

        @Test
        func `a scalar of zero, of n or more, or not 32 bytes long is refused`() {
            let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
            #expect(throws: NIST.FIPS.`186`.ECDSA.P256.Error.scalar) {
                try Key(rawRepresentation: [UInt8](repeating: 0, count: 32))
            }
            #expect(throws: NIST.FIPS.`186`.ECDSA.P256.Error.scalar) { try Key(rawRepresentation: n) }
            #expect(throws: NIST.FIPS.`186`.ECDSA.P256.Error.scalarLength(31)) {
                try Key(rawRepresentation: Array(n.dropFirst()))
            }
        }
    }
}
