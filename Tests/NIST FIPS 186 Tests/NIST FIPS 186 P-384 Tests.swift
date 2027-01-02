import Byte
import CPU
import ISO_8824_1
import ISO_8825_1
import NIST_FIPS_180
import NIST_FIPS_186
import Testing

extension NIST.FIPS.`186`.ECDSA.P384 {
    @Suite
    struct Test {

        static let x = hex(
            "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
        )
        static let y = hex(
            "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
        )

        static func signature(der bytes: [UInt8]) -> Signature? {
            do {
                let node = try ISO.`8825`.`1`.DER.parse(bytes)
                let (r, s) = try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) {
                    (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> (ArraySlice<UInt8>, ArraySlice<UInt8>) in
                    let r = try ArraySlice<UInt8>(derEncoded: &nodes)
                    let s = try ArraySlice<UInt8>(derEncoded: &nodes)
                    return (r, s)
                }
                return try Signature(r: Array(r), s: Array(s))
            } catch {
                return nil
            }
        }

        @Test(arguments: Wycheproof.P384.sha256)
        func `Wycheproof ECDSA P-384 SHA-256 vectors`(_ test: Wycheproof.Test) throws {
            let key = try PublicKey(x: hex(test.x), y: hex(test.y))
            let digest = NIST.FIPS.`180`.SHA256.digest(hex(test.message).map(Byte.init(_:))).bytes.map(\.underlying)
            let verified = Self.signature(der: hex(test.signature)).map { key.isValidSignature($0, digest: digest) } ?? false
            #expect(verified == test.valid)
        }

        @Test(arguments: Wycheproof.P384.sha384)
        func `Wycheproof ECDSA P-384 SHA-384 vectors`(_ test: Wycheproof.Test) throws {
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

        @Test(arguments: Wycheproof.P384.sha512)
        func `Wycheproof ECDSA P-384 SHA-512 vectors`(_ test: Wycheproof.Test) throws {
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

        @Test(arguments: Wycheproof.P384.ecdh)
        func `Wycheproof ECDH P-384 vectors`(_ test: Wycheproof.Agreement) throws {
            let key = try PrivateKey(rawRepresentation: hex(test.key))
            let shared: [UInt8]?
            do {
                shared = try PublicKey(uncompressed: hex(test.point)).multiplied(by: key).x
            } catch {
                shared = nil
            }
            #expect(shared == (test.valid ? hex(test.secret) : nil))
        }

        @Test
        func `the public key of RFC 6979 appendix A.2.6 is made from its private key, and both sides agree`() throws {
            let scalar = hex(
                "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5"
            )
            let key = try PrivateKey(rawRepresentation: scalar)
            #expect(key.publicKey.x == Self.x)
            #expect(key.publicKey.y == Self.y)
            #expect(key.rawRepresentation == scalar)
            let other = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x42, count: 48))
            #expect(other.publicKey.multiplied(by: key) == key.publicKey.multiplied(by: other))
        }

        @Test(arguments: [
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
        ])
        func `a product is the key that its coordinates are read as`(_ scalar: String) throws {
            let key = try PrivateKey(rawRepresentation: hex(scalar))
            let other = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x42, count: 48)).publicKey
            for product in [key.publicKey, other.multiplied(by: key)] {
                CPU.Secret.release(product.x.span.bytes)
                CPU.Secret.release(product.y.span.bytes)
                #expect(try PublicKey(x: product.x, y: product.y) == product)
            }
        }

        @Test
        func `private keys are equal, and hash alike, exactly when their public keys are`() throws {
            let one = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x42, count: 48))
            let same = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x42, count: 48))
            let other = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x43, count: 48))
            #expect(one == same)
            #expect(one != other)
            #expect(Set([one, same, other]).count == 2)
        }

        @Test
        func `a private key of zero, of n or of another length is refused`() throws {
            let n = hex(
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
            )
            #expect(throws: Error.scalar) { try PrivateKey(rawRepresentation: n) }
            #expect(throws: Error.scalar) { try PrivateKey(rawRepresentation: [UInt8](repeating: 0, count: 48)) }
            #expect(throws: Error.scalarLength(32)) { try PrivateKey(rawRepresentation: [UInt8](repeating: 1, count: 32)) }
        }

        @Test(arguments: [
            (
                "sample",
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
                "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"
            ),
            (
                "test",
                "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
                "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"
            ),
        ])
        func `the SHA-384 signatures of RFC 6979 appendix A.2.6 verify, and a flipped byte is refused`(
            _ message: String,
            _ r: String,
            _ s: String
        ) throws {
            let key = try PublicKey(x: Self.x, y: Self.y)
            let signature = try Signature(r: hex(r), s: hex(s))
            #expect(key.isValidSignature(signature, for: Array(message.utf8)))
            #expect(!key.isValidSignature(signature, for: Array(message.utf8) + [0]))
            var flipped = signature.rawRepresentation
            flipped[95] ^= 0x01
            #expect(!key.isValidSignature(try Signature(rawRepresentation: flipped), for: Array(message.utf8)))
            let swapped = try Signature(r: hex(s), s: hex(r))
            #expect(!key.isValidSignature(swapped, for: Array(message.utf8)))
        }

        @Test
        func `a digest above n is taken modulo n`() throws {
            let key = try PublicKey(x: Self.x, y: Self.y)
            let signature = try Signature(
                r: hex(
                    "2ca8c560f92280756d4d4e5903043a370532b246669e6110b033f9ab150d51863208e24bd70ce3738d027638bbd54cd2"
                ),
                s: hex(
                    "cef88e45d566d05c806b2def920810909da8cabb4642529047452da9b43ae9b39feb5ceca7366ee40b44ee867e6dfd21"
                )
            )
            #expect(key.isValidSignature(signature, digest: [UInt8](repeating: 0xff, count: 48)))
            #expect(!key.isValidSignature(signature, digest: [UInt8](repeating: 0xff, count: 47) + [0xfe]))
        }

        @Test
        func `a key is read from its uncompressed encoding, and a key off the curve is refused`() throws {
            let key = try PublicKey(uncompressed: [0x04] + Self.x + Self.y)
            #expect(key.uncompressed == [0x04] + Self.x + Self.y)
            #expect(throws: Error.encoding) { try PublicKey(uncompressed: [0x02] + Self.x + Self.y) }
            var y = Self.y
            y[47] ^= 1
            #expect(throws: Error.notOnCurve) { try PublicKey(x: Self.x, y: y) }
            let p = hex(
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
            )
            #expect(throws: Error.coordinate) { try PublicKey(x: p, y: Self.y) }
            #expect(throws: Error.coordinate) { try PublicKey(x: Self.x, y: p) }
            #expect(throws: Error.coordinateLength(32)) { try PublicKey(x: Array(Self.x.prefix(32)), y: Self.y) }
            #expect(throws: Error.coordinateLength(49)) { try PublicKey(x: Self.x, y: [0] + Self.y) }
        }

        @Test
        func `the base point is a valid key`() throws {
            let gx = hex(
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
            )
            let gy = hex(
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
            )
            #expect(throws: Never.self) { try PublicKey(x: gx, y: gy) }
        }

        @Test
        func `a signature with r or s of zero or of n is refused`() throws {
            let key = try PublicKey(x: Self.x, y: Self.y)
            let n = hex(
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
            )
            let one = [UInt8](repeating: 0, count: 47) + [1]
            #expect(!key.isValidSignature(try Signature(r: n, s: one), for: []))
            #expect(!key.isValidSignature(try Signature(r: one, s: [0]), for: []))
            #expect(throws: Error.signatureLength(49)) {
                try Signature(r: [UInt8](repeating: 1, count: 49), s: [1])
            }
            #expect(try Signature(r: n, s: [0] + n).rawRepresentation == n + n)
        }
    }
}
