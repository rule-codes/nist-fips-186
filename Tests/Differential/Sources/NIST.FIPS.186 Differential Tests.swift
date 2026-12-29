#if os(Linux)
    import Byte
    import Cardinal
    import Foundation
    import NIST_FIPS_186
    import Test_Differential
    import Testing

    @Suite
    struct `NIST.FIPS.186 Differential Tests` {
        static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

        static let seed =
            ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
            ?? .random(in: .min ... .max)

        static let digests: [Test::Test.Differential.Libcrypto.Algorithm] = [.sha256, .sha384, .sha512]

        enum Difference: Swift.Error {
            case publicKey
            case ourSignature
            case theirSignature
            case bytes(mine: [Byte], reference: [Byte])
            case changed(signature: [Byte], mine: Bool, reference: Bool)
        }

        struct Draw {
            let secretKey: [Byte]
            let digest: [Byte]
            let position: Int
            let change: UInt8

            init(
                _ input: [Byte],
                length: Int,
                signature: Int,
                hash: Test::Test.Differential.Libcrypto,
                wide: Test::Test.Differential.Libcrypto
            ) throws(Test::Test.Differential.Libcrypto.Error) {
                var secret = Array(try wide(input + [Byte(bitPattern: 1)]).prefix(length))
                // Below half of 2^bits, so below the order of the curve.
                secret[0] = Byte(bitPattern: secret[0].bitPattern & 0x7f)
                let mutation = try wide(input + [Byte(bitPattern: 2)])
                self.secretKey = secret
                self.digest = try hash(input)
                self.position = (Int(mutation[0].bitPattern) << 8 | Int(mutation[1].bitPattern)) % signature
                self.change = max(1, mutation[2].bitPattern)
            }

            func changed(_ signature: [Byte]) -> [Byte] {
                var changed = signature
                changed[position] = Byte(bitPattern: changed[position].bitPattern ^ change)
                return changed
            }
        }

        /// The nonce of RFC 6979 section 3.2 with SHA-256, on libcrypto's HMAC.
        static func nonce(
            secretKey: [Byte],
            digest: [Byte],
            code: Test::Test.Differential.Libcrypto.HMAC
        ) throws(Test::Test.Differential.Libcrypto.Error) -> [Byte] {
            let order: [UInt8] = [
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
            ]
            var reduced = digest.map(\.bitPattern)
            if !reduced.lexicographicallyPrecedes(order) {
                var borrow = 0
                for index in stride(from: 31, through: 0, by: -1) {
                    let difference = Int(reduced[index]) - Int(order[index]) - borrow
                    reduced[index] = UInt8(truncatingIfNeeded: difference)
                    borrow = difference < 0 ? 1 : 0
                }
            }
            let seeded = secretKey + reduced.map { Byte(bitPattern: $0) }
            var key = [Byte](repeating: Byte(bitPattern: 0), count: 32)
            var value = [Byte](repeating: Byte(bitPattern: 1), count: 32)
            for separator: UInt8 in [0, 1] {
                key = try code(value + [Byte(bitPattern: separator)] + seeded, key: key)
                value = try code(value, key: key)
            }
            while true {
                value = try code(value, key: key)
                let candidate = value.map(\.bitPattern)
                if candidate.contains(where: { $0 != 0 }), candidate.lexicographicallyPrecedes(order) { return value }
                key = try code(value + [Byte(bitPattern: 0)], key: key)
                value = try code(value, key: key)
            }
        }

        static func raw(_ bytes: [Byte]) -> [UInt8] { bytes.map(\.bitPattern) }

        static func bytes(_ raw: [UInt8]) -> [Byte] { raw.map { Byte(bitPattern: $0) } }

        @Test(arguments: digests)
        func `P-256 signs and verifies as libcrypto does`(_ algorithm: Test::Test.Differential.Libcrypto.Algorithm) throws {
            let hash = try Test::Test.Differential.Libcrypto(algorithm)
            let wide = try Test::Test.Differential.Libcrypto(.sha512)
            let code = try Test::Test.Differential.Libcrypto.HMAC(.sha256)
            let curve = try Test::Test.Differential.Libcrypto.Curve(.p256)
            let ecdsa = try Test::Test.Differential.Libcrypto.ECDSA(.p256)
            print("ECDSA P-256 \(algorithm): \(Self.count) inputs, seed \(Self.seed)")
            try Test::Test.Property(count: Cardinal(Self.count), seed: Self.seed).check(
                Test::Test.Differential.inputs(block: 64)
            ) { (input: [Byte]) in
                let draw = try Draw(input, length: 32, signature: 64, hash: hash, wide: wide)
                let mine = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: Self.raw(draw.secretKey))
                let publicKey = Self.bytes(mine.publicKey.uncompressed)
                guard try curve.`public`(of: draw.secretKey) == publicKey else { throw Difference.publicKey }
                let digest = Self.raw(draw.digest)

                let signature = Self.bytes(mine.signature(digest: digest).rawRepresentation)
                guard try ecdsa.verifies(signature, of: draw.digest, publicKey: publicKey) else {
                    throw Difference.ourSignature
                }
                // RFC 6979 draws the nonce with the hash of the message, and the signer draws it with SHA-256.
                if algorithm == .sha256 {
                    let nonce = try Self.nonce(secretKey: draw.secretKey, digest: draw.digest, code: code)
                    let reference = try ecdsa.signature(of: draw.digest, secretKey: draw.secretKey, nonce: nonce)
                    let message = Self.bytes(mine.signature(for: Self.raw(input)).rawRepresentation)
                    guard signature == reference, message == reference else {
                        throw Difference.bytes(mine: signature, reference: reference)
                    }
                }

                let theirs = try ecdsa.signature(of: draw.digest, secretKey: draw.secretKey)
                let other = try NIST.FIPS.`186`.ECDSA.P256.Signature(rawRepresentation: Self.raw(theirs))
                guard mine.publicKey.isValidSignature(other, digest: digest) else { throw Difference.theirSignature }

                let changed = draw.changed(theirs)
                let verdict = mine.publicKey.isValidSignature(
                    try NIST.FIPS.`186`.ECDSA.P256.Signature(rawRepresentation: Self.raw(changed)),
                    digest: digest
                )
                let reference = try ecdsa.verifies(changed, of: draw.digest, publicKey: publicKey)
                guard verdict == reference else {
                    throw Difference.changed(signature: changed, mine: verdict, reference: reference)
                }
            }
        }

        @Test(arguments: digests)
        func `P-384 verifies as libcrypto does`(_ algorithm: Test::Test.Differential.Libcrypto.Algorithm) throws {
            let hash = try Test::Test.Differential.Libcrypto(algorithm)
            let wide = try Test::Test.Differential.Libcrypto(.sha512)
            let curve = try Test::Test.Differential.Libcrypto.Curve(.p384)
            let ecdsa = try Test::Test.Differential.Libcrypto.ECDSA(.p384)
            print("ECDSA P-384 \(algorithm): \(Self.count) inputs, seed \(Self.seed)")
            try Test::Test.Property(count: Cardinal(Self.count), seed: Self.seed).check(
                Test::Test.Differential.inputs(block: 128)
            ) { (input: [Byte]) in
                let draw = try Draw(input, length: 48, signature: 96, hash: hash, wide: wide)
                let mine = try NIST.FIPS.`186`.ECDSA.P384.PrivateKey(rawRepresentation: Self.raw(draw.secretKey))
                let publicKey = Self.bytes(mine.publicKey.uncompressed)
                guard try curve.`public`(of: draw.secretKey) == publicKey else { throw Difference.publicKey }
                let digest = Self.raw(draw.digest)

                let theirs = try ecdsa.signature(of: draw.digest, secretKey: draw.secretKey)
                let other = try NIST.FIPS.`186`.ECDSA.P384.Signature(rawRepresentation: Self.raw(theirs))
                guard mine.publicKey.isValidSignature(other, digest: digest) else { throw Difference.theirSignature }

                let changed = draw.changed(theirs)
                let verdict = mine.publicKey.isValidSignature(
                    try NIST.FIPS.`186`.ECDSA.P384.Signature(rawRepresentation: Self.raw(changed)),
                    digest: digest
                )
                let reference = try ecdsa.verifies(changed, of: draw.digest, publicKey: publicKey)
                guard verdict == reference else {
                    throw Difference.changed(signature: changed, mine: verdict, reference: reference)
                }
            }
        }
    }
#endif
