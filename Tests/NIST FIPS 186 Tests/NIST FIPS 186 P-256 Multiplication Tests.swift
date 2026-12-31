import CPU
import NIST_FIPS_186
import Testing

extension NIST.FIPS.`186`.ECDSA.P256.PublicKey {
    @Suite
    struct `Multiplication Test` {

        typealias PrivateKey = NIST.FIPS.`186`.ECDSA.P256.PrivateKey
        typealias PublicKey = NIST.FIPS.`186`.ECDSA.P256.PublicKey

        @Test
        func `a point times the key 1 is the point`() throws {
            let point = try PrivateKey(rawRepresentation: hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")).publicKey
            let one = try PrivateKey(rawRepresentation: [UInt8](repeating: 0, count: 31) + [1])
            #expect(point.multiplied(by: one) == point)
        }

        @Test
        func `a times the public key of b is b times the public key of a`() throws {
            let a = try PrivateKey(rawRepresentation: hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534"))
            let b = try PrivateKey(rawRepresentation: hex("38f65d6dce47676044d58ce5139582d568f64bb16098d179dbab07741dd5caf5"))
            #expect(b.publicKey.multiplied(by: a) == a.publicKey.multiplied(by: b))
        }

        @Test
        func `the product is the point of NIST CAVP KAS ECC CDH P-256 count 0`() throws {
            let key = try PrivateKey(rawRepresentation: hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534"))
            let point = try PublicKey(
                uncompressed: hex(
                    "04700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"
                        + "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac"
                )
            )
            #expect(point.multiplied(by: key).x == hex("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b"))
        }

        @Test(arguments: [
            "0000000000000000000000000000000000000000000000000000000000000001",
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        ])
        func `a product is the key that its coordinates are read as`(_ scalar: String) throws {
            let key = try PrivateKey(rawRepresentation: hex(scalar))
            let other = try PrivateKey(rawRepresentation: [UInt8](repeating: 0x42, count: 32)).publicKey
            for product in [key.publicKey, other.multiplied(by: key)] {
                CPU.Secret.release(product.x.span.bytes)
                CPU.Secret.release(product.y.span.bytes)
                #expect(try PublicKey(x: product.x, y: product.y) == product)
            }
        }
    }
}
