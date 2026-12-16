import Testing

@testable import NIST_FIPS_186_5

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Point {
    @Suite
    struct Test {

        typealias Point = NIST.FIPS.`186`.`5`.ECDSA.P256.Point
        typealias Limbs = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs

        static let n = Limbs(bigEndian: hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"))

        @Test(arguments: [
            (
                "0000000000000000000000000000000000000000000000000000000000000001",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000002",
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
                "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000003",
                "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
                "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"
            ),
            (
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
                "f888aaee24712fc0d6c26539608bcf244582521ac3167dd661fb4862dd878c2e"
            ),
            (
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"
            ),
        ])
        func `the generator times a scalar is the public key OpenSSL computes`(
            _ scalar: String,
            _ x: String,
            _ y: String
        ) throws {
            let point = Point.generator.multiplied(by: Limbs(bigEndian: hex(scalar)))
            #expect(point.affine.x.bigEndian == hex(x))
            #expect(point.affine.y.bigEndian == hex(y))
            let key = try NIST.FIPS.`186`.`5`.ECDSA.P256.PrivateKey(rawRepresentation: hex(scalar))
            #expect(key.publicKey.x == hex(x))
            #expect(key.publicKey.y == hex(y))
        }

        @Test(arguments: [
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        ])
        func `k times G plus n minus k times G is infinity`(_ scalar: String) {
            let k = Limbs(bigEndian: hex(scalar))
            let sum = Point.generator.multiplied(by: k).adding(Point.generator.multiplied(by: Self.n.subtracting(k).difference))
            #expect(sum.isInfinity)
        }

        @Test
        func `adding a point to itself or to infinity needs no special case`() {
            let g = Point.generator
            let two = Point.generator.multiplied(by: Limbs(2, 0, 0, 0))
            #expect(g.adding(g).affine == two.affine)
            #expect(g.adding(.infinity).affine == g.affine)
            #expect(Point.infinity.adding(g).affine == g.affine)
            #expect(Point.infinity.doubled().isInfinity)
            #expect(g.multiplied(by: .zero).isInfinity)
        }
    }
}
