import Testing

@testable import NIST_FIPS_186

extension NIST.FIPS.`186`.ECDSA.P256.Limbs {
    @Suite
    struct Test {

        typealias Limbs = NIST.FIPS.`186`.ECDSA.P256.Limbs

        static let bytes = [UInt8](1...32)

        @Test
        func `32 bytes are read with the first byte as the highest, and written back`() {
            let limbs = Limbs(bigEndian: Self.bytes)
            #expect(limbs == Limbs(0x191a_1b1c_1d1e_1f20, 0x1112_1314_1516_1718, 0x090a_0b0c_0d0e_0f10, 0x0102_0304_0506_0708))
            #expect(limbs.bigEndian == Self.bytes)
        }

        @Test(arguments: [0, 1, 7, 8, 9, 31])
        func `fewer bytes are the same number as with zeros before them`(_ count: Int) {
            let short = Array(Self.bytes.prefix(count))
            #expect(Limbs(bigEndian: short).bigEndian == [UInt8](repeating: 0, count: 32 - count) + short)
        }

        @Test
        func `of more bytes the leftmost 32 count`() {
            #expect(Limbs(bigEndian: Self.bytes + [0xff, 0xff]).bigEndian == Self.bytes)
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.Limbs {
    @Suite
    struct Test {

        typealias Limbs = NIST.FIPS.`186`.ECDSA.P384.Limbs

        static let bytes = [UInt8](1...48)

        static let limbs = Limbs(
            0x292a_2b2c_2d2e_2f30,
            0x2122_2324_2526_2728,
            0x191a_1b1c_1d1e_1f20,
            0x1112_1314_1516_1718,
            0x090a_0b0c_0d0e_0f10,
            0x0102_0304_0506_0708
        )

        @Test
        func `48 bytes are read with the first byte as the highest`() {
            #expect(Limbs(bigEndian: Self.bytes) == Self.limbs)
        }

        @Test(arguments: [0, 1, 7, 8, 9, 47])
        func `fewer bytes are the same number as with zeros before them`(_ count: Int) {
            let short = Array(Self.bytes.prefix(count))
            #expect(Limbs(bigEndian: short) == Limbs(bigEndian: [UInt8](repeating: 0, count: 48 - count) + short))
        }

        @Test
        func `of more bytes the leftmost 48 count`() {
            #expect(Limbs(bigEndian: Self.bytes + [0xff, 0xff]) == Self.limbs)
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {
    @Suite
    struct `Nonce Test` {

        @Test
        func `wiped nonces hold no byte of the key's nonces`() {
            var nonces = NIST.FIPS.`186`.ECDSA.P256.PrivateKey.Nonces(key: [UInt8](1...32), digest: [UInt8](1...32))
            nonces.wipe()
            #expect(nonces.k.allSatisfy { $0 == 0 })
            #expect(nonces.v.allSatisfy { $0 == 0 })
        }

        @Test
        func `a nonce that makes s zero gives no signature`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(
                rawRepresentation: hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
            )
            let e = NIST.FIPS.`186`.ECDSA.P256.Limbs(
                bigEndian: hex("a6d108ed6af34b3a4939fdfbda6d82fca9b5abb5eebe078555e68899cb1e767e")
            )
            #expect(key.signature(of: e, nonce: NIST.FIPS.`186`.ECDSA.P256.Limbs(1, 0, 0, 0)) == nil)
            #expect(key.signature(of: e, nonce: NIST.FIPS.`186`.ECDSA.P256.Limbs(2, 0, 0, 0)) != nil)
        }
    }
}
