internal import CPU
internal import IETF_RFC_2104

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {

    struct Nonces {

        var k: [UInt8]

        var v: [UInt8]

        init(key: [UInt8], digest: [UInt8]) {
            let hmac = IETF.RFC.`2104`.HMAC(.sha256)
            k = [UInt8](repeating: 0x00, count: 32)
            v = [UInt8](repeating: 0x01, count: 32)
            k = hmac.code(for: v + [0x00] + key + digest, key: k)
            v = hmac.code(for: v, key: k)
            k = hmac.code(for: v + [0x01] + key + digest, key: k)
            v = hmac.code(for: v, key: k)
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey.Nonces {

    mutating func first<Result>(_ accept: (NIST.FIPS.`186`.ECDSA.P256.Limbs) -> Result?) -> Result {
        let hmac = IETF.RFC.`2104`.HMAC(.sha256)
        let order = NIST.FIPS.`186`.ECDSA.P256.Modulus.order.m
        while true {
            v = hmac.code(for: v, key: k)
            let candidate = NIST.FIPS.`186`.ECDSA.P256.Limbs(bigEndian: v)
            if CPU.Secret.release(candidate.union) != 0, CPU.Secret.release(candidate.subtracting(order).borrow) == 1,
                let result = accept(candidate)
            {
                return result
            }
            k = hmac.code(for: v + [0x00], key: k)
            v = hmac.code(for: v, key: k)
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey.Nonces {

    mutating func wipe() {
        CPU.Secret.wipe(&k)
        CPU.Secret.wipe(&v)
    }
}
