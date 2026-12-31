internal import CPU
internal import NIST_FIPS_180

extension NIST.FIPS.`186`.ECDSA.P256 {

    public struct PrivateKey: Sendable {

        public let publicKey: PublicKey

        private let held: CPU.Secret.Held<Limbs>

        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
            guard bytes.count == 32 else { throw .scalarLength(bytes.count) }
            CPU.Secret.mark(bytes.span.bytes)
            let scalar = Limbs(bigEndian: bytes)
            guard CPU.Secret.release(scalar.union) != 0,
                CPU.Secret.release(scalar.subtracting(Modulus.order.m).borrow) == 1
            else { throw .scalar }
            let affine = Point.generator.multiplied(by: scalar).affine
            let x = affine.x.released
            let y = affine.y.released
            self.publicKey = PublicKey(x: x.bigEndian, y: y.bigEndian, point: Point(multiple: (x, y)))
            self.held = CPU.Secret.Held(scalar)
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {

    var scalar: NIST.FIPS.`186`.ECDSA.P256.Limbs { held.value }

    public var rawRepresentation: [UInt8] { scalar.marked.bigEndian }

    public func signature(for message: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Signature {
        let digest = [UInt8](bitPatterns: NIST.FIPS.`180`.SHA256.digest(message.span.bytes))
        return signature(digest: digest)
    }

    public func signature(digest: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Signature {
        let e = Self.integer(digest)
        var key = scalar.marked.bigEndian
        var nonces = Nonces(key: key, digest: e.bigEndian)
        defer {
            CPU.Secret.wipe(&key)
            nonces.wipe()
        }
        return nonces.first { k in signature(of: e, nonce: k) }
    }

    func signature(
        of e: NIST.FIPS.`186`.ECDSA.P256.Limbs,
        nonce k: NIST.FIPS.`186`.ECDSA.P256.Limbs
    ) -> NIST.FIPS.`186`.ECDSA.P256.Signature? {
        let order = NIST.FIPS.`186`.ECDSA.P256.Modulus.order
        let r = NIST.FIPS.`186`.ECDSA.P256.Point.generator.multiplied(by: k).affineX.reduced(below: order.m).released
        let inverse = order.invert(order.montgomery(k))
        let product = order.multiply(order.montgomery(r), scalar.marked)
        let s = order.multiply(inverse, order.add(e, product)).released
        guard !r.isZero, !s.isZero else { return nil }
        return NIST.FIPS.`186`.ECDSA.P256.Signature(r: r, s: s)
    }

    static func integer(_ digest: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Limbs {
        let order = NIST.FIPS.`186`.ECDSA.P256.Modulus.order
        return NIST.FIPS.`186`.ECDSA.P256.Limbs(bigEndian: digest).reduced(below: order.m)
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey: Swift.Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.publicKey == rhs.publicKey
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey)
    }
}
