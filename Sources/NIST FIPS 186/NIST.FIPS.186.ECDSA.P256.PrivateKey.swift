internal import Byte
internal import CPU
internal import NIST_FIPS_180

extension NIST.FIPS.`186`.ECDSA.P256 {

    @frozen public struct PrivateKey {

        public let publicKey: PublicKey

        let scalar: Limbs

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
            guard let point = Point(x: x, y: y) else { throw .notOnCurve }
            self.publicKey = PublicKey(x: x.bigEndian, y: y.bigEndian, point: point)
            self.scalar = scalar
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.PrivateKey {

    public var rawRepresentation: [UInt8] { scalar.marked.bigEndian }

    public func signature(for message: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Signature {
        let digest = NIST.FIPS.`180`.SHA256.digest(message.map(Byte.init(_:))).bytes.map(\.underlying)
        return signature(digest: digest)
    }

    public func signature(digest: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Signature {
        let order = NIST.FIPS.`186`.ECDSA.P256.Modulus.order
        let scalar = scalar.marked
        let e = Self.integer(digest)
        var nonces = Nonces(key: scalar.bigEndian, digest: e.bigEndian)
        while true {
            let k = nonces.next()
            let r = NIST.FIPS.`186`.ECDSA.P256.Point.generator.multiplied(by: k).affineX.reduced(below: order.m).released
            guard !r.isZero else { continue }
            let inverse = order.invert(order.montgomery(k))
            let product = order.multiply(order.montgomery(r), scalar)
            let s = order.multiply(inverse, order.add(e, product)).released
            guard !s.isZero else { continue }
            return NIST.FIPS.`186`.ECDSA.P256.Signature(r: r, s: s)
        }
    }

    static func integer(_ digest: [UInt8]) -> NIST.FIPS.`186`.ECDSA.P256.Limbs {
        let order = NIST.FIPS.`186`.ECDSA.P256.Modulus.order
        let leftmost = Array(digest.prefix(32))
        let e = NIST.FIPS.`186`.ECDSA.P256.Limbs(bigEndian: [UInt8](repeating: 0, count: 32 - leftmost.count) + leftmost)
        return e.reduced(below: order.m)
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
