internal import Byte
internal import NIST_FIPS_180_4

extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    @frozen public struct PrivateKey {

        public let publicKey: PublicKey

        let scalar: Limbs

        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            guard bytes.count == 32 else { throw .scalarLength(bytes.count) }
            let scalar = Limbs(bigEndian: bytes)
            guard !scalar.isZero, scalar.isLess(than: Modulus.order.m) else { throw .scalar }
            let affine = Point.generator.multiplied(by: scalar).affine
            guard let point = Point(x: affine.x, y: affine.y) else { throw .notOnCurve }
            self.publicKey = PublicKey(x: affine.x.bigEndian, y: affine.y.bigEndian, point: point)
            self.scalar = scalar
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.PrivateKey {

    public var rawRepresentation: [UInt8] { scalar.bigEndian }

    public func signature(for message: [UInt8]) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Signature {
        let digest = NIST.FIPS.`180`.`4`.SHA256.digest(message.map(Byte.init(_:))).bytes.map(\.underlying)
        return signature(digest: digest)
    }

    public func signature(digest: [UInt8]) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Signature {
        let order = NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus.order
        let e = Self.integer(digest)
        var nonces = Nonces(key: scalar.bigEndian, digest: e.bigEndian)
        while true {
            let k = nonces.next()
            let r = NIST.FIPS.`186`.`5`.ECDSA.P256.Point.generator.multiplied(by: k).affineX.reduced(below: order.m)
            guard !r.isZero else { continue }
            let inverse = order.invert(order.montgomery(k))
            let product = order.multiply(order.montgomery(r), scalar)
            let s = order.multiply(inverse, order.add(e, product))
            guard !s.isZero else { continue }
            return NIST.FIPS.`186`.`5`.ECDSA.P256.Signature(r: r, s: s)
        }
    }

    static func integer(_ digest: [UInt8]) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let order = NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus.order
        let leftmost = Array(digest.prefix(32))
        let e = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(bigEndian: [UInt8](repeating: 0, count: 32 - leftmost.count) + leftmost)
        return e.reduced(below: order.m)
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.PrivateKey: Swift.Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.publicKey == rhs.publicKey
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey)
    }
}
