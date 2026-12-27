internal import NIST_FIPS_180

extension NIST.FIPS.`186`.ECDSA.P384 {

    @frozen public struct PublicKey: Hashable {

        public let x: [UInt8]

        public let y: [UInt8]

        let point: Point

        public init(x: [UInt8], y: [UInt8]) throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
            guard x.count == 48 else { throw .coordinateLength(x.count) }
            guard y.count == 48 else { throw .coordinateLength(y.count) }
            self.point = try Point(x: Limbs(bigEndian: x), y: Limbs(bigEndian: y))
            self.x = x
            self.y = y
        }

        init(x: [UInt8], y: [UInt8], point: Point) {
            self.x = x
            self.y = y
            self.point = point
        }

        public init(uncompressed bytes: [UInt8]) throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
            guard bytes.count == 97, bytes[0] == 0x04 else { throw .encoding }
            try self.init(x: Array(bytes.dropFirst().prefix(48)), y: Array(bytes.suffix(48)))
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.PublicKey {

    public var uncompressed: [UInt8] { [0x04] + x + y }

    public func multiplied(
        by key: NIST.FIPS.`186`.ECDSA.P384.PrivateKey
    ) throws(NIST.FIPS.`186`.ECDSA.P384.Error) -> Self {
        let affine = point.multiplied(by: key.scalar.marked).affine
        let point = try NIST.FIPS.`186`.ECDSA.P384.Point(x: affine.x, y: affine.y)
        return Self(x: affine.x.bigEndian, y: affine.y.bigEndian, point: point)
    }

    public func isValidSignature(_ signature: NIST.FIPS.`186`.ECDSA.P384.Signature, for message: [UInt8]) -> Bool {
        let digest = [UInt8](bitPatterns: NIST.FIPS.`180`.SHA384.digest(message.span.bytes))
        return isValidSignature(signature, digest: digest)
    }

    public func isValidSignature(_ signature: NIST.FIPS.`186`.ECDSA.P384.Signature, digest: [UInt8]) -> Bool {
        typealias Limbs = NIST.FIPS.`186`.ECDSA.P384.Limbs
        typealias Point = NIST.FIPS.`186`.ECDSA.P384.Point
        let order = NIST.FIPS.`186`.ECDSA.P384.Modulus.order

        let r = Limbs(bigEndian: signature.r)
        let s = Limbs(bigEndian: signature.s)
        guard !r.isZero, !s.isZero, r.isLess(than: order.m), s.isLess(than: order.m) else { return false }

        var e = Limbs(bigEndian: digest)
        if !e.isLess(than: order.m) {
            e = e.subtracting(order.m).difference
        }

        let w = order.invert(order.montgomery(s))
        let u1 = order.multiply(e, w)
        let u2 = order.multiply(r, w)

        let g = Point.generator
        let q = point
        let gq = g.adding(q)
        var sum = Point.infinity
        for index in stride(from: 383, through: 0, by: -1) {
            sum = sum.doubled()
            switch (u1.bit(index), u2.bit(index)) {
            case (true, true): sum = sum.adding(gq)
            case (true, false): sum = sum.adding(g)
            case (false, true): sum = sum.adding(q)
            case (false, false): break
            }
        }

        guard !sum.isInfinity else { return false }
        var x = sum.affineX
        if !x.isLess(than: order.m) {
            x = x.subtracting(order.m).difference
        }
        return x == r
    }
}
