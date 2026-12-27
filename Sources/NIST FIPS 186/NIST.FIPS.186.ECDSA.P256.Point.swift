extension NIST.FIPS.`186`.ECDSA.P256 {

    @usableFromInline struct Point: Sendable, Hashable {
        var x: Limbs
        var y: Limbs
        var z: Limbs
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.Point {

    private static var field: NIST.FIPS.`186`.ECDSA.P256.Modulus { .field }

    static let infinity = Self(x: .zero, y: field.one, z: .zero)

    static let generator = Self(
        x: NIST.FIPS.`186`.ECDSA.P256.Limbs(0x79e7_30d4_18a9_143c, 0x75ba_95fc_5fed_b601, 0x79fb_732b_7762_2510, 0x1890_5f76_a537_55c6),
        y: NIST.FIPS.`186`.ECDSA.P256.Limbs(0xddf2_5357_ce95_560a, 0x8b4a_b8e4_ba19_e45c, 0xd2e8_8688_dd21_f325, 0x8571_ff18_2588_5d85),
        z: field.one
    )

    static let b = NIST.FIPS.`186`.ECDSA.P256.Limbs(0xd89c_df62_29c4_bddf, 0xacf0_05cd_7884_3090, 0xe5a2_20ab_f721_2ed6, 0xdc30_061d_0487_4834)

    var isInfinity: Bool { z.isZero }

    init(x: NIST.FIPS.`186`.ECDSA.P256.Limbs, y: NIST.FIPS.`186`.ECDSA.P256.Limbs) throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
        let f = Self.field
        guard x.isLess(than: f.m), y.isLess(than: f.m) else { throw .coordinate }
        let mx = f.montgomery(x)
        let my = f.montgomery(y)
        let x3 = f.multiply(f.multiply(mx, mx), mx)
        let threeX = f.add(f.add(mx, mx), mx)
        guard f.multiply(my, my) == f.add(f.subtract(x3, threeX), Self.b) else { throw .notOnCurve }
        self.init(x: mx, y: my, z: f.one)
    }

    func doubled() -> Self {
        let f = Self.field
        let b = Self.b
        var t0 = f.multiply(x, x)
        let t1 = f.multiply(y, y)
        var t2 = f.multiply(z, z)
        var t3 = f.multiply(x, y)
        t3 = f.add(t3, t3)
        var z3 = f.multiply(x, z)
        z3 = f.add(z3, z3)
        var y3 = f.multiply(b, t2)
        y3 = f.subtract(y3, z3)
        var x3 = f.add(y3, y3)
        y3 = f.add(x3, y3)
        x3 = f.subtract(t1, y3)
        y3 = f.add(t1, y3)
        y3 = f.multiply(x3, y3)
        x3 = f.multiply(x3, t3)
        t3 = f.add(t2, t2)
        t2 = f.add(t2, t3)
        z3 = f.multiply(b, z3)
        z3 = f.subtract(z3, t2)
        z3 = f.subtract(z3, t0)
        t3 = f.add(z3, z3)
        z3 = f.add(z3, t3)
        t3 = f.add(t0, t0)
        t0 = f.add(t3, t0)
        t0 = f.subtract(t0, t2)
        t0 = f.multiply(t0, z3)
        y3 = f.add(y3, t0)
        t0 = f.multiply(y, z)
        t0 = f.add(t0, t0)
        z3 = f.multiply(t0, z3)
        x3 = f.subtract(x3, z3)
        z3 = f.multiply(t0, t1)
        z3 = f.add(z3, z3)
        z3 = f.add(z3, z3)
        return Self(x: x3, y: y3, z: z3)
    }

    func adding(_ other: Self) -> Self {
        let f = Self.field
        let b = Self.b
        var t0 = f.multiply(x, other.x)
        var t1 = f.multiply(y, other.y)
        var t2 = f.multiply(z, other.z)
        var t3 = f.add(x, y)
        var t4 = f.add(other.x, other.y)
        t3 = f.multiply(t3, t4)
        t4 = f.add(t0, t1)
        t3 = f.subtract(t3, t4)
        t4 = f.add(y, z)
        var x3 = f.add(other.y, other.z)
        t4 = f.multiply(t4, x3)
        x3 = f.add(t1, t2)
        t4 = f.subtract(t4, x3)
        x3 = f.add(x, z)
        var y3 = f.add(other.x, other.z)
        x3 = f.multiply(x3, y3)
        y3 = f.add(t0, t2)
        y3 = f.subtract(x3, y3)
        var z3 = f.multiply(b, t2)
        x3 = f.subtract(y3, z3)
        z3 = f.add(x3, x3)
        x3 = f.add(x3, z3)
        z3 = f.subtract(t1, x3)
        x3 = f.add(t1, x3)
        y3 = f.multiply(b, y3)
        t1 = f.add(t2, t2)
        t2 = f.add(t1, t2)
        y3 = f.subtract(y3, t2)
        y3 = f.subtract(y3, t0)
        t1 = f.add(y3, y3)
        y3 = f.add(t1, y3)
        t1 = f.add(t0, t0)
        t0 = f.add(t1, t0)
        t0 = f.subtract(t0, t2)
        t1 = f.multiply(t4, y3)
        t2 = f.multiply(t0, y3)
        y3 = f.multiply(x3, z3)
        y3 = f.add(y3, t2)
        x3 = f.multiply(t3, x3)
        x3 = f.subtract(x3, t1)
        z3 = f.multiply(t4, z3)
        t1 = f.multiply(t3, t0)
        z3 = f.add(z3, t1)
        return Self(x: x3, y: y3, z: z3)
    }

    var affineX: NIST.FIPS.`186`.ECDSA.P256.Limbs {
        let f = Self.field
        return f.standard(f.multiply(x, f.invert(z)))
    }

    var affine: (x: NIST.FIPS.`186`.ECDSA.P256.Limbs, y: NIST.FIPS.`186`.ECDSA.P256.Limbs) {
        let f = Self.field
        let inverse = f.invert(z)
        return (f.standard(f.multiply(x, inverse)), f.standard(f.multiply(y, inverse)))
    }

    func selecting(_ other: Self, where mask: UInt64) -> Self {
        Self(
            x: x.selecting(other.x, where: mask),
            y: y.selecting(other.y, where: mask),
            z: z.selecting(other.z, where: mask)
        )
    }

    func multiplied(by scalar: NIST.FIPS.`186`.ECDSA.P256.Limbs) -> Self {
        var r0 = Self.infinity
        var r1 = self
        for index in stride(from: 255, through: 0, by: -1) {
            let mask = scalar.mask(bit: index)
            let a = r0.selecting(r1, where: mask)
            let b = r1.selecting(r0, where: mask)
            let sum = a.adding(b)
            let double = a.doubled()
            r0 = double.selecting(sum, where: mask)
            r1 = sum.selecting(double, where: mask)
        }
        return r0
    }
}
