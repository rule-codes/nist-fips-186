extension NIST.FIPS.`186`.ECDSA.P384 {

    @usableFromInline struct Point: Sendable, Hashable {
        var x: Limbs
        var y: Limbs
        var z: Limbs
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.Point {

    typealias Limbs = NIST.FIPS.`186`.ECDSA.P384.Limbs

    private static var field: NIST.FIPS.`186`.ECDSA.P384.Modulus { .field }

    static let infinity = Self(x: .zero, y: field.one, z: .zero)

    static let generator = Self(
        x: Limbs(0x3dd0_7566_49c0_b528, 0x20e3_78e2_a0d6_ce38, 0x879c_3afc_541b_4d6e, 0x6454_8684_59a3_0eff, 0x812f_f723_614e_de2b, 0x4d3a_adc2_299e_1513),
        y: Limbs(0x2304_3dad_4b03_a4fe, 0xa1bf_a8bf_7bb4_a9ac, 0x8bad_e756_2e83_b050, 0xc6c3_5219_68f4_ffd9, 0xdd80_0226_3969_a840, 0x2b78_abc2_5a15_c5e9),
        z: field.one
    )

    static let b = Limbs(0x0811_8871_9d41_2dcc, 0xf729_add8_7a4c_32ec, 0x77f2_209b_1920_022e, 0xe337_4bee_9493_8ae2, 0xb62b_21f4_1f02_2094, 0xcd08_114b_604f_bff9)

    var isInfinity: Bool { z.isZero }

    init(x: Limbs, y: Limbs) throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
        let f = Self.field
        guard x.isLess(than: f.m), y.isLess(than: f.m) else { throw .coordinate }
        let mx = f.montgomery(x)
        let my = f.montgomery(y)
        let x3 = f.multiply(f.multiply(mx, mx), mx)
        let threeX = f.add(f.add(mx, mx), mx)
        guard f.multiply(my, my) == f.add(f.subtract(x3, threeX), Self.b) else { throw .notOnCurve }
        self.init(x: mx, y: my, z: f.one)
    }

    init(multiple affine: (x: Limbs, y: Limbs)) {
        let f = Self.field
        self.init(x: f.montgomery(affine.x), y: f.montgomery(affine.y), z: f.one)
    }

    func doubled() -> Self {
        let point = Self.field.doubled((x, y, z), b: Self.b)
        return Self(x: point.x, y: point.y, z: point.z)
    }

    func adding(_ other: Self) -> Self {
        let point = Self.field.sum((x, y, z), (other.x, other.y, other.z), b: Self.b)
        return Self(x: point.x, y: point.y, z: point.z)
    }

    var affineX: Limbs {
        let f = Self.field
        return f.standard(f.multiply(x, f.invert(z)))
    }

    var affine: (x: Limbs, y: Limbs) {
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

    func multiplied(by scalar: Limbs) -> Self {
        var r0 = Self.infinity
        var r1 = self
        for index in stride(from: 383, through: 0, by: -1) {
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
