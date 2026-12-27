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

    static let infinity = Self(x: field.one, y: field.one, z: .zero)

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

    func doubled() -> Self {
        guard !isInfinity else { return self }
        let f = Self.field
        let delta = f.multiply(z, z)
        let gamma = f.multiply(y, y)
        let beta = f.multiply(x, gamma)
        let product = f.multiply(f.subtract(x, delta), f.add(x, delta))
        let alpha = f.add(f.add(product, product), product)
        let beta2 = f.add(beta, beta)
        let beta4 = f.add(beta2, beta2)
        let beta8 = f.add(beta4, beta4)
        let x3 = f.subtract(f.multiply(alpha, alpha), beta8)
        let yz = f.add(y, z)
        let z3 = f.subtract(f.subtract(f.multiply(yz, yz), gamma), delta)
        let gammaSquared = f.multiply(gamma, gamma)
        let gammaSquared2 = f.add(gammaSquared, gammaSquared)
        let gammaSquared4 = f.add(gammaSquared2, gammaSquared2)
        let gammaSquared8 = f.add(gammaSquared4, gammaSquared4)
        let y3 = f.subtract(f.multiply(alpha, f.subtract(beta4, x3)), gammaSquared8)
        return Self(x: x3, y: y3, z: z3)
    }

    func adding(_ other: Self) -> Self {
        if isInfinity { return other }
        if other.isInfinity { return self }
        let f = Self.field
        let z1z1 = f.multiply(z, z)
        let z2z2 = f.multiply(other.z, other.z)
        let u1 = f.multiply(x, z2z2)
        let u2 = f.multiply(other.x, z1z1)
        let s1 = f.multiply(y, f.multiply(other.z, z2z2))
        let s2 = f.multiply(other.y, f.multiply(z, z1z1))
        let h = f.subtract(u2, u1)
        let r = f.subtract(s2, s1)
        if h.isZero {
            return r.isZero ? doubled() : .infinity
        }
        let hh = f.multiply(h, h)
        let hhh = f.multiply(h, hh)
        let v = f.multiply(u1, hh)
        let x3 = f.subtract(f.subtract(f.multiply(r, r), hhh), f.add(v, v))
        let y3 = f.subtract(f.multiply(r, f.subtract(v, x3)), f.multiply(s1, hhh))
        let z3 = f.multiply(f.multiply(z, other.z), h)
        return Self(x: x3, y: y3, z: z3)
    }

    var affineX: Limbs {
        let f = Self.field
        let inverse = f.invert(z)
        return f.standard(f.multiply(x, f.multiply(inverse, inverse)))
    }
}
