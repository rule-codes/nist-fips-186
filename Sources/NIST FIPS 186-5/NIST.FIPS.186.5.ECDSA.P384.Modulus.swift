extension NIST.FIPS.`186`.`5`.ECDSA.P384 {

    struct Modulus: Sendable {

        let m: Limbs

        let inverse: UInt64

        let r2: Limbs

        let one: Limbs

        let exponent: Limbs
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P384.Modulus {

    typealias Limbs = NIST.FIPS.`186`.`5`.ECDSA.P384.Limbs

    static let field = Self(
        m: Limbs(0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
        inverse: 0x0000_0001_0000_0001,
        r2: Limbs(0xffff_fffe_0000_0001, 0x0000_0002_0000_0000, 0xffff_fffe_0000_0000, 0x0000_0002_0000_0000, 0x0000_0000_0000_0001, 0x0000_0000_0000_0000),
        one: Limbs(0xffff_ffff_0000_0001, 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0001, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000),
        exponent: Limbs(0x0000_0000_ffff_fffd, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff)
    )

    static let order = Self(
        m: Limbs(0xecec_196a_ccc5_2973, 0x581a_0db2_48b0_a77a, 0xc763_4d81_f437_2ddf, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
        inverse: 0x6ed4_6089_e88f_dc45,
        r2: Limbs(0x2d31_9b24_19b4_09a9, 0xff3d_81e5_df1a_a419, 0xbc3e_483a_fcb8_2947, 0xd40d_4917_4aab_1cc5, 0x3fb0_5b7a_2826_6895, 0x0c84_ee01_2b39_bf21),
        one: Limbs(0x1313_e695_333a_d68d, 0xa7e5_f24d_b74f_5885, 0x389c_b27e_0bc8_d220, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000, 0x0000_0000_0000_0000),
        exponent: Limbs(0xecec_196a_ccc5_2971, 0x581a_0db2_48b0_a77a, 0xc763_4d81_f437_2ddf, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff)
    )

    func multiply(_ a: Limbs, _ b: Limbs) -> Limbs {
        var t = Limbs.zero
        var t6: UInt64 = 0
        var t7: UInt64 = 0
        var carry: UInt64 = 0
        var overflow = false
        for index in 0..<6 {
            let word = b[index]
            carry = 0
            for limb in 0..<6 {
                (carry, t[limb]) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a[limb], word, t[limb], carry)
            }
            (t6, overflow) = t6.addingReportingOverflow(carry)
            t7 = overflow ? 1 : 0

            let q = t[0] &* inverse
            (carry, _) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m[0], t[0], 0)
            for limb in 1..<6 {
                (carry, t[limb - 1]) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m[limb], t[limb], carry)
            }
            (t[5], overflow) = t6.addingReportingOverflow(carry)
            t6 = t7 &+ (overflow ? 1 : 0)
        }
        if t6 != 0 || !t.isLess(than: m) {
            return t.subtracting(m).difference
        }
        return t
    }

    func add(_ a: Limbs, _ b: Limbs) -> Limbs {
        let (sum, carry) = a.adding(b)
        if carry || !sum.isLess(than: m) {
            return sum.subtracting(m).difference
        }
        return sum
    }

    func subtract(_ a: Limbs, _ b: Limbs) -> Limbs {
        let (difference, borrow) = a.subtracting(b)
        return borrow ? difference.adding(m).sum : difference
    }

    func montgomery(_ a: Limbs) -> Limbs {
        multiply(a, r2)
    }

    func standard(_ a: Limbs) -> Limbs {
        multiply(a, Limbs(1, 0, 0, 0, 0, 0))
    }

    func invert(_ a: Limbs) -> Limbs {
        var result = one
        for index in stride(from: 383, through: 0, by: -1) {
            result = multiply(result, result)
            if exponent.bit(index) {
                result = multiply(result, a)
            }
        }
        return result
    }
}
