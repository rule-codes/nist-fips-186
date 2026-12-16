extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    struct Modulus: Sendable {

        let m: Limbs

        let inverse: UInt64

        let r2: Limbs

        let one: Limbs

        let exponent: Limbs
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus {

    static let field = Self(
        m: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0000, 0xffff_ffff_0000_0001),
        inverse: 0x1,
        r2: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0000_0000_0000_0003, 0xffff_fffb_ffff_ffff, 0xffff_ffff_ffff_fffe, 0x0000_0004_ffff_fffd),
        one: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0000_0000_0000_0001, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_fffe),
        exponent: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xffff_ffff_ffff_fffd, 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0000, 0xffff_ffff_0000_0001)
    )

    static let order = Self(
        m: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000),
        inverse: 0xccd1_c8aa_ee00_bc4f,
        r2: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x8324_4c95_be79_eea2, 0x4699_799c_49bd_6fa6, 0x2845_b239_2b6b_ec59, 0x66e1_2d94_f3d9_5620),
        one: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0c46_353d_039c_daaf, 0x4319_0552_58e8_617b, 0x0000_0000_0000_0000, 0x0000_0000_ffff_ffff),
        exponent: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xf3b9_cac2_fc63_254f, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000)
    )

    func multiply(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        var t0: UInt64 = 0
        var t1: UInt64 = 0
        var t2: UInt64 = 0
        var t3: UInt64 = 0
        var t4: UInt64 = 0
        var t5: UInt64 = 0
        var carry: UInt64 = 0
        var overflow: UInt64 = 0
        for index in 0..<4 {
            let word = b[index]
            (carry, t0) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l0, word, t0, 0)
            (carry, t1) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l1, word, t1, carry)
            (carry, t2) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l2, word, t2, carry)
            (carry, t3) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l3, word, t3, carry)
            (t4, t5) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.add(t4, carry, 0)

            let q = t0 &* inverse
            (carry, _) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l0, t0, 0)
            (carry, t0) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l1, t1, carry)
            (carry, t1) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l2, t2, carry)
            (carry, t2) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l3, t3, carry)
            (t3, overflow) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.add(t4, carry, 0)
            t4 = t5 &+ overflow
        }
        let result = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(t0, t1, t2, t3)
        let (difference, borrow) = result.subtracting(m)
        return difference.selecting(result, where: 0 &- (borrow & (t4 ^ 1)))
    }

    func add(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let (sum, carry) = a.adding(b)
        let (difference, borrow) = sum.subtracting(m)
        return difference.selecting(sum, where: 0 &- (borrow & (carry ^ 1)))
    }

    func subtract(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let (difference, borrow) = a.subtracting(b)
        return difference.adding(NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.zero.selecting(m, where: 0 &- borrow)).sum
    }

    func montgomery(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        multiply(a, r2)
    }

    func standard(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        multiply(a, NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(1, 0, 0, 0))
    }

    func invert(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        var result = one
        for index in stride(from: 255, through: 0, by: -1) {
            result = multiply(result, result)
            if exponent.bit(index) {
                result = multiply(result, a)
            }
        }
        return result
    }
}
