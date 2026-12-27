extension NIST.FIPS.`186`.ECDSA.P384 {

    struct Modulus: Sendable, NIST.FIPS.`186`.ECDSA.Field {

        let m: Limbs

        let inverse: UInt64

        let r2: Limbs

        let one: Limbs

        let exponent: Limbs
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.Modulus {

    typealias Limbs = NIST.FIPS.`186`.ECDSA.P384.Limbs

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

    @inline(never)
    func multiply(_ a: Limbs, _ b: Limbs) -> Limbs {
        typealias Word = NIST.FIPS.`186`.ECDSA.P256.Limbs
        var t0: UInt64 = 0
        var t1: UInt64 = 0
        var t2: UInt64 = 0
        var t3: UInt64 = 0
        var t4: UInt64 = 0
        var t5: UInt64 = 0
        var t6: UInt64 = 0
        var t7: UInt64 = 0
        var carry: UInt64 = 0
        var overflow: UInt64 = 0
        func reduce(adding word: UInt64) {
            (carry, t0) = Word.multiplyAdd(a.l0, word, t0, 0)
            (carry, t1) = Word.multiplyAdd(a.l1, word, t1, carry)
            (carry, t2) = Word.multiplyAdd(a.l2, word, t2, carry)
            (carry, t3) = Word.multiplyAdd(a.l3, word, t3, carry)
            (carry, t4) = Word.multiplyAdd(a.l4, word, t4, carry)
            (carry, t5) = Word.multiplyAdd(a.l5, word, t5, carry)
            (t6, t7) = Word.add(t6, carry, 0)

            let q = t0 &* inverse
            (carry, _) = Word.multiplyAdd(q, m.l0, t0, 0)
            (carry, t0) = Word.multiplyAdd(q, m.l1, t1, carry)
            (carry, t1) = Word.multiplyAdd(q, m.l2, t2, carry)
            (carry, t2) = Word.multiplyAdd(q, m.l3, t3, carry)
            (carry, t3) = Word.multiplyAdd(q, m.l4, t4, carry)
            (carry, t4) = Word.multiplyAdd(q, m.l5, t5, carry)
            (t5, overflow) = Word.add(t6, carry, 0)
            t6 = t7 &+ overflow
        }
        reduce(adding: b.l0)
        reduce(adding: b.l1)
        reduce(adding: b.l2)
        reduce(adding: b.l3)
        reduce(adding: b.l4)
        reduce(adding: b.l5)
        let result = Limbs(t0, t1, t2, t3, t4, t5)
        let (difference, borrow) = result.subtracting(m)
        return difference.selecting(result, where: 0 &- (borrow & (t6 ^ 1)))
    }

    func add(_ a: Limbs, _ b: Limbs) -> Limbs {
        let (sum, carry) = a.adding(b)
        let (difference, borrow) = sum.subtracting(m)
        return difference.selecting(sum, where: 0 &- (borrow & (carry ^ 1)))
    }

    func subtract(_ a: Limbs, _ b: Limbs) -> Limbs {
        let (difference, borrow) = a.subtracting(b)
        return difference.adding(Limbs.zero.selecting(m, where: 0 &- borrow)).sum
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
