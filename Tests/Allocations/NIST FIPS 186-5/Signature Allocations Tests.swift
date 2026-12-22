#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import NIST_FIPS_186_5
    import Testing

    extension Allocations {
        static let component: [UInt8] = [UInt8](repeating: 0x5A, count: 32)
        static let longComponent: [UInt8] = [UInt8](repeating: 0x5A, count: 48)

        @Test
        func `Signature keeps components of 32 bytes as given`() {
            Self.record("NIST.FIPS.`186`.`5`.ECDSA.P256.Signature.init(r:s:)", expected: 0) {
                do throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
                    Benchmark.consume(try NIST.FIPS.`186`.`5`.ECDSA.P256.Signature(r: Self.component, s: Self.component))
                } catch {}
            }
        }

        @Test
        func `Signature keeps components of 48 bytes as given`() {
            Self.record("NIST.FIPS.`186`.`5`.ECDSA.P384.Signature.init(r:s:)", expected: 0) {
                do throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) {
                    Benchmark.consume(
                        try NIST.FIPS.`186`.`5`.ECDSA.P384.Signature(r: Self.longComponent, s: Self.longComponent)
                    )
                } catch {}
            }
        }
    }
#endif
