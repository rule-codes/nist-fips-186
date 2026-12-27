#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import NIST_FIPS_186
    import Testing

    extension Allocations {
        static let component: [UInt8] = [UInt8](repeating: 0x5A, count: 32)
        static let longComponent: [UInt8] = [UInt8](repeating: 0x5A, count: 48)
        static let longX: [UInt8] = [
            0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e,
            0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
            0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d,
            0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
        ]
        static let longY: [UInt8] = [
            0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf,
            0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c,
            0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce,
            0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
        ]

        @Test
        func `Signature keeps components of 32 bytes as given`() {
            Self.record("NIST.FIPS.`186`.ECDSA.P256.Signature.init(r:s:)", expected: 0) {
                do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                    Benchmark.consume(try NIST.FIPS.`186`.ECDSA.P256.Signature(r: Self.component, s: Self.component))
                } catch {}
            }
        }

        @Test
        func `Signature keeps components of 48 bytes as given`() {
            Self.record("NIST.FIPS.`186`.ECDSA.P384.Signature.init(r:s:)", expected: 0) {
                do throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
                    Benchmark.consume(
                        try NIST.FIPS.`186`.ECDSA.P384.Signature(r: Self.longComponent, s: Self.longComponent)
                    )
                } catch {}
            }
        }

        @Test
        func `Verifying a P-256 signature of a digest makes no array`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: Self.component).publicKey
            let signature = try NIST.FIPS.`186`.ECDSA.P256.Signature(r: Self.component, s: Self.component)
            Self.record("NIST.FIPS.`186`.ECDSA.P256.PublicKey.isValidSignature(_:digest:)", expected: 0) {
                Benchmark.consume(key.isValidSignature(signature, digest: Self.component))
            }
        }

        @Test
        func `Verifying a P-256 signature of a message makes the digest as one array only`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: Self.component).publicKey
            let signature = try NIST.FIPS.`186`.ECDSA.P256.Signature(r: Self.component, s: Self.component)
            Self.record("NIST.FIPS.`186`.ECDSA.P256.PublicKey.isValidSignature(_:for:)", expected: 1) {
                Benchmark.consume(key.isValidSignature(signature, for: Self.component))
            }
        }

        @Test
        func `Verifying a P-384 signature of a digest makes no array`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P384.PublicKey(x: Self.longX, y: Self.longY)
            let signature = try NIST.FIPS.`186`.ECDSA.P384.Signature(r: Self.longComponent, s: Self.longComponent)
            Self.record("NIST.FIPS.`186`.ECDSA.P384.PublicKey.isValidSignature(_:digest:)", expected: 0) {
                Benchmark.consume(key.isValidSignature(signature, digest: Self.component))
            }
        }

        @Test
        func `Verifying a P-384 signature of a message makes the digest as one array only`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P384.PublicKey(x: Self.longX, y: Self.longY)
            let signature = try NIST.FIPS.`186`.ECDSA.P384.Signature(r: Self.longComponent, s: Self.longComponent)
            Self.record("NIST.FIPS.`186`.ECDSA.P384.PublicKey.isValidSignature(_:for:)", expected: 1) {
                Benchmark.consume(key.isValidSignature(signature, for: Self.component))
            }
        }

        @Test
        func `A point times a key makes the two coordinates`() throws {
            let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: Self.component)
            Self.record("NIST.FIPS.`186`.ECDSA.P256.PublicKey.multiplied(by:)", expected: 2) {
                do throws(NIST.FIPS.`186`.ECDSA.P256.Error) {
                    Benchmark.consume(try key.publicKey.multiplied(by: key))
                } catch {}
            }
        }
    }
#endif
