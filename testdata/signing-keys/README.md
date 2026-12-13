Throwaway TEST private keys made with the OpenSSL 3.5 CLI (`openssl genpkey`,
OpenSSL's default PKCS #8 encodings: ML-DSA "seed and expanded key", one
ML-DSA-65 seed-only key, SLH-DSA, Ed448, secp256k1 as PKCS #8 and SEC 1) and
keys the library must refuse (RSA-1024, brainpoolP256r1, P-224, X25519, X448).
`signkeys_test.go` reads them to check that keys made by another
implementation load, and that the refused ones are refused. They protect
nothing.
