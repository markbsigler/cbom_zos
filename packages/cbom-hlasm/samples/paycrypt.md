# HLASM Cryptographic Bill of Materials — PAYROLL-CRYPTO

## Executive Summary

| Metric | Count |
| --- | ---: |
| Files scanned | 1 |
| Total findings | 36 |
| Critical (weak/broken/hardcoded) | 5 |
| High (quantum-vulnerable asymmetric) | 3 |
| Medium (unresolved / review required) | 0 |
| Low (baseline compliant) | 27 |
| Suppressed (policy) | 1 |
| Quantum-safe findings | 14 |
| Parse diagnostics | 0 |

## Cryptographic Inventory

| Risk | Quantum Status | Asset | CSECT | Location | Rule |
| --- | --- | --- | --- | --- | --- |
| CRITICAL | review-required | CPY_SALT | - | `samples/maclib/PAYDEFS.cpy:9` | HLASM-CRYPTO-003 |
| LOW | quantum-safe | AES-128-CBC | PAYCRYPT | `samples/paycrypt.hlasm:24` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | AES-128-CBC | PAYCRYPT | `samples/paycrypt.hlasm:26` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | AES-256-GCM | PAYCRYPT | `samples/paycrypt.hlasm:29` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | SHA-512 | PAYCRYPT | `samples/paycrypt.hlasm:31` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | SHA3-256 | PAYCRYPT | `samples/paycrypt.hlasm:33` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | CMAC-AES-256 | PAYCRYPT | `samples/paycrypt.hlasm:35` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | CPACF-TRNG | PAYCRYPT | `samples/paycrypt.hlasm:38` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | AES-256-CTR | PAYCRYPT | `samples/paycrypt.hlasm:45` | HLASM-CRYPTO-007 |
| CRITICAL | review-required | AES-128 | PAYCRYPT | `samples/paycrypt.hlasm:48` | HLASM-CRYPTO-002 |
| LOW | review-required | CPACF-KMO-BlockCipher | PAYCRYPT | `samples/paycrypt.hlasm:50` | HLASM-CRYPTO-006 |
| LOW | review-required | ICSF-HMAC | PAYCRYPT | `samples/paycrypt.hlasm:52` | HLASM-CRYPTO-006 |
| LOW | quantum-safe | AES-CBC (CSNBSAE) | PAYCRYPT | `samples/paycrypt.hlasm:60` | HLASM-CRYPTO-007 |
| LOW | review-required | ICSF-Key-Label (PAYROLL.MASTER.AES256.KEY) | PAYCRYPT | `samples/paycrypt.hlasm:60` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | AES-CBC (CSFPSKD) | PAYCRYPT | `samples/paycrypt.hlasm:61` | HLASM-CRYPTO-007 |
| LOW | review-required | RACF-R_datalib (IRRSDL00) | PAYCRYPT | `samples/paycrypt.hlasm:63` | HLASM-CRYPTO-007 |
| LOW | review-required | RACF-R_PKIServ (IRRSPX00) | PAYCRYPT | `samples/paycrypt.hlasm:65` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | CORP-AES-256-GCM | PAYCRYPT | `samples/paycrypt.hlasm:67` | HLASM-CRYPTO-007 |
| CRITICAL | review-required | AESKEY | PAYCRYPT | `samples/paycrypt.hlasm:77` | HLASM-CRYPTO-003 |
| CRITICAL | review-required | CBC_IV | PAYCRYPT | `samples/paycrypt.hlasm:78` | HLASM-CRYPTO-003 |
| HIGH | quantum-vulnerable | ECDSA-P384 | PAYPQC | `samples/paycrypt.hlasm:88` | HLASM-CRYPTO-005 |
| HIGH | quantum-vulnerable | PCKMO-ECC-P256-KeyWrap | PAYPQC | `samples/paycrypt.hlasm:90` | HLASM-CRYPTO-005 |
| LOW | quantum-safe | ML-DSA-65 (CSNDDSG) | PAYPQC | `samples/paycrypt.hlasm:93` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | ML-KEM-768 (CSNFPKG) | PAYPQC | `samples/paycrypt.hlasm:94` | HLASM-CRYPTO-007 |
| HIGH | quantum-vulnerable | ICSF-ECC-Diffie-Hellman | PAYPQC | `samples/paycrypt.hlasm:95` | HLASM-CRYPTO-005 |
| LOW | review-required | System-SSL (GSK_ENVIRONMENT_OPEN) | PAYTLS | `samples/paycrypt.hlasm:103` | HLASM-CRYPTO-007 |
| LOW | review-required | System-SSL (GSK_ATTRIBUTE_SET_ENUM) | PAYTLS | `samples/paycrypt.hlasm:104` | HLASM-CRYPTO-007 |
| LOW | quantum-safe | System-SSL TLS 1.3 (GSK_PROTOCOL_TLSV1_3) | PAYTLS | `samples/paycrypt.hlasm:104` | HLASM-CRYPTO-007 |
| LOW | review-required | System-SSL (GSK_PROTOCOL_TLSV1_3_ON) | PAYTLS | `samples/paycrypt.hlasm:104` | HLASM-CRYPTO-007 |
| LOW | review-required | System-SSL (GSK_ATTRIBUTE_SET_ENUM) | PAYTLS | `samples/paycrypt.hlasm:106` | HLASM-CRYPTO-007 |
| CRITICAL | broken | System-SSL TLS 1.0 (GSK_PROTOCOL_TLSV1_0) | PAYTLS | `samples/paycrypt.hlasm:106` | HLASM-CRYPTO-004 |
| LOW | review-required | System-SSL (GSK_PROTOCOL_TLSV1_0_ON) | PAYTLS | `samples/paycrypt.hlasm:106` | HLASM-CRYPTO-007 |
| LOW | review-required | System-SSL (GSK_ATTRIBUTE_SET_BUFFER) | PAYTLS | `samples/paycrypt.hlasm:108` | HLASM-CRYPTO-007 |
| LOW | review-required | System-SSL (GSK_V3_CIPHER_SPECS_EXPANDED) | PAYTLS | `samples/paycrypt.hlasm:108` | HLASM-CRYPTO-007 |
| LOW | review-required | zOS-AT-TLS (SIOCTTLSCTL) | PAYTLS | `samples/paycrypt.hlasm:110` | HLASM-CRYPTO-007 |
| CRITICAL (suppressed) | broken | DEA-CBC | PAYLEG | `samples/paycrypt.hlasm:117` | HLASM-CRYPTO-001 |

