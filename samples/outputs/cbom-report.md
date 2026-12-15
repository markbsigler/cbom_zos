# z/OS Cryptographic Bill of Materials — PAYROLL-ZOS

## Executive Summary

| Metric | Count |
| --- | ---: |
| Files scanned | 12 |
| Total findings | 64 |
| Critical (weak/broken/hardcoded) | 19 |
| High (quantum-vulnerable asymmetric) | 0 |
| Medium (unresolved / review required) | 3 |
| Low (baseline compliant) | 41 |
| Suppressed (policy) | 1 |
| Quantum-safe findings | 11 |
| Parse diagnostics | 0 |

## Findings by Language / Subsystem

| Language / Subsystem | Findings |
| --- | ---: |
| `attls` | 5 |
| `cics` | 9 |
| `cobol` | 5 |
| `db2` | 10 |
| `hlasm` | 9 |
| `ims` | 8 |
| `jcl` | 6 |
| `pli` | 5 |
| `racf` | 2 |
| `rexx` | 5 |

## Cryptographic Inventory

| Risk | Quantum Status | Language | Asset | Unit | Location | Rule |
| --- | --- | --- | --- | --- | --- | --- |
| LOW | review-required | attls | RACF-Keyring:PAYSRV/PAYRING | PayrollInboundTLS | `samples/payroll-zos/attls/payroll.attls:15` | ZOS-CRYPTO-007 |
| CRITICAL | broken | attls | AT-TLS (TLSv1) | PayrollInboundTLS | `samples/payroll-zos/attls/payroll.attls:19` | ZOS-CRYPTO-004 |
| LOW | review-required | attls | AT-TLS (TLSv1.2) | PayrollInboundTLS | `samples/payroll-zos/attls/payroll.attls:20` | ZOS-CRYPTO-007 |
| LOW | review-required | attls | AT-TLS (TLSv1.3) | PayrollInboundTLS | `samples/payroll-zos/attls/payroll.attls:21` | ZOS-CRYPTO-007 |
| CRITICAL | broken | attls | AT-TLS Cipher Suites | PayrollInboundTLS | `samples/payroll-zos/attls/payroll.attls:25` | ZOS-CRYPTO-001 |
| CRITICAL | broken | cics | CICS ciphers.xml (ciphers.xml) | CIPHERS | `samples/payroll-zos/cics/ciphers.xml:3` | ZOS-CRYPTO-001 |
| LOW | review-required | cics | TLS (CICS TCPIPSERVICE PAYHTTPS) | PAYHTTPS | `samples/payroll-zos/cics/payroll.csd:1` | ZOS-CRYPTO-007 |
| LOW | review-required | cics | CICS-Certificate:PAYROLL-TLS-CERT | PAYHTTPS | `samples/payroll-zos/cics/payroll.csd:1` | ZOS-CRYPTO-007 |
| CRITICAL | broken | cics | CICS-TCPIPSERVICE Plaintext (PAYPLAIN) | PAYPLAIN | `samples/payroll-zos/cics/payroll.csd:4` | ZOS-CRYPTO-004 |
| LOW | review-required | cics | TLS (CICS URIMAP BANKAPI) | BANKAPI | `samples/payroll-zos/cics/payroll.csd:6` | ZOS-CRYPTO-007 |
| LOW | review-required | cics | RACF-Keyring:PAYSRV/CICS.PAYRING | PAYROLL | `samples/payroll-zos/cics/payroll.sit:1` | ZOS-CRYPTO-007 |
| CRITICAL | broken | cics | CICS SIT MINTLSLEVEL (TLS10) | PAYROLL | `samples/payroll-zos/cics/payroll.sit:2` | ZOS-CRYPTO-004 |
| LOW | review-required | cics | CICS SIT MAXTLSLEVEL (TLS13) | PAYROLL | `samples/payroll-zos/cics/payroll.sit:3` | ZOS-CRYPTO-007 |
| LOW | review-required | cobol | CKDS-KeyLabel:PAYROLL.COBOL.AES256.KEY | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:6` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | cobol | AES (CSNBSYE) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:12` | ZOS-CRYPTO-007 |
| LOW | review-required | cobol | System-SSL (GSK_ENVIRONMENT_OPEN) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:13` | ZOS-CRYPTO-007 |
| LOW | review-required | cobol | RACF-R_datalib (IRRSDL00) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:14` | ZOS-CRYPTO-007 |
| MEDIUM | review-required | cobol | COBOL-FUNCTION-RANDOM | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:15` | ZOS-CRYPTO-006 |
| CRITICAL | broken | db2 | 3DES-CBC (Db2 ENCRYPT_TDES) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:17` | ZOS-CRYPTO-001 |
| LOW | quantum-safe | db2 | SHA-256 (Db2 HASH) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:17` | ZOS-CRYPTO-007 |
| CRITICAL | broken | cics | HTTP (EXEC CICS WEB OPEN Plaintext) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:20` | ZOS-CRYPTO-004 |
| LOW | review-required | ims | IMS-DLI-Protected-Segment (EMPKEYSG) | PAYCOB01 | `samples/payroll-zos/cobol/PAYCOB01.cbl:22` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | db2 | AES-256 (Db2 ENCRYPT_AES) | PAYROLL | `samples/payroll-zos/db2/payroll.sql:13` | ZOS-CRYPTO-007 |
| CRITICAL | broken | db2 | 3DES-CBC (Db2 ENCRYPT_TDES) | PAYROLL | `samples/payroll-zos/db2/payroll.sql:14` | ZOS-CRYPTO-001 |
| LOW | quantum-safe | db2 | SHA-256 (Db2 HASH_SHA256) | PAYROLL | `samples/payroll-zos/db2/payroll.sql:16` | ZOS-CRYPTO-007 |
| CRITICAL | broken | db2 | MD5 (Db2 HASH) | PAYROLL | `samples/payroll-zos/db2/payroll.sql:15` | ZOS-CRYPTO-001 |
| LOW | review-required | db2 | CKDS-KeyLabel:PAYROLL.DB2.STOGROUP.AES256 | PAYROLL | `samples/payroll-zos/db2/payroll.sql:3` | ZOS-CRYPTO-007 |
| LOW | review-required | db2 | CKDS-KeyLabel:PAYROLL.DB2.EMP.AES256 | PAYROLL | `samples/payroll-zos/db2/payroll.sql:9` | ZOS-CRYPTO-007 |
| CRITICAL | review-required | db2 | DB2_ENCRYPTION_PASSWORD | PAYROLL | `samples/payroll-zos/db2/payroll.sql:11` | ZOS-CRYPTO-003 |
| LOW | quantum-safe | hlasm | AES-256-CBC | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:5` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | hlasm | AES-256-GCM | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:7` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | hlasm | SHA-256 | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:9` | ZOS-CRYPTO-007 |
| CRITICAL | broken | hlasm | DEA | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:11` | ZOS-CRYPTO-001 |
| MEDIUM | review-required | hlasm | ICSF-PKA-Key-Generate | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:12` | ZOS-CRYPTO-006 |
| LOW | review-required | hlasm | ICSF-Key-Label (PAYROLL.PQC.MLKEM.KEY) | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:12` | ZOS-CRYPTO-007 |
| LOW | review-required | hlasm | System-SSL (GSK_ENVIRONMENT_OPEN) | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:13` | ZOS-CRYPTO-007 |
| LOW | review-required | hlasm | RACF-R_datalib (IRRSDL00) | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:14` | ZOS-CRYPTO-007 |
| CRITICAL | review-required | hlasm | AES_KEY | PAYCRYPT | `samples/payroll-zos/hlasm/PAYCRYPT.asm:18` | ZOS-CRYPTO-003 |
| LOW | review-required | ims | TLS (IMS Connect SSLPORT) | PAYHWS1 | `samples/payroll-zos/ims/HWSCFG01.hwscfg:2` | ZOS-CRYPTO-007 |
| LOW | review-required | ims | IMS Connect SSLENVAR (HWSSSL01) | PAYHWS1 | `samples/payroll-zos/ims/HWSCFG01.hwscfg:2` | ZOS-CRYPTO-007 |
| CRITICAL | broken | ims | IMS Connect GSK Cipher Suites | PAYHWS1 | `samples/payroll-zos/ims/HWSCFG01.hwscfg:5` | ZOS-CRYPTO-001 |
| CRITICAL | broken | ims | IMS Connect TLS (GSK_PROTOCOL_TLSV1) | PAYHWS1 | `samples/payroll-zos/ims/HWSCFG01.hwscfg:4` | ZOS-CRYPTO-004 |
| LOW | review-required | ims | RACF-Keyring:PAYSRV/IMS.PAYRING | PAYHWS1 | `samples/payroll-zos/ims/HWSCFG01.hwscfg:3` | ZOS-CRYPTO-007 |
| LOW | review-required | ims | IMS-Segment-Crypto-Exit (AESENCR0) | PAYEMPDB | `samples/payroll-zos/ims/PAYEMPDB.dbd:3` | ZOS-CRYPTO-007 |
| LOW | review-required | ims | CKDS-KeyLabel:PAYROLL.IMS.EMPDB.AES256 | PAYEMPDB | `samples/payroll-zos/ims/PAYEMPDB.dbd:2` | ZOS-CRYPTO-007 |
| LOW | review-required | jcl | CKDS-KeyLabel:PAYROLL.VSAM.AES256 | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:5` | ZOS-CRYPTO-007 |
| LOW | review-required | jcl | ICSF-KGUP (CSFKGUP) | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:9` | ZOS-CRYPTO-007 |
| CRITICAL | broken | jcl | FTP (Plaintext JCL Step) | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:19` | ZOS-CRYPTO-004 |
| LOW | review-required | jcl | CKDS-KeyLabel:PAYROLL.KSDS.AES256 | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:7` | ZOS-CRYPTO-007 |
| LOW | review-required | jcl | CKDS-KeyLabel:LEGACY.PAYROLL.DES | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:11` | ZOS-CRYPTO-007 |
| CRITICAL | broken | jcl | DES (CSFKGUP) | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:11` | ZOS-CRYPTO-001 |
| CRITICAL | broken | racf | RSA-1024 (RACDCERT) | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:15` | ZOS-CRYPTO-001 |
| LOW | review-required | racf | RACF-Keyring:PAYRING | PAYBATCH | `samples/payroll-zos/jcl/PAYBATCH.jcl:17` | ZOS-CRYPTO-007 |
| LOW | review-required | pli | CKDS-KeyLabel:PAYROLL.PLI.AES256.KEY | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:4` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | pli | AES (CSNBSYE) | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:10` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | pli | SHA-256 | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:11` | ZOS-CRYPTO-007 |
| CRITICAL | broken | pli | MD5 | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:12` | ZOS-CRYPTO-001 |
| MEDIUM | review-required | pli | PLI-BUILTIN-RANDOM | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:13` | ZOS-CRYPTO-006 |
| LOW | quantum-safe | db2 | AES-256 (Db2 ENCRYPT_AES) | PAYPLI01 | `samples/payroll-zos/pli/PAYPLI01.pli:16` | ZOS-CRYPTO-007 |
| LOW | quantum-safe | rexx | AES (CSNBSYE) | PAYROT | `samples/payroll-zos/rexx/PAYROT.rexx:4` | ZOS-CRYPTO-007 |
| LOW | review-required | rexx | CKDS-KeyLabel:PAYROLL.AUDIT.AES256 | PAYROT | `samples/payroll-zos/rexx/PAYROT.rexx:3` | ZOS-CRYPTO-007 |
| CRITICAL | broken | rexx | FTP (Plaintext) | PAYROT | `samples/payroll-zos/rexx/PAYROT.rexx:8` | ZOS-CRYPTO-004 |
| HIGH (suppressed) | quantum-vulnerable | rexx | RSA-2048 (RACDCERT) | PAYROT | `samples/payroll-zos/rexx/PAYROT.rexx:5` | ZOS-CRYPTO-005 |
| LOW | review-required | rexx | RACF-Keyring:PAYRING | PAYROT | `samples/payroll-zos/rexx/PAYROT.rexx:7` | ZOS-CRYPTO-007 |

