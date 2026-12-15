PAYCRYPT CSECT
* Payroll z/OS HLASM crypto module: CPACF AES-256-GCM, SHA-256,
* ICSF ML-KEM PQC key encapsulation, and legacy DES routine.
         LHI   R0,X'14'               AES-256-CBC via CPACF KMC
         KMC   R2,R4
         LHI   R0,X'14'               AES-256-GCM via CPACF KMA
         KMA   R2,R6,R4
         LHI   R0,X'02'               SHA-256 via CPACF KIMD
         KIMD  R0,R2
         LHI   R0,X'01'               Legacy DEA/DES via CPACF KM
         KM    R2,R4
         CALL  CSNDPKG,(RC,RSN,EXLEN,EXDATA,RULCNT,PQC_RULE,KEYLBL)
         CALL  GSK_ENVIRONMENT_OPEN,(ENV_HANDLE)
         CALL  IRRSDL00,(RC,RSN)
         BR    R14
PQC_RULE DC    CL8'KYBER   '
KEYLBL   DC    CL64'PAYROLL.PQC.MLKEM.KEY'
AES_KEY  DC    XL16'00112233445566778899AABBCCDDEEFF'
         END   PAYCRYPT
