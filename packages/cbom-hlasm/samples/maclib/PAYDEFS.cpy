*---------------------------------------------------------------------* 00010000
* PAYDEFS - SHARED CRYPTOGRAPHIC CONSTANTS & RULE ARRAYS (COPYBOOK)   * 00020000
*---------------------------------------------------------------------* 00030000
CPY_GCM  EQU   20                  CPACF KMA AES-256-GCM FUNCTION CODE  00040000
CPY_SH3  EQU   B'100001'           CPACF KIMD SHA3-256 (33)             00050000
CPY_TRN  EQU   114                 CPACF PRNO TRNG FUNCTION CODE        00060000
CPY_KEM  DC    CL10'ML-KEM-768',                                       X00070000
               CL8'ML-KEM  '       64-BIT ICSF ML-KEM-768 RULE ARRAY    00080000
CPY_SALT DC    XL16'FEDCBA98765432100123456789ABCDEF'  SHARED SALT      00090000
