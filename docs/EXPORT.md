# Export control notes (US EAR)

Not legal advice. Checked 2026-12-15.

- CryptoLab's source code is published openly on GitHub under GPL-3.0. Publicly available encryption source code
  (and object code built from it) is **not subject to the US Export Administration Regulations**
  (15 CFR 734.3(b)(3) and 734.7, with 742.15(b)).
- Since the BIS rule of March 29 2021, no government email is needed for code that uses only **standard**
  cryptography (AES, SHA-2, RSA, ECDH, ... via RustCrypto).
- CryptoLab also has **teaching ciphers** (toy RSA/ECDH/hash, Feistel and SPN designs with custom S-boxes) that are
  deliberately weak and are not standards. To be safe, KoolHippo LLC can send the one-time, free notice under
  742.15(b): an email with the repository URL to **crypt@bis.doc.gov** and **enc@nsa.gov** (draft below). Send it
  again only if the repository URL changes.
- KoolHippo LLC does not knowingly provide CryptoLab to embargoed countries or restricted parties; GitHub applies US
  sanctions on its side. The EAR does not otherwise restrict who may download published code.

## Draft notice (owner sends from koolhippollc@gmail.com; not sent yet)

> To: crypt@bis.doc.gov, enc@nsa.gov
> Subject: Publicly available encryption source code notification, 15 CFR 742.15(b): CryptoLab
>
> KoolHippo LLC (Alabama, USA) publishes the open-source educational program CryptoLab, which contains publicly
> available encryption source code, including non-standard teaching ciphers.
> Source code URL: https://github.com/cybergorisrepo-cmyk/cryptolab
> Contact: koolhippollc@gmail.com
