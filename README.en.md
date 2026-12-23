# kzep

[Русский](README.md)

kzep signs and verifies electronic signatures of the National Certification Authority of Kazakhstan (NCA RK, pki.gov.kz) on Windows. It is a small C# program on top of the KalkanCrypt libraries from the NCA RK SDK. Any desktop or server application can call it with two files: a JSON request in, a JSON result out.

It was written for 1C:Document Management, where people work in the 1C thin client on a terminal server. NCALayer does not fit that setup well: it is built for a browser and one user per machine and listens on a single port 13579. kzep runs in the user's session only while signing and then exits, so users on the same server sign independently.

![Signing window](docs/sign-ui.png)

kzep contains no cryptography of its own. Opening keys, signing and verifying are done by KalkanCrypt from the NCA RK SDK, which you obtain from NCA RK yourself. kzep shows the window, passes calls to the library and writes the result.

## How it differs from NCALayer

NCALayer runs all the time and takes commands from web pages over WebSocket. kzep is started by the program that needs a signature, shows a key selection window and exits. Websites built for NCALayer will not work with kzep. It is meant for desktop and server software: 1C, scripts, your own applications.

What kzep does:

- key selection window: a .p12 file, plus Kaztoken, Kazakhstan ID card, eToken, JaCarta and aKey when Kalkan sees them;
- list of keys in the store with owner, organization, role and expiry; AUTH keys, expired keys, keys of another organization and personal keys are greyed out and cannot sign;
- detached CMS signature with the signer certificate and an NCA RK timestamp, or without the timestamp if the TSA is down (the result says so);
- verification of CMS and XMLDSig, certificate details, OCSP status;
- GOST 34.10-2015 (GOST512 keys) and RSA.

The password and key path never leave the kzep process. Only the last key folder is stored in the registry (HKCU\Software\kzep). A signing log without the password goes to %TEMP%\kzep_sign.log.

## Requirements

- Windows 10 or later, 64-bit, including Windows Server with Remote Desktop Services.
- .NET Framework 4.x, which ships with Windows.
- The NCA RK SDK. SDK libraries and NCA certificates are not in this repository: only NCA RK may distribute them.

## NCA RK SDK

NCA RK provides the SDK on request at sdk.pki.gov.kz. Put three files from it next to kzep.exe:

| File | Source | Purpose |
|---|---|---|
| KalkanCrypt64.dll | KalkanCrypt C library, x64 (named KalkanCrypt.dll in the SDK, rename it) | verification |
| KalkanCryptCOM.dll | KalkanCryptCOM component, x64, version 3.0 or later | signing, including GOST 2015 keys |
| Interop.KalkanCryptCOMLib.dll | .NET interop assembly from the SDK samples | lets kzep talk to KalkanCryptCOM |

If your SDK has no interop assembly, generate it with tlbimp from the Windows SDK:

```bat
tlbimp KalkanCryptCOM.dll /out:Interop.KalkanCryptCOMLib.dll /namespace:KalkanCryptCOMLib /machine:X64
```

KalkanCryptCOM does not need to be registered. kzep loads it from its own folder through the application manifest, so no administrator rights are required.

Without KalkanCryptCOM.dll kzep signs through KalkanCrypt64.dll. Older versions of that library cannot sign with GOST 2015 keys.

Download the NCA RK certificates with:

```powershell
powershell -ExecutionPolicy Bypass -File get-certs.ps1
```

They go to certs\gost and certs\rsa. Files whose names start with root are treated as root certificates, the rest as intermediate.

## Build

```bat
build.cmd
```

The script uses csc from .NET Framework, Visual Studio is not needed. Interop.KalkanCryptCOMLib.dll must be in the folder before building. If kzep.ico and logo_white.png (white mark on transparent background, 80×80) are present, they become the program icon and the mark in the window header.

The finished folder:

```
kzep\
  kzep.exe
  KalkanCrypt64.dll
  KalkanCryptCOM.dll
  Interop.KalkanCryptCOMLib.dll
  certs\gost\root_gost_2022.cer, nca_gost_2022.cer
  certs\rsa\root_rsa_2020.cer, nca_rsa_2022.cer
```

## Commands

```
kzep sign-ui <request.json> <result.json>
kzep verify-cms <data|-> <signature.cms> <result.json>
kzep verify-xml <signature.xml> <result.json> [data]
kzep cert <certificate.cer> <result.json>
kzep help
kzep version
```

The exit code is 0 unless the arguments are wrong. Check the ok field of the result, error for the error text, log for details.

### sign-ui

Request ([examples/request.json](examples/request.json)):

```json
{
  "files": ["C:\\Temp\\kzep\\contract.pdf"],
  "title": "Supply contract No. 12 of 06.11.2026",
  "caption": "Signing",
  "signer": "Ivanov Ivan",
  "bin": "123456789012"
}
```

Only files is required. title is shown in the window header, caption in the title bar. With bin set, only keys of that organization (by BIN) can sign. With signer set, kzep warns when the surname and name in the key differ, but still allows signing.

Result: `{"ok":true,"signatures":["base64 CMS", ...]}`, one signature per file in the same order. On cancel: `{"ok":false,"cancel":true}`. If the TSA did not answer, the signature is made without a timestamp and the reason is in tsaError.

### verify-cms

```bat
kzep verify-cms contract.pdf contract.pdf.cms result.json
kzep verify-cms - signed.cms result.json
```

The second form is for a signature that contains the data. In the result ([examples/result-verify.json](examples/result-verify.json)) mathOk is signature integrity, ocspOk is the certificate status at the time of the check, signTime comes from the timestamp, cert holds the signer details.

### verify-xml and cert

verify-xml checks XMLDSig. If you pass the data as the third argument and the XML carries it in a Base64 element, kzep compares them and returns dataMatch. cert returns certificate details and OCSP status.

### NCA RK test environment

Override the service URLs with the environment variables KZEP_TSA_URL (default http://tsp.pki.gov.kz:80) and KZEP_OCSP_URL (default http://ocsp.pki.gov.kz).

## Calling from PowerShell

kzep.exe is a GUI application, wait for it with Start-Process -Wait. Full example that saves .cms files and verifies them: [examples/sign.ps1](examples/sign.ps1).

```powershell
Start-Process C:\kzep\kzep.exe -ArgumentList 'sign-ui', 'C:\Temp\request.json', 'C:\Temp\result.json' -Wait
$result = Get-Content C:\Temp\result.json -Raw -Encoding UTF8 | ConvertFrom-Json
```

## Calling from 1C

In the thin client, write the data to temporary files, start kzep with RunAppAsync (ЗапуститьПриложениеАсинх) and wait, then read the signatures from result.json. Ready-made function: [examples/sign-1c.bsl](examples/sign-1c.bsl). Verification is convenient on the 1C server with the same program and verify-cms.

## Limitations

- Windows x64 only.
- Signs CMS only. XML can be verified but not signed.
- No WebSocket interface like NCALayer, so websites cannot use kzep.
- Tested with .p12 key files. Tokens and ID cards depend on their drivers and the Kalkan version.
- Kalkan keeps one set of root certificates in memory, so kzep picks the GOST or RSA set by the signature algorithm.

## License

kzep source code is MIT licensed, see [LICENSE](LICENSE). The license does not cover KalkanCrypt, KalkanCryptCOM or NCA RK certificates, which are distributed by NCA RK on its own terms.
