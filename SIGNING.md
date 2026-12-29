# Getting rid of the Windows "unknown publisher" warning (code signing)

Windows shows that warning because our start files are not signed with a paid certificate.
Signing fixes it and shows your company name instead. Here is the whole process in plain steps.

## Step 1 — Buy a code-signing certificate
- Buy an **"Organization Validation" or "Extended Validation" code-signing certificate** from a
  certificate provider (for example DigiCert, Sectigo, GlobalSign, or a reseller such as SSL.com).
- Cost is roughly a few hundred US dollars per year. Extended Validation removes the warning fastest
  but costs more and is usually delivered on a hardware token.
- You will need to prove your business is real (company registration documents). This can take a few
  days. This is the one step nobody can do for you — it is tied to your company's identity.

## Step 2 — Get the certificate onto the computer
- For an Organization Validation certificate you usually receive a `.pfx` file and a password.
- For an Extended Validation certificate it comes on a USB hardware token with its own software.

## Step 3 — Sign the files
Open PowerShell in the AstraGate folder and run the included script:

    .\deploy\sign-windows.ps1 -Pfx "C:\path\to\cert.pfx" -Password "your-pfx-password"

It signs `start-windows.bat` and `test-windows.bat` (and any program files you build later),
and adds a trusted timestamp so the signature stays valid after the certificate expires.

## Step 4 — Check it
Right-click a signed file, choose **Properties → Digital Signatures**. Your company name should
appear. The "unknown publisher" warning will be gone for your customers.

> Note: a brand-new certificate can still show a caution for a short while until Windows'
> reputation system (SmartScreen) has seen it used. Extended Validation certificates skip this wait.
