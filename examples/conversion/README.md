# DER to PEM conversion example

Create a disposable DER fixture from the synthetic expired certificate:

```sh
openssl x509 \
  -in ../certificates/expired.pem \
  -outform DER \
  -out expired.der
```

Open `expired.der` in VS Code. CertView should show the same subject and expired
status as the PEM source. Run **CertView: Convert to PEM** from the Command
Palette or Explorer context menu; CertView creates `expired.pem` (or
`expired-2.pem` when that name exists) and never overwrites a file.

The DER file is generated locally rather than committed so reviewers can audit
the single PEM source. This walkthrough needs only OpenSSL and makes no network
request.
