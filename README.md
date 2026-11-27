# SAML 2.0 & OIDC SSO Viewer for VS Code

Inspect SAML 2.0 XML metadata, SAML assertions, OIDC discovery documents and JWKS files in VS Code with zero network calls. Identity integrations hide expired X.509 signing certificates, deprecated SHA-1 algorithms, missing PKCE support, HTTP callback URLs and leaked private key parameters. This extension parses XML and JSON locally in plain JavaScript with no cloud service and no subprocess calls.

![SAML 2.0 & OIDC SSO Viewer showing endpoints, X.509 certificate expiry dates and SSO security findings](https://github.com/theluckystrike/zovo-saml-oidc-inspector/raw/HEAD/images/screenshot.png)

## What it opens

- SAML 2.0 Identity Provider and Service Provider metadata files (`*saml*.xml`, `*idp-metadata*.xml`, `*sp-metadata*.xml`, `*federationmetadata*.xml`) and SAML assertions.
- OpenID Connect discovery documents (`*openid-configuration*.json`).
- JSON Web Key Sets (`*jwks*.json`).

## The free part

- Summary bar: shows format, entity or issuer ID, endpoint count, certificate or key count, expiry status and static findings.
- SSO Entries table: lists every parsed endpoint, binding, NameID format, assertion attribute, OIDC claim or JWK with line number, category and risk status.
- Certificates & Keys view: decodes X.509 certificates locally with subject, issuer, expiry date and remaining days, plus JWK `kid`, `kty`, `alg` and `use`.
- Endpoints & Bindings view: lists SingleSignOnService, SingleLogoutService, AssertionConsumerService and OIDC discovery URLs with HTTPS checks.
- Security Hygiene view: flags expired or expiring X.509 certificates, SHA-1 signature or digest algorithms, unsigned assertion settings, non-HTTPS endpoints, missing PKCE `S256`, implicit flow grants, `none` algorithms and private JWK fields (`d`, `p`, `q`, `k`).

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and expiry audit for one SSO file or a folder, compare two SAML or OIDC configs in Markdown, or export Markdown and CSV endpoint and certificate inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw SAML metadata wraps X.509 certificates in Base64 blobs where expiry dates are unreadable, and OIDC discovery JSON hides weak signing algorithms or missing PKCE methods inside long arrays. A local viewer puts certificates, endpoints and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-saml-oidc-inspector/](https://vscode.zovo.one/extensions/zovo-saml-oidc-inspector/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).
