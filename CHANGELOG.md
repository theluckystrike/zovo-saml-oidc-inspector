# Changelog

## 0.1.0

- Initial release of SAML 2.0 & OIDC SSO Viewer.
- Offline SAML 2.0 XML metadata and assertion parser extracting entityID, SingleSignOnService, SingleLogoutService, AssertionConsumerService, NameIDFormat and X.509 certificates.
- Offline OIDC discovery (`openid-configuration.json`) and JWKS (`jwks.json`) parser with local X.509 expiry decoding via Node crypto.
- Static security checks for expired certificates, SHA-1 deprecation, non-HTTPS endpoints, unsigned assertions, missing PKCE S256, implicit flow and private JWK leaks.
- Pro tools (1 free try each): Markdown SSO security audit for one file or a folder, Markdown diff of two SSO configs, and local Markdown + CSV certificate inventory export.
