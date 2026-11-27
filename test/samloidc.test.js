'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseSso,
  decodeCertBase64,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/samloidc');
const { SsoViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('SAML 2.0 & OIDC SSO Viewer parser and model', () => {
  const samlXml = fs.readFileSync(path.join(__dirname, '..', 'samples', 'saml-metadata.xml'));
  const oidcJson = fs.readFileSync(path.join(__dirname, '..', 'samples', 'openid-configuration.json'));
  const jwksJson = fs.readFileSync(path.join(__dirname, '..', 'samples', 'jwks.json'));

  it('parses SAML 2.0 XML metadata, X.509 cert, SHA-1 deprecation, unsigned flag and HTTP endpoint', () => {
    const parsed = parseSso(samlXml, 'idp-metadata-saml.xml');
    assert.equal(parsed.meta.format, 'SAML 2.0 Metadata (XML)');
    assert.equal(parsed.meta.entityId, 'https://idp.example.com/saml2/metadata');
    assert.equal(parsed.stats.certCount, 1);
    assert.equal(parsed.certItems[0].status, 'valid');
    assert.match(parsed.certItems[0].subject, /idp\.example\.com/);
    assert.equal(parsed.stats.endpointCount, 3);
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-sha1-deprecated'));
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-unsigned-assertions'));
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-insecure-http'));
  });

  it('flags expired X.509 certificates when evaluated after validTo', () => {
    const farFuture = Date.parse('2099-01-01T00:00:00Z');
    const parsed = parseSso(samlXml, 'idp-metadata-saml.xml', { nowMs: farFuture });
    assert.equal(parsed.stats.expiredCount, 1);
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-cert-expired'));
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-metadata-expired'));
  });

  it('parses OIDC discovery JSON and flags missing PKCE S256, none alg, implicit flow and HTTP logout', () => {
    const parsed = parseSso(oidcJson, 'openid-configuration.json');
    assert.equal(parsed.meta.format, 'OIDC Discovery (JSON)');
    assert.equal(parsed.meta.entityId, 'https://sso.example.com');
    assert.ok(parsed.stats.endpointCount >= 5);
    assert.ok(parsed.findings.some((f) => f.rule === 'oidc-missing-pkce'));
    assert.ok(parsed.findings.some((f) => f.rule === 'oidc-weak-alg'));
    assert.ok(parsed.findings.some((f) => f.rule === 'oidc-implicit-flow'));
    assert.ok(parsed.findings.some((f) => f.rule === 'saml-insecure-http'));
  });

  it('parses JWKS JSON and flags missing kid and leaked private key parameter d', () => {
    const parsed = parseSso(jwksJson, 'jwks.json');
    assert.equal(parsed.meta.format, 'JWKS (JSON)');
    assert.equal(parsed.stats.certCount, 2);
    assert.ok(parsed.findings.some((f) => f.rule === 'jwks-missing-kid'));
    assert.ok(parsed.findings.some((f) => f.rule === 'jwks-private-key-leak'));
  });

  it('supports SsoViewModel filtering, pagination and detail', () => {
    const parsed = parseSso(samlXml, 'idp-metadata-saml.xml');
    const vm = new SsoViewModel(parsed, 'idp-metadata-saml.xml', samlXml.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 3);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, Math.min(10, fCount));
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parseSso(samlXml, 'idp-metadata-saml.xml');
    const p2 = parseSso(oidcJson, 'openid-configuration.json');
    const audit = buildAuditMarkdown([{ fileName: 'idp-metadata-saml.xml', parsed: p1 }]);
    assert.match(audit, /SAML 2\.0 & OIDC SSO Security Audit/);
    const diff = buildDiffMarkdown('idp-metadata-saml.xml', p1, 'openid-configuration.json', p2);
    assert.match(diff, /SAML \/ OIDC SSO Config Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,scope,value,risk/m);
    const inv = buildInventoryMarkdown(p1, 'idp-metadata-saml.xml');
    assert.match(inv, /SSO Certificate & Endpoint Inventory/);
  });

  it('handles invalid cert payloads gracefully and builds strict CSP HTML', () => {
    const bad = decodeCertBase64('not-a-cert');
    assert.equal(bad.valid, false);
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'idp-metadata-saml.xml' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
  });
});
