'use strict';
// Offline SAML 2.0 XML metadata/assertions, OIDC discovery and JWKS inspector.
// Pure JavaScript, zero dependencies, zero network calls, zero subprocesses.
const crypto = require('crypto');

const HTTP_URL_RE = /^http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\])/i;
const SHA1_RE = /(xmldsig#sha1|xmldsig#rsa-sha1|xmldsig#dsa-sha1|sha-?1\b)/i;
const SECRET_RE = /\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b/;
const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

function lineOfOffset(text, offset) {
  if (offset <= 0) return 1;
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function decodeCertBase64(b64, nowMs = Date.now()) {
  const clean = String(b64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  if (clean.length < 64) {
    return { valid: false, error: 'Certificate payload is too short to be valid DER.' };
  }
  try {
    const wrapped = clean.match(/.{1,64}/g).join('\n');
    const pem = `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----`;
    const x509 = new crypto.X509Certificate(pem);
    const validFromMs = Date.parse(x509.validFrom);
    const validToMs = Date.parse(x509.validTo);
    const daysLeft = Number.isFinite(validToMs) ? Math.floor((validToMs - nowMs) / 86400000) : null;
    const status = daysLeft === null ? 'unknown' : (daysLeft < 0 ? 'expired' : (daysLeft <= 30 ? 'expiring-soon' : 'valid'));
    return {
      valid: true,
      subject: x509.subject.replace(/\n/g, ', '),
      issuer: x509.issuer.replace(/\n/g, ', '),
      validFrom: x509.validFrom,
      validTo: x509.validTo,
      daysLeft,
      status,
      fingerprint256: x509.fingerprint256,
      serialNumber: x509.serialNumber,
    };
  } catch (e) {
    return { valid: false, error: String((e && e.message) || e) };
  }
}

function parseXmlAttrs(attrStr) {
  const out = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrStr || '')) !== null) {
    out[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return out;
}

function parseSamlXml(text, fileName, nowMs) {
  const rows = [];
  const findings = [];
  const endpointItems = [];
  const certItems = [];
  const hygieneItems = [];

  function addFinding(f) {
    findings.push(f);
    hygieneItems.push({
      line: f.line,
      target: f.target,
      check: f.rule,
      status: f.severity,
      detail: f.message,
    });
  }

  function addRow(entry) {
    const idx = rows.length;
    const rowFindings = entry.findings || [];
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok');
    rows.push({
      index: idx,
      line: entry.line || 1,
      name: entry.name,
      scope: entry.scope || 'SAML',
      kind: entry.kind,
      value: entry.value || '',
      security: entry.security || (risk === 'ok' ? 'ok' : risk),
      badge: entry.badge || entry.kind,
      risk,
      errorCount,
      warningCount,
      raw: entry.raw || '',
      findings: rowFindings,
      attrs: entry.attrs || [],
    });
  }

  const isAssertion = /<(?:\w+:)?(?:Response|Assertion)\b/.test(text) && !/<(?:\w+:)?EntityDescriptor\b/.test(text);
  const format = isAssertion ? 'SAML 2.0 Assertion (XML)' : 'SAML 2.0 Metadata (XML)';
  let entityId = '';
  let validUntil = '';

  const entityMatch = /<(?:\w+:)?EntityDescriptor\b([^>]*)>/i.exec(text);
  if (entityMatch) {
    const attrs = parseXmlAttrs(entityMatch[1]);
    entityId = attrs.entityID || '';
    validUntil = attrs.validUntil || '';
    const line = lineOfOffset(text, entityMatch.index);
    const rf = [];
    if (validUntil) {
      const expMs = Date.parse(validUntil);
      if (Number.isFinite(expMs)) {
        const dLeft = Math.floor((expMs - nowMs) / 86400000);
        if (dLeft < 0) {
          const f = { severity: 'error', rule: 'saml-metadata-expired', line, target: 'EntityDescriptor', message: `Metadata validUntil (${validUntil}) expired ${Math.abs(dLeft)} day(s) ago.` };
          addFinding(f); rf.push(f);
        } else if (dLeft <= 30) {
          const f = { severity: 'warning', rule: 'saml-metadata-expiring', line, target: 'EntityDescriptor', message: `Metadata validUntil (${validUntil}) expires in ${dLeft} day(s).` };
          addFinding(f); rf.push(f);
        }
      }
    }
    addRow({
      line,
      name: 'EntityDescriptor',
      scope: 'metadata',
      kind: 'entity',
      value: entityId || '(no entityID)',
      badge: 'entity',
      raw: entityMatch[0],
      findings: rf,
      attrs: Object.entries(attrs).map(([k, v]) => [k, v]),
    });
  }

  // Descriptor signing flags
  const descRe = /<(?:\w+:)?(IDPSSODescriptor|SPSSODescriptor)\b([^>]*)>/gi;
  let dm;
  while ((dm = descRe.exec(text)) !== null) {
    const tag = dm[1];
    const attrs = parseXmlAttrs(dm[2]);
    const line = lineOfOffset(text, dm.index);
    const rf = [];
    if (attrs.WantAssertionsSigned === 'false' || attrs.AuthnRequestsSigned === 'false' || attrs.WantAuthnRequestsSigned === 'false') {
      const f = { severity: 'warning', rule: 'saml-unsigned-assertions', line, target: tag, message: `${tag} disables required XML signing (${dm[2].trim()}).` };
      addFinding(f); rf.push(f);
    }
    addRow({
      line,
      name: tag,
      scope: tag.startsWith('IDP') ? 'IdP' : 'SP',
      kind: 'descriptor',
      value: attrs.protocolSupportEnumeration || 'urn:oasis:names:tc:SAML:2.0:protocol',
      badge: tag.startsWith('IDP') ? 'IdP' : 'SP',
      raw: dm[0],
      findings: rf,
      attrs: Object.entries(attrs).map(([k, v]) => [k, v]),
    });
  }

  // Endpoints
  const epRe = /<(?:\w+:)?(SingleSignOnService|SingleLogoutService|AssertionConsumerService|ArtifactResolutionService)\b([^>]*?)\/?>/gi;
  let em;
  while ((em = epRe.exec(text)) !== null) {
    const tag = em[1];
    const attrs = parseXmlAttrs(em[2]);
    const line = lineOfOffset(text, em.index);
    const loc = attrs.Location || '';
    const binding = (attrs.Binding || '').split(':').pop() || attrs.Binding || '';
    const rf = [];
    if (HTTP_URL_RE.test(loc)) {
      const f = { severity: 'error', rule: 'saml-insecure-http', line, target: tag, message: `${tag} uses plain HTTP endpoint: ${loc}` };
      addFinding(f); rf.push(f);
    }
    endpointItems.push({ line, name: tag, binding, location: loc, tls: loc.startsWith('https://') ? 'HTTPS' : (loc ? 'HTTP' : 'none') });
    addRow({
      line,
      name: tag,
      scope: binding || 'binding',
      kind: 'endpoint',
      value: loc,
      badge: binding || 'endpoint',
      security: rf.length ? 'http' : 'https',
      raw: em[0],
      findings: rf,
      attrs: Object.entries(attrs).map(([k, v]) => [k, v]),
    });
  }

  // NameIDFormat
  const nidRe = /<(?:\w+:)?NameIDFormat\b[^>]*>([^<]+)<\/(?:\w+:)?NameIDFormat>/gi;
  let nm;
  while ((nm = nidRe.exec(text)) !== null) {
    const val = nm[1].trim();
    const line = lineOfOffset(text, nm.index);
    addRow({
      line,
      name: 'NameIDFormat',
      scope: 'SAML',
      kind: 'claim',
      value: val,
      badge: val.split(':').pop() || 'nameid',
      raw: nm[0],
      attrs: [['NameIDFormat', val]],
    });
  }

  // SignatureMethod / DigestMethod SHA-1 checks
  const algRe = /<(?:\w+:)?(SignatureMethod|DigestMethod)\b([^>]*?)\/?>/gi;
  let am;
  while ((am = algRe.exec(text)) !== null) {
    const tag = am[1];
    const attrs = parseXmlAttrs(am[2]);
    const alg = attrs.Algorithm || '';
    const line = lineOfOffset(text, am.index);
    const rf = [];
    if (SHA1_RE.test(alg)) {
      const f = { severity: 'error', rule: 'saml-sha1-deprecated', line, target: tag, message: `${tag} uses deprecated SHA-1 algorithm: ${alg}` };
      addFinding(f); rf.push(f);
    }
    addRow({
      line,
      name: tag,
      scope: 'crypto',
      kind: 'algorithm',
      value: alg,
      badge: alg.split('#').pop() || 'alg',
      security: rf.length ? 'sha1' : 'ok',
      raw: am[0],
      findings: rf,
      attrs: [['Algorithm', alg]],
    });
  }

  // KeyDescriptor & X509Certificate
  const kdRe = /<(?:\w+:)?KeyDescriptor\b([^>]*)>([\s\S]*?)<\/(?:\w+:)?KeyDescriptor>/gi;
  let kdm;
  let certSeen = 0;
  while ((kdm = kdRe.exec(text)) !== null) {
    const kdAttrs = parseXmlAttrs(kdm[1]);
    const use = kdAttrs.use || 'unspecified';
    const certRe = /<(?:\w+:)?X509Certificate\b[^>]*>([\s\S]*?)<\/(?:\w+:)?X509Certificate>/gi;
    let cm;
    while ((cm = certRe.exec(kdm[2])) !== null) {
      certSeen += 1;
      const absIdx = kdm.index + kdm[0].indexOf(cm[0]);
      const line = lineOfOffset(text, absIdx);
      const decoded = decodeCertBase64(cm[1], nowMs);
      const rf = [];
      if (!decoded.valid) {
        const f = { severity: 'warning', rule: 'saml-cert-parse-error', line, target: `X509Certificate (${use})`, message: `Could not decode X.509 certificate: ${decoded.error}` };
        addFinding(f); rf.push(f);
      } else if (decoded.status === 'expired') {
        const f = { severity: 'error', rule: 'saml-cert-expired', line, target: `X509Certificate (${use})`, message: `X.509 ${use} certificate expired on ${decoded.validTo} (${Math.abs(decoded.daysLeft)} days ago).` };
        addFinding(f); rf.push(f);
      } else if (decoded.status === 'expiring-soon') {
        const f = { severity: 'warning', rule: 'saml-cert-expiring-soon', line, target: `X509Certificate (${use})`, message: `X.509 ${use} certificate expires in ${decoded.daysLeft} day(s) (${decoded.validTo}).` };
        addFinding(f); rf.push(f);
      }
      certItems.push({
        line,
        id: `cert-${certSeen}`,
        use,
        subject: decoded.valid ? decoded.subject : '(invalid DER)',
        validTo: decoded.valid ? decoded.validTo : 'n/a',
        daysLeft: decoded.valid ? decoded.daysLeft : null,
        status: decoded.valid ? decoded.status : 'invalid',
        fingerprint: decoded.valid ? decoded.fingerprint256 : '',
      });
      addRow({
        line,
        name: `X509Certificate (${use})`,
        scope: use,
        kind: 'certificate',
        value: decoded.valid ? `${decoded.subject} | expires ${decoded.validTo}` : decoded.error,
        badge: decoded.valid ? decoded.status : 'invalid',
        security: decoded.valid ? decoded.status : 'warning',
        raw: cm[0].slice(0, 240) + (cm[0].length > 240 ? '...' : ''),
        findings: rf,
        attrs: decoded.valid
          ? [['use', use], ['subject', decoded.subject], ['issuer', decoded.issuer], ['validFrom', decoded.validFrom], ['validTo', decoded.validTo], ['daysLeft', String(decoded.daysLeft)], ['sha256', decoded.fingerprint256]]
          : [['use', use], ['error', decoded.error]],
      });
    }
  }

  // Standalone X509Certificate outside KeyDescriptor (e.g. inside SAML Assertion Signature)
  if (certSeen === 0) {
    const certRe = /<(?:\w+:)?X509Certificate\b[^>]*>([\s\S]*?)<\/(?:\w+:)?X509Certificate>/gi;
    let cm;
    while ((cm = certRe.exec(text)) !== null) {
      certSeen += 1;
      const line = lineOfOffset(text, cm.index);
      const decoded = decodeCertBase64(cm[1], nowMs);
      const rf = [];
      if (decoded.valid && decoded.status === 'expired') {
        const f = { severity: 'error', rule: 'saml-cert-expired', line, target: 'X509Certificate', message: `X.509 certificate expired on ${decoded.validTo}.` };
        addFinding(f); rf.push(f);
      }
      certItems.push({
        line,
        id: `cert-${certSeen}`,
        use: 'signature',
        subject: decoded.valid ? decoded.subject : '(invalid DER)',
        validTo: decoded.valid ? decoded.validTo : 'n/a',
        daysLeft: decoded.valid ? decoded.daysLeft : null,
        status: decoded.valid ? decoded.status : 'invalid',
        fingerprint: decoded.valid ? decoded.fingerprint256 : '',
      });
      addRow({
        line,
        name: 'X509Certificate',
        scope: 'signature',
        kind: 'certificate',
        value: decoded.valid ? `${decoded.subject} | expires ${decoded.validTo}` : decoded.error,
        badge: decoded.valid ? decoded.status : 'invalid',
        raw: cm[0].slice(0, 240),
        findings: rf,
        attrs: decoded.valid ? [['subject', decoded.subject], ['validTo', decoded.validTo], ['daysLeft', String(decoded.daysLeft)]] : [['error', decoded.error]],
      });
    }
  }

  // Assertion Issuer / Conditions / Attributes
  const issuerMatch = /<(?:\w+:)?Issuer\b[^>]*>([^<]+)<\/(?:\w+:)?Issuer>/i.exec(text);
  if (issuerMatch) {
    if (!entityId) entityId = issuerMatch[1].trim();
    addRow({
      line: lineOfOffset(text, issuerMatch.index),
      name: 'Issuer',
      scope: 'assertion',
      kind: 'entity',
      value: issuerMatch[1].trim(),
      badge: 'issuer',
      raw: issuerMatch[0],
      attrs: [['Issuer', issuerMatch[1].trim()]],
    });
  }

  const attrRe = /<(?:\w+:)?Attribute\b([^>]*)>([\s\S]*?)<\/(?:\w+:)?Attribute>/gi;
  let atm;
  while ((atm = attrRe.exec(text)) !== null) {
    const attrs = parseXmlAttrs(atm[1]);
    const vals = [];
    const valRe = /<(?:\w+:)?AttributeValue\b[^>]*>([^<]*)<\/(?:\w+:)?AttributeValue>/gi;
    let vm;
    while ((vm = valRe.exec(atm[2])) !== null) vals.push(vm[1].trim());
    addRow({
      line: lineOfOffset(text, atm.index),
      name: attrs.Name || 'Attribute',
      scope: 'assertion',
      kind: 'claim',
      value: vals.join(', '),
      badge: 'attribute',
      raw: atm[0].slice(0, 240),
      attrs: [['Name', attrs.Name || ''], ['Values', vals.join(', ')]],
    });
  }

  // Secret scan
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (SECRET_RE.test(lines[i])) {
      addFinding({ severity: 'error', rule: 'sso-hardcoded-secret', line: i + 1, target: fileName, message: 'Hardcoded secret or API token detected in SSO XML.' });
    }
  }

  const expiredCount = certItems.filter((c) => c.status === 'expired').length;
  return {
    meta: { format, entityId: entityId || fileName, validUntil },
    totalLines: lines.length,
    rows,
    endpointItems,
    certItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      endpointCount: endpointItems.length,
      certCount: certItems.length,
      expiredCount,
      hygieneCount: hygieneItems.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseOidcOrJwksJson(text, fileName, nowMs) {
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  const lines = text.split(/\r?\n/);
  const rows = [];
  const findings = [];
  const endpointItems = [];
  const certItems = [];
  const hygieneItems = [];

  function findKeyLine(key) {
    const needle = `"${key}"`;
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i].includes(needle)) return i + 1;
    }
    return 1;
  }

  function addFinding(f) {
    findings.push(f);
    hygieneItems.push({ line: f.line, target: f.target, check: f.rule, status: f.severity, detail: f.message });
  }

  function addRow(entry) {
    const idx = rows.length;
    const rowFindings = entry.findings || [];
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok');
    rows.push({
      index: idx,
      line: entry.line || 1,
      name: entry.name,
      scope: entry.scope || 'OIDC',
      kind: entry.kind,
      value: entry.value || '',
      security: entry.security || (risk === 'ok' ? 'ok' : risk),
      badge: entry.badge || entry.kind,
      risk,
      errorCount,
      warningCount,
      raw: entry.raw || '',
      findings: rowFindings,
      attrs: entry.attrs || [],
    });
  }

  const isJwks = Array.isArray(data.keys);
  const format = isJwks ? 'JWKS (JSON)' : 'OIDC Discovery (JSON)';
  const entityId = data.issuer || fileName;

  if (isJwks) {
    data.keys.forEach((k, idx) => {
      const kid = k.kid || `key[${idx}]`;
      const line = k.kid ? findKeyLine(k.kid) : 1;
      const rf = [];
      if (!k.kid) {
        const f = { severity: 'warning', rule: 'jwks-missing-kid', line, target: kid, message: `JWK at index ${idx} is missing a kid identifier.` };
        addFinding(f); rf.push(f);
      }
      if (k.alg === 'none' || /^HS/i.test(String(k.alg || ''))) {
        const f = { severity: 'error', rule: 'oidc-weak-alg', line, target: kid, message: `JWK ${kid} uses unsafe or symmetric algorithm "${k.alg}".` };
        addFinding(f); rf.push(f);
      }
      const leaked = PRIVATE_JWK_FIELDS.filter((field) => Object.prototype.hasOwnProperty.call(k, field));
      if (leaked.length) {
        const f = { severity: 'error', rule: 'jwks-private-key-leak', line, target: kid, message: `JWK ${kid} exposes private key material (${leaked.join(', ')}) in public JWKS.` };
        addFinding(f); rf.push(f);
      }
      let certStatus = 'jwk';
      let validTo = 'n/a';
      let daysLeft = null;
      if (Array.isArray(k.x5c) && k.x5c[0]) {
        const dec = decodeCertBase64(k.x5c[0], nowMs);
        if (dec.valid) {
          certStatus = dec.status;
          validTo = dec.validTo;
          daysLeft = dec.daysLeft;
          if (dec.status === 'expired') {
            const f = { severity: 'error', rule: 'saml-cert-expired', line, target: kid, message: `JWK ${kid} x5c certificate expired on ${dec.validTo}.` };
            addFinding(f); rf.push(f);
          } else if (dec.status === 'expiring-soon') {
            const f = { severity: 'warning', rule: 'saml-cert-expiring-soon', line, target: kid, message: `JWK ${kid} x5c certificate expires in ${dec.daysLeft} day(s).` };
            addFinding(f); rf.push(f);
          }
        }
      }
      certItems.push({
        line,
        id: kid,
        use: `${k.kty || '?'} / ${k.use || 'sig'} / ${k.alg || 'n/a'}`,
        subject: k.crv ? `curve=${k.crv}` : (k.n ? `RSA (${k.n.length} b64u chars)` : 'JWK'),
        validTo,
        daysLeft,
        status: leaked.length ? 'private-leak' : certStatus,
        fingerprint: '',
      });
      addRow({
        line,
        name: kid,
        scope: 'JWKS',
        kind: 'certificate',
        value: `kty=${k.kty || '?'} use=${k.use || '?'} alg=${k.alg || '?'}`,
        badge: k.alg || k.kty || 'jwk',
        raw: JSON.stringify(k, null, 2).slice(0, 400),
        findings: rf,
        attrs: Object.entries(k).map(([ak, av]) => [ak, typeof av === 'string' ? av.slice(0, 80) : JSON.stringify(av).slice(0, 80)]),
      });
    });
  } else {
    // OIDC discovery document
    const endpointKeys = [
      'issuer', 'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint',
      'jwks_uri', 'registration_endpoint', 'end_session_endpoint', 'revocation_endpoint', 'introspection_endpoint',
    ];
    for (const key of endpointKeys) {
      if (typeof data[key] !== 'string') continue;
      const val = data[key];
      const line = findKeyLine(key);
      const rf = [];
      if (HTTP_URL_RE.test(val)) {
        const f = { severity: 'error', rule: 'saml-insecure-http', line, target: key, message: `OIDC ${key} uses plain HTTP: ${val}` };
        addFinding(f); rf.push(f);
      }
      endpointItems.push({ line, name: key, binding: 'OIDC', location: val, tls: val.startsWith('https://') ? 'HTTPS' : 'HTTP' });
      addRow({
        line,
        name: key,
        scope: 'OIDC',
        kind: 'endpoint',
        value: val,
        badge: val.startsWith('https://') ? 'https' : 'http',
        raw: `"${key}": "${val}"`,
        findings: rf,
        attrs: [[key, val]],
      });
    }

    // PKCE check
    const pkce = Array.isArray(data.code_challenge_methods_supported) ? data.code_challenge_methods_supported : [];
    const pkceLine = findKeyLine('code_challenge_methods_supported');
    const pkceFindings = [];
    if (!pkce.includes('S256')) {
      const f = { severity: 'warning', rule: 'oidc-missing-pkce', line: pkceLine, target: 'code_challenge_methods_supported', message: 'PKCE S256 is missing from code_challenge_methods_supported.' };
      addFinding(f); pkceFindings.push(f);
    }
    addRow({
      line: pkceLine,
      name: 'code_challenge_methods_supported',
      scope: 'OIDC',
      kind: 'algorithm',
      value: pkce.length ? pkce.join(', ') : '(missing)',
      badge: pkce.includes('S256') ? 'PKCE S256' : 'no-pkce',
      raw: JSON.stringify(pkce),
      findings: pkceFindings,
      attrs: [['methods', pkce.join(', ') || '(none)']],
    });

    // Signing algorithms
    const algs = Array.isArray(data.id_token_signing_alg_values_supported) ? data.id_token_signing_alg_values_supported : [];
    const algLine = findKeyLine('id_token_signing_alg_values_supported');
    const algFindings = [];
    if (algs.includes('none')) {
      const f = { severity: 'error', rule: 'oidc-weak-alg', line: algLine, target: 'id_token_signing_alg_values_supported', message: 'OIDC discovery advertises unsigned "none" ID token algorithm.' };
      addFinding(f); algFindings.push(f);
    }
    addRow({
      line: algLine,
      name: 'id_token_signing_alg_values_supported',
      scope: 'OIDC',
      kind: 'algorithm',
      value: algs.join(', ') || '(none)',
      badge: algs.includes('none') ? 'none!' : 'algs',
      raw: JSON.stringify(algs),
      findings: algFindings,
      attrs: [['algorithms', algs.join(', ')]],
    });

    // Response types / implicit flow check
    const respTypes = Array.isArray(data.response_types_supported) ? data.response_types_supported : [];
    const respLine = findKeyLine('response_types_supported');
    const respFindings = [];
    if (respTypes.some((t) => /(^|\s)token(\s|$)/.test(String(t)))) {
      const f = { severity: 'warning', rule: 'oidc-implicit-flow', line: respLine, target: 'response_types_supported', message: 'OIDC discovery enables legacy implicit access token response_type.' };
      addFinding(f); respFindings.push(f);
    }
    addRow({
      line: respLine,
      name: 'response_types_supported',
      scope: 'OIDC',
      kind: 'claim',
      value: respTypes.join(', ') || '(none)',
      badge: 'response_types',
      raw: JSON.stringify(respTypes),
      findings: respFindings,
      attrs: [['response_types', respTypes.join(', ')]],
    });

    // Other OIDC metadata fields
    for (const key of ['grant_types_supported', 'scopes_supported', 'token_endpoint_auth_methods_supported', 'subject_types_supported']) {
      if (!Array.isArray(data[key])) continue;
      const line = findKeyLine(key);
      addRow({
        line,
        name: key,
        scope: 'OIDC',
        kind: 'claim',
        value: data[key].join(', '),
        badge: `${data[key].length} items`,
        raw: JSON.stringify(data[key]),
        attrs: [[key, data[key].join(', ')]],
      });
    }

    // Secret check in JSON
    if (typeof data.client_secret === 'string' && data.client_secret.length > 0) {
      const line = findKeyLine('client_secret');
      addFinding({ severity: 'error', rule: 'sso-hardcoded-secret', line, target: 'client_secret', message: 'Hardcoded client_secret found in OIDC JSON.' });
    }
  }

  const expiredCount = certItems.filter((c) => c.status === 'expired').length;
  return {
    meta: { format, entityId, validUntil: '' },
    totalLines: lines.length,
    rows,
    endpointItems,
    certItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      endpointCount: endpointItems.length,
      certCount: certItems.length,
      expiredCount,
      hygieneCount: hygieneItems.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseSso(input, fileName = 'idp-metadata-saml.xml', opts = {}) {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const nowMs = typeof opts.nowMs === 'number' ? opts.nowMs : Date.now();
  const trimmed = text.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || /\.json$/i.test(fileName)) {
    return parseOidcOrJwksJson(text, fileName, nowMs);
  }
  return parseSamlXml(text, fileName, nowMs);
}

function buildAuditMarkdown(entries) {
  const lines = ['# SAML 2.0 & OIDC SSO Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited**: ${entries.length}`);
  lines.push(`- **Errors**: ${totalErrors}`);
  lines.push(`- **Warnings**: ${totalWarnings}`);
  lines.push('');
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`);
    lines.push(`- Entity / Issuer: \`${p.meta.entityId}\``);
    lines.push(`- Endpoints: ${p.stats.endpointCount} | Certificates/Keys: ${p.stats.certCount} (expired: ${p.stats.expiredCount})`);
    lines.push('');
    if (p.findings.length === 0) {
      lines.push('No static security findings detected.');
    } else {
      lines.push('| Line | Severity | Rule | Target | Detail |');
      lines.push('|---:|---|---|---|---|');
      for (const f of p.findings) {
        lines.push(`| ${f.line} | ${f.severity} | \`${f.rule}\` | ${f.target} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# SAML / OIDC SSO Config Diff',
    '',
    `- **Baseline**: ${leftName} (${left.meta.format}, ${left.stats.endpointCount} endpoints, ${left.stats.certCount} certs/keys, ${left.findings.length} findings)`,
    `- **Compared**: ${rightName} (${right.meta.format}, ${right.stats.endpointCount} endpoints, ${right.stats.certCount} certs/keys, ${right.findings.length} findings)`,
    '',
  ];
  const leftKeys = new Map(left.rows.map((r) => [`${r.kind}:${r.name}`, r.value]));
  const rightKeys = new Map(right.rows.map((r) => [`${r.kind}:${r.name}`, r.value]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, v] of rightKeys) {
    if (!leftKeys.has(k)) added.push([k, v]);
    else if (leftKeys.get(k) !== v) changed.push([k, leftKeys.get(k), v]);
  }
  for (const [k, v] of leftKeys) {
    if (!rightKeys.has(k)) removed.push([k, v]);
  }
  lines.push(`## Summary: +${added.length} added, -${removed.length} removed, ~${changed.length} changed`, '');
  if (added.length) {
    lines.push('### Added');
    for (const [k, v] of added) lines.push(`- \`${k}\`: ${v}`);
    lines.push('');
  }
  if (removed.length) {
    lines.push('### Removed');
    for (const [k, v] of removed) lines.push(`- \`${k}\`: ${v}`);
    lines.push('');
  }
  if (changed.length) {
    lines.push('### Changed');
    for (const [k, a, b] of changed) lines.push(`- \`${k}\`: \`${a}\` -> \`${b}\``);
    lines.push('');
  }
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'line,kind,name,scope,value,risk';
  const body = parsed.rows.map((r) => [r.line, r.kind, r.name, r.scope, r.value, r.risk].map(csvCell).join(','));
  return [header, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# SSO Certificate & Endpoint Inventory: ${fileName}`,
    '',
    `- **Format**: ${parsed.meta.format}`,
    `- **Entity / Issuer**: \`${parsed.meta.entityId}\``,
    `- **Endpoints**: ${parsed.stats.endpointCount} | **Certificates/Keys**: ${parsed.stats.certCount} | **Findings**: ${parsed.findings.length}`,
    '',
    '| Line | Kind | Name | Scope | Value | Risk |',
    '|---:|---|---|---|---|---|',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | ${r.name} | ${r.scope} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.risk} |`);
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parseSso,
  decodeCertBase64,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
