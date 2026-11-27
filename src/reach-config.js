'use strict';
module.exports = {
  prefix: 'zovoSamloidc',
  triesKey: 'zovoSamloidc.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSso', title: 'Audit SAML and OIDC security', command: 'zovoSamloidc.auditSso' },
    { id: 'diffSso', title: 'Compare two SSO configs', command: 'zovoSamloidc.diffSso' },
    { id: 'exportSsoInventory', title: 'Export SSO certificate inventory', command: 'zovoSamloidc.exportSsoInventory' },
  ],
};
