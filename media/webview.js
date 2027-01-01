// CertView webview script
// Receives data via #__cv data-payload attribute injected by the extension host
(function () {
  const vscode = acquireVsCodeApi();
  var el = document.getElementById('__cv');
  const doc = el ? JSON.parse(el.getAttribute('data-payload') || 'null') : null;
  var state = vscode.getState ? (vscode.getState() || {}) : {};

  function saveState(nextState) {
    state = Object.assign({}, state, nextState);
    if (vscode.setState) vscode.setState(state);
  }

  function numberInRange(value, min, max, fallback) {
    var parsed = typeof value === 'number' ? value : parseInt(value, 10);
    return Number.isInteger(parsed) && parsed >= min && parsed <= max ? parsed : fallback;
  }

  function append(parent, children) {
    if (children === null || children === undefined || children === false) return;
    if (Array.isArray(children)) {
      children.forEach(function (child) { append(parent, child); });
      return;
    }
    if (typeof children === 'string' || typeof children === 'number' || typeof children === 'boolean') {
      parent.appendChild(document.createTextNode(String(children)));
      return;
    }
    parent.appendChild(children);
  }

  function element(tagName, attributes, children) {
    var node = document.createElement(tagName);
    Object.keys(attributes || {}).forEach(function (name) {
      var value = attributes[name];
      if (value === null || value === undefined || value === false) return;
      node.setAttribute(name, String(value));
    });
    append(node, children);
    return node;
  }

  function fragment(children) {
    var result = document.createDocumentFragment();
    append(result, children);
    return result;
  }

  function withHint(attributes, hintText) {
    var result = Object.assign({}, attributes);
    if (hintText) result.title = hintText;
    return result;
  }

  var HELP = {
    'cert.subject': 'RFC 5280 §4.1.2.6: distinguished name of the entity associated with the public key.',
    'cert.issuer': 'RFC 5280 §4.1.2.4: distinguished name of the certificate issuer.',
    'cert.validity': 'RFC 5280 §4.1.2.5: notBefore/notAfter validity interval.',
    'cert.san': 'RFC 5280 §4.2.1.6; RFC 6125 §6.4.4: subject alternative names and TLS identity guidance.',
    'cert.keyUsage': 'RFC 5280 §4.2.1.3: permitted cryptographic operations.',
    'cert.extKeyUsage': 'RFC 5280 §4.2.1.12: application-specific key purposes.',
    'cert.extensions': 'RFC 5280 §4.2: X.509 v3 extensions; critical extensions must be understood.',
    'cert.basicConstraints': 'RFC 5280 §4.2.1.9: CA flag and optional pathLenConstraint.',
    'cert.nameConstraints': 'RFC 5280 §4.2.1.10: permitted/excluded subject name subtrees.',
    'Fingerprints': 'Digest over DER certificate bytes; useful for comparison, not identity validation.',
    'cert.details': 'RFC 5280 §4.1: TBSCertificate fields and signature metadata.',
    'cert.publicKey': 'RFC 5280 §4.1.2.7: subject public key algorithm and key material.',
    'cert.name.commonName': 'RFC 5280 §4.1.2.4/§4.1.2.6: X.500 commonName; RFC 6125 §6.4.4 prefers subjectAltName for TLS identity.',
    'cert.name.organization': 'RFC 5280 §4.1.2.4/§4.1.2.6: organizationName attribute in a distinguished name.',
    'cert.name.organizationalUnit': 'RFC 5280 §4.1.2.4/§4.1.2.6: organizationalUnitName attribute in a distinguished name.',
    'cert.name.country': 'RFC 5280 §4.1.2.4/§4.1.2.6: countryName attribute in a distinguished name.',
    'cert.name.state': 'RFC 5280 §4.1.2.4/§4.1.2.6: stateOrProvinceName attribute in a distinguished name.',
    'cert.name.locality': 'RFC 5280 §4.1.2.4/§4.1.2.6: localityName attribute in a distinguished name.',
    'cert.name.email': 'RFC 5280 §4.1.2.6 and §4.2.1.6: email identities should be represented as subjectAltName rfc822Name.',
    'cert.name.other': 'RFC 5280 §4.1.2.4 and RFC 4519: additional attribute in a distinguished name.',
    'cert.validity.notBefore': 'RFC 5280 §4.1.2.5: start of the certificate validity interval.',
    'cert.validity.notAfter': 'RFC 5280 §4.1.2.5: end of the certificate validity interval.',
    'cert.validity.status': 'Advisory local time check against RFC 5280 §4.1.2.5 validity interval.',
    'cert.basicConstraints.ca': 'RFC 5280 §4.2.1.9: CA=true indicates the public key may verify certificate signatures.',
    'cert.basicConstraints.pathLen': 'RFC 5280 §4.2.1.9: maximum number of non-self-issued intermediate CA certificates below this CA.',
    'cert.nameConstraints.value': 'RFC 5280 §4.2.1.10: name constraints for subordinate certificate subject names.',
    'cert.serialNumber': 'RFC 5280 §4.1.2.2: CA-assigned positive serial number unique per issuer.',
    'cert.version': 'RFC 5280 §4.1.2.1: certificate version; extensions require v3.',
    'cert.publicKey.summary': 'RFC 5280 §4.1.2.7: subject public key algorithm and encoded key material.',
    'cert.publicKey.curve': 'Named curve from the SubjectPublicKeyInfo parameters when the certificate uses an elliptic-curve key.',
    'cert.publicKey.exponent': 'RSA public exponent from the SubjectPublicKeyInfo public key value.',
    'cert.signatureAlgorithm': 'RFC 5280 §4.1.1.2 and §4.1.2.3: algorithm used by the issuer to sign the certificate.',
    'cert.selfSigned': 'RFC 5280 §6: self-signed status alone does not establish trust.',
    'cert.isCA': 'RFC 5280 §4.2.1.9: CA status is indicated by Basic Constraints CA=true.',
    'cert.publicKey.pem': 'RFC 5280 §4.1.2.7: exported SubjectPublicKeyInfo PEM for the parsed certificate key.',
    'cert.fingerprint.sha1': 'Local SHA-1 digest over DER certificate bytes; identifier aid, not a trust decision.',
    'cert.fingerprint.sha256': 'Local SHA-256 digest over DER certificate bytes for comparison and inventory.',
    'key.kind': 'Public or private key object parsed from PEM, DER, or JWK input.',
    'key.algorithm': 'RFC 5280 §4.1.2.7 for SubjectPublicKeyInfo; RFC 5958 for private-key packages.',
    'key.publicExponent': 'RSA public exponent from the parsed public key or derived public key.',
    'key.format': 'RFC 7468 covers textual PEM; ITU-T X.690 / ISO/IEC 8825-1 covers DER; RFC 7517 covers JWK.',
    'key.encoding': 'FIPS 203/204/205 private key layout inside PKCS#8: ML-DSA/ML-KEM store a seed, the expanded key or both; SLH-DSA stores SK.seed, SK.prf, PK.seed and PK.root.',
    'key.encrypted': 'RFC 5958: EncryptedPrivateKeyInfo indicates password-based protection; CertView does not decrypt it.',
    'key.fingerprint': 'OpenSSH fingerprint: SHA-256 over the SSH public key blob, as printed by ssh-keygen -l. minisign/signify keys show their key ID.',
    'key.note': 'Security note for key handling in this viewer.',
    'key.publicKeyPem': 'RFC 5280 §4.1.2.7: exported SubjectPublicKeyInfo PEM derived from the parsed key.',
    'key.spki.sha1': 'SHA-1 digest over the DER-encoded SubjectPublicKeyInfo for the parsed key; useful for key continuity checks, not trust validation.',
    'key.spki.sha256': 'SHA-256 digest over the DER-encoded SubjectPublicKeyInfo for the parsed key; useful for key inventory and comparison.',
    'csr.subject': 'RFC 2986 §4.1: CertificationRequestInfo subject requested by the applicant.',
    'csr.publicKey': 'RFC 2986 §4.1: SubjectPublicKeyInfo included in the certification request.',
    'csr.signatureAlgorithm': 'RFC 2986 §4.1: algorithm used to sign the certification request.',
    'crl.info': 'RFC 5280 §5.1: certificate revocation list fields.',
    'keystore': 'Entries of the keystore. Private and secret keys are listed by alias only; CertView never decrypts, shows or exports them.',
    'keystore.entry': 'Keystore entry alias and type.',
    'crl.issuer': 'RFC 5280 §5.1.2.3: name of the entity that signed and issued the CRL.',
    'crl.thisUpdate': 'RFC 5280 §5.1.2.4: CRL issue date.',
    'crl.nextUpdate': 'RFC 5280 §5.1.2.5: date by which the next CRL will be issued.',
    'crl.revokedEntries': 'RFC 5280 §5.1.2.6: sequence of revoked certificate entries.'
  };

  var EXT_HELP = {
    '2.5.29.14': 'RFC 5280 §4.2.1.2: Subject Key Identifier identifies certificates containing a particular public key.',
    '2.5.29.35': 'RFC 5280 §4.2.1.1: Authority Key Identifier helps identify the issuing CA key.',
    '2.5.29.15': 'RFC 5280 §4.2.1.3: Key Usage restricts permitted cryptographic operations.',
    '2.5.29.37': 'RFC 5280 §4.2.1.12: Extended Key Usage indicates application-specific purposes.',
    '2.5.29.17': 'RFC 5280 §4.2.1.6: Subject Alternative Name carries DNS, IP, email, URI, and other identities.',
    '2.5.29.19': 'RFC 5280 §4.2.1.9: Basic Constraints identifies CA certificates and path length limits.',
    '2.5.29.30': 'RFC 5280 §4.2.1.10: Name Constraints limits permitted and excluded subject name spaces for subordinate CAs.',
    '2.5.29.31': 'RFC 5280 §4.2.1.13: CRL Distribution Points identifies where revocation lists may be obtained.',
    '1.3.6.1.5.5.7.1.1': 'RFC 5280 §4.2.2.1: Authority Information Access may identify OCSP responders and issuer certificate locations.',
    '2.5.29.32': 'RFC 5280 §4.2.1.4: Certificate Policies identifies policy OIDs applicable to the certificate.',
    '1.3.6.1.5.5.7.1.24': 'RFC 7633: TLS Feature extension, commonly used for OCSP Must-Staple.',
    '1.3.6.1.4.1.11129.2.4.2': 'RFC 6962: embedded Signed Certificate Timestamp list for Certificate Transparency.'
  };

  function help(text) {
    return text ? element('span', { class: 'help', tabindex: '0', role: 'note', 'data-help': text, title: text }, '?') : null;
  }

  function setContent(targetId, content) {
    var target = document.getElementById(targetId);
    if (!target) return;
    target.replaceChildren(fragment(content));
  }

  function row(fieldId, label, value) {
    if (arguments.length === 2) { value = label; label = fieldId; fieldId = label; }
    if (value === null || value === undefined || value === '') { return null; }
    var h = HELP[fieldId] || HELP[label];
    return element('div', withHint({ class: 'row' }, h), [
      element('span', { class: 'lbl' }, [label, help(h)]),
      element('span', { class: 'val' }, String(value))
    ]);
  }

  function fpRow(fieldId, label, value) {
    return element('div', withHint({ class: 'row' }, HELP[fieldId]), [
      element('span', { class: 'lbl' }, [label, help(HELP[fieldId])]),
      element('span', { class: 'val mono' }, [value, element('button', { class: 'copy-btn', 'data-v': value }, 'Copy')])
    ]);
  }

  function tags(fieldId, items) {
    return element('div', { class: 'row' }, element('div', { class: 'tags' },
      items.map(function (t) { return element('span', withHint({ class: 'tag' }, HELP[fieldId]), t); })
    ));
  }

  function ekuTags(items, details) {
    var byKey = (details || []).reduce(function (acc, item) { acc[item.key] = item; return acc; }, {});
    return element('div', { class: 'row' }, element('div', { class: 'tags' },
      items.map(function (t) {
        var detail = byKey[t] || {};
        var tip = detail.name ? detail.name + (detail.oid ? ' (' + detail.oid + ')' : '') : HELP['cert.extKeyUsage'];
        return element('span', withHint({ class: 'tag' }, tip), t);
      })
    ));
  }

  function sanTags(sans) {
    return element('div', { class: 'row' }, element('div', { class: 'tags' },
      sans.map(function (s) { return element('span', withHint({ class: 'tag' }, HELP['cert.san']), s.type.toUpperCase() + ': ' + s.value); })
    ));
  }

  function section(fieldId, title, content) {
    if (arguments.length === 2) { content = title; title = fieldId; fieldId = title; }
    var h = HELP[fieldId] || HELP[title];
    return element('details', { open: '' }, [
      element('summary', withHint({}, h), [title, help(h)]),
      element('div', { class: 'section-body' }, content)
    ]);
  }

  function validationBanner(findings, report) {
    if (!findings || !findings.length) {
      return element('div', { class: 'banner ok', title: 'Basic CertView lint checks passed; this is not a full compliance validation.' }, [
        'No lint findings',
        report ? element('button', { class: 'copy-btn', 'data-v': report }, 'Copy lint report') : null
      ]);
    }
    var counts = findings.reduce(function (acc, f) { acc[f.severity] = (acc[f.severity] || 0) + 1; return acc; }, {});
    var cls = findings.some(function (f) { return f.severity === 'error'; }) ? 'err' : findings.some(function (f) { return f.severity === 'warning'; }) ? 'warn' : 'info';
    return element('div', { class: 'banner ' + cls }, [
      element('div', {}, [
        'Lint findings: ' + (counts.error || 0) + ' errors / ' + (counts.warning || 0) + ' warnings / ' + (counts.info || 0) + ' info',
        report ? element('button', { class: 'copy-btn', 'data-v': report }, 'Copy lint report') : null
      ]),
      element('ul', {}, findings.map(function (f) {
        return element('li', { 'data-severity': f.severity }, [
          element('strong', {}, f.severity.toUpperCase()), ': ', f.message, f.rfc ? ' (' + f.rfc + ')' : null
        ]);
      }))
    ]);
  }

  function extensionRows(exts) {
    return exts.map(function (e) {
      var label = e.name + ' (' + e.oid + (e.critical ? ', critical' : ', noncritical') + ')';
      var value = e.value || '(present)';
      var h = EXT_HELP[e.oid] || 'RFC 5280 §4.2: X.509 v3 extension.';
      return element('div', withHint({ class: 'row' }, h), [
        element('span', { class: 'lbl' }, [label, help(h)]),
        element('span', { class: 'val' }, [value, element('button', { class: 'copy-btn', 'data-v': value }, 'Copy')])
      ]);
    });
  }

  function nameFields(s) {
    return [
      ['cert.name.commonName', 'Common Name', s.commonName],
      ['cert.name.organization', 'Organization', s.org ? s.org.join(', ') : null],
      ['cert.name.organizationalUnit', 'Org. Unit', s.ou ? s.ou.join(', ') : null],
      ['cert.name.country', 'Country', s.country ? s.country.join(', ') : null],
      ['cert.name.state', 'State', s.state ? s.state.join(', ') : null],
      ['cert.name.locality', 'Locality', s.locality ? s.locality.join(', ') : null],
      ['cert.name.email', 'Email', s.email ? s.email.join(', ') : null],
    ].concat((s.other || []).map(function (attribute) {
      return ['cert.name.other', attribute.label, attribute.values.join(', ')];
    })).filter(function (pair) { return pair[2]; })
      .map(function (pair) { return row(pair[0], pair[1], pair[2]); });
  }

  function principalLabel(name) {
    if (!name) return '(empty)';
    return name.commonName || (name.org && name.org.length ? name.org.join(', ') : '') || (name.ou && name.ou.length ? name.ou.join(', ') : '') || (name.other && name.other.length ? name.other[0].values.join(', ') : '') || '(unnamed)';
  }

  // issuerIndex is the certificate of this file that signed this one, checked by the extension host.
  function hasIssuer(cert) {
    return typeof cert.issuerIndex === 'number';
  }

  function chainRole(cert) {
    if (cert.selfSigned) return 'Root / self-signed';
    if (cert.isCA) return 'Intermediate CA';
    return hasIssuer(cert) ? 'Leaf' : 'Certificate';
  }

  function chainRelationship(cert, index) {
    if (cert.selfSigned) return 'Self-signed';
    if (!hasIssuer(cert)) return 'No issuer certificate in file';
    return cert.issuerIndex === index + 1 ? 'Issued by next certificate' : 'Issued by certificate ' + (cert.issuerIndex + 1);
  }

  /** Every certificate issued another one of the file or was issued by one. */
  function allRelated(certs) {
    var issuers = certs.filter(hasIssuer).map(function (cert) { return cert.issuerIndex; });
    return certs.every(function (cert, index) { return hasIssuer(cert) || issuers.indexOf(index) >= 0; });
  }

  function findingCounts(certs) {
    return certs.reduce(function (acc, cert) {
      (cert.findings || []).forEach(function (finding) {
        acc[finding.severity] = (acc[finding.severity] || 0) + 1;
      });
      return acc;
    }, {});
  }

  function renderChainSummary(certs) {
    if (certs.length < 2) return null;
    var title = allRelated(certs) ? 'Certificate Chain Summary' : 'Certificates in This File';
    var counts = findingCounts(certs);
    var countText = (counts.error || 0) + ' errors / ' + (counts.warning || 0) + ' warnings / ' + (counts.info || 0) + ' info';
    var rows = certs.map(function (cert, index) {
      var ca = cert.isCA ? 'Yes' : 'No';
      var keyCertSign = cert.keyUsage && cert.keyUsage.indexOf('keyCertSign') >= 0 ? 'Yes' : 'No';
      return element('div', { class: 'chain-row' }, [
        element('div', { class: 'chain-index' }, index + 1),
        element('div', { class: 'chain-main' }, [
          element('div', {}, [element('strong', {}, cert.displayName), ' ', element('span', { class: 'chain-role' }, chainRole(cert))]),
          element('div', { class: 'chain-sub' }, 'Subject: ' + principalLabel(cert.subject)),
          element('div', { class: 'chain-sub' }, 'Issuer: ' + principalLabel(cert.issuer))
        ]),
        element('div', { class: 'chain-meta' }, [
          element('span', { class: 'chain-status ' + cert.status }, cert.relExpiry),
          element('span', {}, 'CA: ' + ca),
          element('span', {}, 'keyCertSign: ' + keyCertSign),
          element('span', {}, chainRelationship(cert, index))
        ])
      ]);
    });

    return element('section', { class: 'chain-summary', 'aria-label': title }, [
      element('div', { class: 'chain-head' }, [
        element('div', {}, [
          element('h2', {}, title),
          element('p', {}, certs.length + ' certificates · ' + countText)
        ]),
        element('span', { class: 'chain-note' }, 'Local structural checks only')
      ]),
      rows
    ]);
  }

  // ── File validity banner and ASN.1 view ────────────────────────────────────

  function renderFileValidity(validity, certCount) {
    if (!validity || certCount < 2) return;
    var cls = { valid: 'ok', expired: 'err', 'expiring-soon': 'warn', 'not-yet-valid': 'info' };
    setContent('fileValidity', element('div', { class: 'banner file-validity ' + (cls[validity.status] || 'info'), role: 'status' }, validity.message));
  }

  var asn1Shown = {};

  function asn1Toggle(kind, index) {
    return fragment([
      element('button', { class: 'link-btn', 'data-action': 'asn1', 'data-kind': kind, 'data-i': index }, 'Show ASN.1 structure'),
      element('div', { id: 'asn1-' + kind + '-' + index })
    ]);
  }

  function toggleAsn1(kind, index) {
    var id = 'asn1-' + kind + '-' + index;
    if (asn1Shown[id]) {
      asn1Shown[id] = false;
      setContent(id, null);
      return;
    }
    asn1Shown[id] = true;
    vscode.postMessage({ command: 'asn1', kind: kind, index: index });
  }

  function renderAsn1(message) {
    var id = 'asn1-' + message.kind + '-' + message.index;
    if (!asn1Shown[id]) return;
    if (message.error) {
      setContent(id, element('pre', { class: 'asn1' }, message.error));
      return;
    }
    var text = (message.lines || []).map(function (line) {
      return new Array(line.depth + 1).join('  ') + line.tag + (line.detail ? '  ' + line.detail : '');
    }).join('\n');
    setContent(id, element('pre', { class: 'asn1', 'aria-label': 'ASN.1 structure' },
      text + (message.truncated ? '\n\u2026 truncated after ' + message.lines.length + ' nodes' : '')
    ));
  }

  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('message', function (event) {
      // Only the VS Code webview host, which shares this frame's origin, may send replies.
      if (event.origin !== window.origin) return;
      if (event.data && event.data.command === 'asn1') renderAsn1(event.data);
    });
  }

  // ── Certificate view ────────────────────────────────────────────────────────

  function renderCerts(certs, warningDays, targetId) {
    var active = numberInRange(state.activeCertificateTab, 0, certs.length - 1, 0);
    targetId = targetId || 'app';

    function banner(c) {
      var labels = { valid: 'Valid', expired: 'Expired', 'expiring-soon': 'Expiring Soon', 'not-yet-valid': 'Not Yet Valid' };
      var cls = { valid: 'ok', expired: 'err', 'expiring-soon': 'warn', 'not-yet-valid': 'info' };
      return element('div', { class: 'banner ' + cls[c.status] }, labels[c.status] + ' \u2014 ' + c.relExpiry);
    }

    function renderCert(c, i) {
      var sc081 = c.sc081 || { publicWebPki: false };
      return [
        validationBanner(c.findings, c.lintReport),
        banner(c),
        section('cert.subject', 'Subject', nameFields(c.subject)),
        section('cert.issuer', 'Issuer', nameFields(c.issuer)),
        section('cert.validity', 'Validity', [
          row('cert.validity.notBefore', 'Not Before', c.notBefore),
          row('cert.validity.notAfter', 'Not After', c.notAfter),
          row('cert.validity.status', 'Status', c.relExpiry),
          row('cert.validity.renewBefore', 'Renew Before', c.renewBefore),
          row('cert.validity.sc081', 'SC-081 Lifetime', sc081.publicWebPki
            ? sc081.validityDays + ' days / ' + sc081.maximumDays + ' days maximum (' + (sc081.compliant ? 'compliant' : 'exceeds limit') + ')' +
              '; schedule: 398 days before 2026-03-15, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15' +
              (sc081.nextMaximumDays ? '; automation needed before ' + sc081.nextEffective + ' (' + sc081.nextMaximumDays + '-day maximum)' : '')
            : 'Private or non-WebPKI certificate detected; public TLS limits are not applied')
        ]),
        section('cert.revocation', 'Revocation', c.revocation ? [
          row('cert.revocation.status', 'Status', c.revocation.status.toUpperCase()),
          row('cert.revocation.method', 'Method', c.revocation.method),
          row('cert.revocation.detail', 'Details', c.revocation.detail),
          row('cert.revocation.checkedAt', 'Checked At', c.revocation.checkedAt),
          row('cert.revocation.source', 'Source', c.revocation.source)
        ] : element('div', { class: 'row' }, [
          element('span', { class: 'lbl' }, 'Network check'),
          element('span', { class: 'val' }, [
            'Not checked. OCSP is preferred; CRL is used when no OCSP AIA is present. ',
            element('button', { class: 'copy-btn', 'data-action': 'checkRevocation' }, 'Check revocation status')
          ])
        ])),
        c.sans.length ? section('cert.san', 'Subject Alternative Names', sanTags(c.sans)) : null,
        c.keyUsage.length ? section('cert.keyUsage', 'Key Usage', tags('cert.keyUsage', c.keyUsage)) : null,
        c.extKeyUsage.length ? section('cert.extKeyUsage', 'Extended Key Usage', ekuTags(c.extKeyUsage, c.extKeyUsageDetails)) : null,
        c.basicConstraints ? section('cert.basicConstraints', 'Basic Constraints', [
          row('cert.basicConstraints.ca', 'CA Certificate', c.basicConstraints.ca ? 'Yes' : 'No'),
          row('cert.basicConstraints.pathLen', 'Path Length', c.basicConstraints.pathLenConstraint)
        ]) : null,
        c.nameConstraints ? section('cert.nameConstraints', 'Name Constraints', row('cert.nameConstraints.value', 'Constraints', c.nameConstraints)) : null,
        c.extensions && c.extensions.length ? section('cert.extensions', 'Extensions', extensionRows(c.extensions)) : null,
        section('Fingerprints', [fpRow('cert.fingerprint.sha1', 'SHA-1', c.sha1), fpRow('cert.fingerprint.sha256', 'SHA-256', c.sha256)]),
        section('cert.details', 'Details', [
          row('cert.serialNumber', 'Serial Number', c.serial),
          row('cert.version', 'Version', 'v' + c.version),
          row('cert.publicKey.summary', 'Public Key', c.pubKeyDisplay || (c.pubKey + (c.keySize ? ' ' + c.keySize + ' bit' : ''))),
          row('cert.publicKey.curve', 'Named Curve', c.keyCurve),
          row('cert.publicKey.exponent', 'Public Exponent', c.keyExponent),
          row('cert.signatureAlgorithm', 'Signature Algorithm', c.sigAlg),
          row('cert.selfSigned', 'Self-Signed', c.selfSigned ? 'Yes' : 'No'),
          row('cert.isCA', 'CA Certificate', c.isCA ? 'Yes' : 'No')
        ]),
        c.publicKeyPem ? section('cert.publicKey', 'Public Key', row('cert.publicKey.pem', 'Public Key PEM', c.publicKeyPem)) : null,
        asn1Toggle('cert', i),
        element('button', { class: 'link-btn', 'data-action': 'openRaw' }, 'Open as text \u2197')
      ];
    }

    function render() {
      var tabs = certs.length > 1
        ? element('div', { class: 'tabs' }, certs.map(function (c, i) {
          return element('button', { class: 'tab' + (i === active ? ' active' : ''), 'data-i': i }, c.displayName);
        }))
        : null;
      var panels = certs.map(function (c, i) {
        return element('div', { class: 'panel' + (i === active ? ' active' : ''), 'data-p': i }, renderCert(c, i));
      });
      setContent(targetId, [renderChainSummary(certs), tabs, panels]);
      wireActions(targetId, function (button) {
        active = numberInRange(button.dataset.i, 0, certs.length - 1, active);
        saveState({ activeCertificateTab: active });
        render();
      });
    }

    render();
  }

  // ── Keystore summary ───────────────────────────────────────────────────────

  function renderKeystore(keystore) {
    if (!keystore) return;
    var kinds = { 'private-key': 'Private key entry (key not shown)', 'trusted-certificate': 'Trusted certificate', 'secret-key': 'Secret key entry (key not shown)' };
    var entries = keystore.entries || [];
    var rows = entries.map(function (entry) {
      return row('keystore.entry', entry.alias, kinds[entry.kind] + (entry.certificates ? ' \u00b7 ' + entry.certificates + (entry.certificates === 1 ? ' certificate' : ' certificates') : ''));
    });
    if (keystore.algorithms) {
      rows.push(row('keystore.algorithms', 'Encryption', keystore.algorithms.encryption.join(', ') || 'Unencrypted certificate bags'));
      rows.push(row('keystore.algorithms', 'Integrity MAC', keystore.algorithms.mac || 'Not present'));
      if (keystore.algorithms.legacy) rows.push(row('keystore.legacy', 'OpenSSL 3 compatibility',
        'Legacy RC2-40/3DES/SHA-1 is readable by CertView but OpenSSL 3 may report error:0308010C unsupported. Read with: openssl pkcs12 -legacy -in legacy.p12 -out bundle.pem -nodes ; re-export with: openssl pkcs12 -export -in bundle.pem -out modern.p12 -name migrated -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256 (bundle.pem contains an unencrypted private key; protect and remove it).'));
    }
    var title = keystore.type + ' keystore' + (entries.length ? ' \u00b7 ' + entries.length + (entries.length === 1 ? ' entry' : ' entries') : '');
    var forget = keystore.passwordRemembered
      ? element('div', { class: 'row' }, [
        element('span', { class: 'lbl' }, 'Password'),
        element('span', { class: 'val' }, ['Saved in VS Code secret storage', element('button', { class: 'copy-btn', 'data-action': 'forgetPassword' }, 'Forget saved password')])
      ])
      : null;
    setContent('keystore', section('keystore', title, [keystore.notice ? element('div', { class: 'banner warn' }, keystore.notice) : null, rows, forget]));
    var root = document.getElementById('keystore');
    if (!root || root.dataset.actionsWired === 'true') return;
    root.dataset.actionsWired = 'true';
    root.addEventListener('click', function (event) {
      var target = event.target;
      var forgetButton = target && target.closest ? target.closest('[data-action="forgetPassword"]') : null;
      if (forgetButton && root.contains(forgetButton)) vscode.postMessage({ command: 'forgetPassword' });
    });
  }

  // ── CSR view ────────────────────────────────────────────────────────────────

  function renderCsrs(csrs) {
    var active = 0;

    function renderCsr(c, i) {
      return [
        element('div', { class: 'badge-type' }, 'CERTIFICATE SIGNING REQUEST'),
        section('csr.subject', 'Subject', nameFields(c.subject)),
        section('csr.publicKey', 'Public Key', [
          row('csr.publicKey', 'Algorithm', c.pubKeyDisplay || (c.pubKey + (c.keySize ? ' ' + c.keySize + ' bit' : ''))),
          row('cert.publicKey.curve', 'Named Curve', c.keyCurve),
          row('cert.publicKey.exponent', 'Public Exponent', c.keyExponent),
          row('csr.signatureAlgorithm', 'Signature Algorithm', c.sigAlg)
        ]),
        c.sans && c.sans.length ? section('cert.san', 'Subject Alternative Names', tags('cert.san', c.sans)) : null,
        c.requestedExtensions && c.requestedExtensions.length ? section('cert.extensions', 'Requested Extensions', tags('cert.extensions', c.requestedExtensions)) : null,
        section('Fingerprints', [
          fpRow('cert.fingerprint.sha1', 'CSR SHA-1', c.fingerprints.sha1),
          fpRow('cert.fingerprint.sha256', 'CSR SHA-256', c.fingerprints.sha256),
          c.spkiFingerprints ? [fpRow('key.spki.sha1', 'SPKI SHA-1', c.spkiFingerprints.sha1), fpRow('key.spki.sha256', 'SPKI SHA-256', c.spkiFingerprints.sha256)] : null
        ]),
        c.publicKeyPem ? section('cert.publicKey', 'Public Key PEM', row('key.publicKeyPem', 'Public Key PEM', c.publicKeyPem)) : null,
        asn1Toggle('csr', i)
      ];
    }

    function render() {
      var tabsHtml = csrs.length > 1
        ? element('div', { class: 'tabs' }, csrs.map(function (c, i) {
          return element('button', { class: 'tab' + (i === active ? ' active' : ''), 'data-i': i }, c.displayName);
        }))
        : null;
      var panels = csrs.map(function (c, i) {
        return element('div', { class: 'panel' + (i === active ? ' active' : ''), 'data-p': i }, renderCsr(c, i));
      });
      setContent('app', [tabsHtml, panels]);
      wireActions('app', function (button) { active = parseInt(button.dataset.i, 10); render(); });
    }

    render();
  }

  // ── CRL view ────────────────────────────────────────────────────────────────

  function renderCrl(data) {
    setContent('app', [
      element('div', { class: 'badge-type' }, 'CERTIFICATE REVOCATION LIST'),
      section('crl.info', 'CRL Info', [
        row('crl.issuer', 'Issuer', data.issuer),
        row('crl.thisUpdate', 'This Update', data.thisUpdate),
        row('crl.nextUpdate', 'Next Update', data.nextUpdate),
        row('cert.signatureAlgorithm', 'Signature Algorithm', data.signatureAlgorithm),
        row('cert.extensions', 'CRL Number', data.crlNumber),
        row('cert.extensions', 'Authority Key Identifier', data.authorityKeyIdentifier),
        data.fingerprints ? [fpRow('cert.fingerprint.sha1', 'SHA-1', data.fingerprints.sha1), fpRow('cert.fingerprint.sha256', 'SHA-256', data.fingerprints.sha256)] : null,
        data.revokedCount >= 0 ? row('crl.revokedEntries', 'Revoked Entries', String(data.revokedCount)) : null
      ]),
      asn1Toggle('crl', 0),
      element('button', { class: 'link-btn', 'data-action': 'openRaw' }, 'Open raw \u2197')
    ]);
    wireActions('app');
  }

  function renderKeys(keys, targetId) {
    targetId = targetId || 'app';
    var content = keys.map(function (k) {
      return [
        element('div', { class: 'badge-type' }, k.kind.toUpperCase() + ' KEY'),
        section('cert.publicKey', 'Public Key', [
          row('key.algorithm', 'Algorithm', k.display || (k.algorithm + (k.keySize ? ' ' + k.keySize + ' bit' : '') + (k.curve ? ' ' + k.curve : ''))),
          row('key.format', 'Format', k.format),
          row('key.encoding', 'Private Key Encoding', k.encoding),
          row('key.publicExponent', 'Public Exponent', k.publicExponent),
          row('key.encrypted', 'Encrypted', k.encrypted ? 'Yes' : ''),
          row('key.note', 'Note', k.note),
          k.fingerprint ? fpRow('key.fingerprint', 'Fingerprint', k.fingerprint) : null,
          k.spkiFingerprints ? section('Fingerprints', [fpRow('key.spki.sha1', 'SPKI SHA-1', k.spkiFingerprints.sha1), fpRow('key.spki.sha256', 'SPKI SHA-256', k.spkiFingerprints.sha256)]) : null,
          row('key.publicKeyPem', 'Public Key PEM', k.publicKeyPem)
        ])
      ];
    });
    setContent(targetId, content);
    wireActions(targetId);
  }

  function renderParameters(parameters) {
    setContent('app', parameters.map(function (p) {
      return [
        element('div', { class: 'badge-type' }, p.algorithm + ' PARAMETERS'),
        element('div', { class: 'banner info' }, p.display + '. This file holds no certificate or key.')
      ];
    }));
  }

  function wireActions(targetId, onTab) {
    var root = document.getElementById(targetId);
    if (!root || root.dataset.actionsWired === 'true') return;
    root.dataset.actionsWired = 'true';
    root.addEventListener('click', function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var copy = target.closest('.copy-btn');
      if (copy && root.contains(copy)) {
        vscode.postMessage({ command: 'copyText', data: copy.dataset.v });
        return;
      }
      var tab = target.closest('.tab');
      if (tab && root.contains(tab) && onTab) {
        onTab(tab);
        return;
      }
      var asn1 = target.closest('[data-action="asn1"]');
      if (asn1 && root.contains(asn1)) {
        toggleAsn1(asn1.dataset.kind, numberInRange(asn1.dataset.i, 0, 10000, 0));
        return;
      }
      var openRaw = target.closest('[data-action="openRaw"]');
      if (openRaw && root.contains(openRaw)) vscode.postMessage({ command: 'openRaw' });
      var checkRevocation = target.closest('[data-action="checkRevocation"]');
      if (checkRevocation && root.contains(checkRevocation)) vscode.postMessage({ command: 'checkRevocation' });
    });
  }

  function renderBundle(data) {
    setContent('app', [
      element('h2', {}, 'Certificates'),
      element('div', { id: 'certBundle' }),
      element('h2', {}, 'Keys'),
      element('div', { id: 'keyBundle' })
    ]);
    renderCerts(data.certs, data.warningDays, 'certBundle');
    renderKeys(data.keys, 'keyBundle');
  }

  // ── Bundle review banner ─────────────────────────────────────────────────────

  function renderBundleReview(review) {
    if (!review || !review.findings || !review.findings.length) return;
    var cls = review.findings.some(function (f) { return f.severity === 'error'; }) ? 'err'
      : review.findings.some(function (f) { return f.severity === 'warning'; }) ? 'warn' : 'info';
    setContent('bundleReview', element('div', { class: 'banner bundle-review ' + cls, role: 'status' }, [
      element('div', {}, 'PEM bundle review'),
      element('ul', {}, review.findings.map(function (f) {
        return element('li', { 'data-code': f.code, 'data-severity': f.severity }, [
          element('strong', {}, f.severity.toUpperCase()), ': ', f.message
        ]);
      })),
      review.canReorder ? element('button', { class: 'copy-btn', 'data-action': 'reorderChain' }, 'Reorder chain (leaf \u2192 intermediates \u2192 root)') : null
    ]));
    var root = document.getElementById('bundleReview');
    if (!root || root.dataset.actionsWired === 'true') return;
    root.dataset.actionsWired = 'true';
    root.addEventListener('click', function (event) {
      var target = event.target;
      var reorder = target && target.closest ? target.closest('[data-action="reorderChain"]') : null;
      if (reorder && root.contains(reorder)) vscode.postMessage({ command: 'reorderChain' });
    });
  }

  // ── Unreadable certificates banner ─────────────────────────────────────────────

  function renderUnreadable(messages) {
    if (!messages || !messages.length) return;
    setContent('unreadable', element('div', { class: 'banner unreadable err', role: 'status' }, [
      element('div', {}, messages.length + (messages.length === 1 ? ' certificate in this file could not be read and is not shown' : ' certificates in this file could not be read and are not shown')),
      element('ul', {}, messages.map(function (message) { return element('li', {}, message); }))
    ]));
  }

  // ── Host connection banner ───────────────────────────────────────────────────

  function renderConnection(connection) {
    if (!connection) return;
    var ok = connection.trusted && connection.hostnameMatch;
    var trust = connection.trusted
      ? 'Chain is trusted by the Node/system CA store.'
      : 'Chain is NOT trusted: ' + connection.trustError;
    var name = connection.hostnameMatch
      ? 'Certificate matches ' + connection.checkedName + '.'
      : 'Name mismatch: ' + connection.hostnameError;
    setContent('connection', element('div', { class: 'banner connection ' + (ok ? 'ok' : 'err'), role: 'status' }, [
      element('div', {}, 'Fetched from ' + connection.target + ' on ' + connection.fetchedAt + (connection.protocol ? ' (' + connection.protocol + ')' : '')),
      element('ul', {}, [
        element('li', { 'data-check': 'trust', 'data-ok': String(connection.trusted) }, trust),
        element('li', { 'data-check': 'hostname', 'data-ok': String(connection.hostnameMatch) }, name)
      ]),
      element('button', { class: 'copy-btn', 'data-action': 'saveBundle' }, 'Save as PEM bundle')
    ]));
    var root = document.getElementById('connection');
    if (!root || root.dataset.actionsWired === 'true') return;
    root.dataset.actionsWired = 'true';
    root.addEventListener('click', function (event) {
      var target = event.target;
      var save = target && target.closest ? target.closest('[data-action="saveBundle"]') : null;
      if (save && root.contains(save)) vscode.postMessage({ command: 'saveBundle' });
    });
  }

  // ── Error view ───────────────────────────────────────────────────────────────

  function renderError(message, detail) {
    setContent('app', element('div', { class: 'error-card' }, [
      element('div', { class: 'error-title' }, message),
      detail ? element('pre', { class: 'error-detail' }, detail) : null
    ]));
  }

  // ── Dispatch ─────────────────────────────────────────────────────────────────

  if (!doc) { renderError('No data received', ''); return; }

  renderConnection(doc.connection);
  renderBundleReview(doc.bundleReview);
  renderUnreadable(doc.unreadable);

  switch (doc.type) {
    case 'certificates': renderFileValidity(doc.validity, doc.certs.length); renderKeystore(doc.keystore); renderCerts(doc.certs, doc.warningDays); break;
    case 'bundle': renderFileValidity(doc.validity, doc.certs.length); renderBundle(doc); break;
    case 'csr': renderCsrs(doc.csrs); break;
    case 'crl': renderCrl(doc.crl); break;
    case 'keys': renderKeys(doc.keys); break;
    case 'parameters': renderParameters(doc.parameters); break;
    case 'error': renderError(doc.message, doc.detail); break;
    default: renderError('Unknown document type', '');
  }
}());
