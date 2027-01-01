import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import * as vm from "vm";

const WEBVIEW_ORIGIN = "vscode-webview://certview-test";
const WEBVIEW_SCRIPT = path.resolve(__dirname, "../../../media/webview.js");
const CERT_EDITOR_PROVIDER = path.resolve(__dirname, "../../providers/certEditorProvider.js");
const EXTENSION = path.resolve(__dirname, "../../extension.js");

suite("webview rendering safety", () => {
  test("builds the webview with DOM nodes instead of parsing HTML strings", () => {
    const source = fs.readFileSync(WEBVIEW_SCRIPT, "utf8");
    assert.strictEqual(source.match(/\.innerHTML\s*=/g)?.length ?? 0, 0);
    assert.ok(!source.includes("createContextualFragment"));
    assert.ok(!source.includes("insertAdjacentHTML"));
    assert.ok(!source.includes("DOMParser"));
    assert.ok(source.includes("document.createTextNode"));
    assert.ok(source.includes("target.replaceChildren"));
  });

  test("does not retain hidden webview contexts", () => {
    const source = fs.readFileSync(CERT_EDITOR_PROVIDER, "utf8");
    assert.ok(!source.includes("retainContextWhenHidden"));
  });

  test("restricts webview local resource roots to extension media", () => {
    const source = fs.readFileSync(CERT_EDITOR_PROVIDER, "utf8");
    assert.ok(source.includes("localResourceRoots"));
    assert.ok(source.includes("media"));
  });

  test("open command returns the openWith Thenable", () => {
    const source = fs.readFileSync(EXTENSION, "utf8");
    assert.match(source, /return vscode\.commands\.executeCommand\("vscode\.openWith"/);
  });

  test("renders hostile certificate fields as text", () => {
    const html = renderWebview({
      type: "certificates",
      warningDays: 30,
      certs: [{
        displayName: "\"><img src=x onerror=alert(1)>",
        version: 3,
        serial: "01",
        subject: {
          commonName: "<script>alert('subject')</script>",
          org: ["Org </span><img src=x>"],
          other: [{ oid: "2.5.4.5", keyword: "serialNumber", label: "Serial Number", values: ["CUIT <b>20</b>", "2"] }],
        },
        issuer: {
          commonName: "<svg onload=alert('issuer')>",
        },
        notBefore: "2026-01-01",
        notAfter: "2027-01-01",
        relExpiry: "Expires later",
        status: "valid",
        sans: [{ type: "dns", value: "example.com\"><img src=x>" }],
        keyUsage: ["digitalSignature"],
        extKeyUsage: [],
        sha1: "aa",
        sha256: "bb",
        pubKey: "RSA",
        pubKeyDisplay: "RSA-2048",
        sigAlg: "sha256WithRSAEncryption",
        selfSigned: false,
        isCA: false,
        extensions: [{
          oid: "1.2.3.4",
          name: "Hostile Extension",
          critical: false,
          value: "</span><script>alert('extension')</script>",
        }],
        findings: [{
          severity: "warning",
          message: "<img src=x onerror=alert('finding')>",
          rfc: "RFC 5280",
        }],
        lintReport: "<script>alert('lint')</script>",
      }],
    });

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("&lt;script&gt;alert('subject')&lt;/script&gt;"));
    assert.ok(html.includes("CUIT &lt;b&gt;20&lt;/b&gt;, 2"));
    assert.ok(html.includes("&lt;svg onload=alert('issuer')&gt;"));
    assert.ok(html.includes("&lt;/span&gt;&lt;script&gt;alert('extension')&lt;/script&gt;"));
  });

  test("renders hostile error detail as text", () => {
    const html = renderWebview({
      type: "error",
      message: "Parse failed <img src=x>",
      detail: "</pre><script>alert('detail')</script>",
    });

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("&lt;/pre&gt;&lt;script&gt;alert('detail')&lt;/script&gt;"));
  });

  test("renders hostile key notes as text", () => {
    const html = renderWebview({
      type: "keys",
      keys: [{
        kind: "private",
        algorithm: "RSA",
        display: "RSA-2048",
        format: "PEM",
        encrypted: true,
        note: "<img src=x onerror=alert('key-note')>",
        publicKeyPem: "-----BEGIN PUBLIC KEY-----\n<script>alert('key')</script>\n-----END PUBLIC KEY-----",
      }],
    });

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("&lt;img src=x onerror=alert('key-note')&gt;"));
    assert.ok(html.includes("&lt;script&gt;alert('key')&lt;/script&gt;"));
  });

  test("shows the SSH key fingerprint", () => {
    const html = renderWebview({
      type: "keys",
      keys: [{ kind: "public", algorithm: "Ed25519", display: "Ed25519 256 bit (SSH)", format: "OpenSSH", fingerprint: "SHA256:b6fOeTFE3FEyeuJkMU3CWwBx8bCo8ovzri/SpEWsBlA" }],
    });

    assert.ok(html.includes("Fingerprint"));
    assert.ok(html.includes("SHA256:b6fOeTFE3FEyeuJkMU3CWwBx8bCo8ovzri/SpEWsBlA"));
  });

  test("shows key parameters without an error card", () => {
    const html = renderWebview({ type: "parameters", parameters: [{ algorithm: "DH", display: "DH parameters, 2048 bit" }] });

    assert.ok(html.includes("DH parameters, 2048 bit"), html);
    assert.ok(!html.includes("error-card"), html);
  });

  test("restores the selected certificate tab from webview state", () => {
    const payload = certificateTabsPayload();
    const firstRun = runWebview(payload);

    firstRun.elements.get("app")!.clickTab("1");

    assert.deepStrictEqual(firstRun.state, { activeCertificateTab: 1 });

    const restoredRun = runWebview(payload, firstRun.state);
    const html = restoredRun.elements.get("app")!.innerHTML;

    assert.ok(html.includes('<button class="tab" data-i="0">Leaf</button>'), html);
    assert.ok(html.includes('<button class="tab active" data-i="1">Intermediate</button>'), html);
    assert.ok(html.includes('<div class="panel active" data-p="1">'), html);
  });

  test("renders a compact chain summary for multi-certificate documents", () => {
    const html = renderWebview(certificateTabsPayload());

    assert.ok(html.includes("Certificate Chain Summary"), html);
    assert.ok(html.includes("2 certificates"), html);
    assert.ok(html.includes("Leaf"), html);
    assert.ok(html.includes("Root / self-signed"), html);
    assert.ok(html.includes("Issued by next certificate"), html);
    assert.ok(html.includes("CA: Yes"), html);
    assert.ok(html.includes("keyCertSign: Yes"), html);
  });

  test("does not present unrelated certificates as a chain", () => {
    const payload = certificateTabsPayload() as { certs: Record<string, unknown>[] };
    const [leaf, root] = payload.certs;
    const other = { ...root, displayName: "Other Root", subject: { commonName: "Other Root" }, issuer: { commonName: "Other Root" } };

    const bundle = renderWebview({ ...payload, certs: [root, other] });
    assert.ok(bundle.includes("Certificates in This File"), bundle);
    assert.ok(!bundle.includes("Chain Summary"), bundle);
    assert.ok(!bundle.includes("Issued by"), bundle);

    const mixed = renderWebview({ ...payload, certs: [{ ...leaf, issuerIndex: 2 }, other, root] });
    assert.ok(mixed.includes("Certificates in This File"), mixed);
    assert.ok(mixed.includes("Issued by certificate 3"), mixed);
  });

  test("does not render chain summary for a single certificate", () => {
    const html = renderWebview(certificateTabsPayload({ count: 1 }));

    assert.ok(!html.includes("Certificate Chain Summary"), html);
  });

  test("escapes chain summary subject and issuer values", () => {
    const html = renderWebview(certificateTabsPayload({
      leafName: "\"><img src=x onerror=alert('chain-subject')>",
      issuerName: "</span><script>alert('chain-issuer')</script>",
    }));

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("&lt;img src=x onerror=alert('chain-subject')&gt;"), html);
    assert.ok(html.includes("&lt;/span&gt;&lt;script&gt;alert('chain-issuer')&lt;/script&gt;"), html);
  });

  test("renders the PEM bundle review banner with a reorder action", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      bundleReview: {
        canReorder: true,
        findings: [
          { severity: "error", code: "key-mismatch", message: "Private key does not match <img src=x onerror=alert('review')>" },
          { severity: "warning", code: "chain-order", message: "Certificate chain is out of order" },
        ],
      },
    });
    const html = run.elements.get("bundleReview")!.innerHTML;

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("PEM bundle review"), html);
    assert.ok(html.includes('class="banner bundle-review err"'), html);
    assert.ok(html.includes('data-action="reorderChain"'), html);
    assert.ok(html.includes("&lt;img src=x onerror=alert('review')&gt;"), html);
  });

  test("renders the host connection banner with trust, name check and a save action", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      connection: {
        target: "example.test:443",
        checkedName: "example.test",
        trusted: false,
        trustError: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY <img src=x onerror=alert('trust')>",
        hostnameMatch: true,
        protocol: "TLSv1.3",
        fetchedAt: "2026-12-04",
      },
    });
    const element = run.elements.get("connection")!;
    const html = element.innerHTML;

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes('class="banner connection err"'), html);
    assert.ok(html.includes("Fetched from example.test:443"), html);
    assert.ok(html.includes('data-check="trust" data-ok="false"'), html);
    assert.ok(html.includes("Certificate matches example.test."), html);
    assert.ok(html.includes('data-action="saveBundle"'), html);
    element.clickAction("saveBundle", {});
    assert.deepStrictEqual(JSON.parse(JSON.stringify(run.posted)), [{ command: "saveBundle" }]);
  });

  test("renders keystore entries as text and offers to forget a remembered password", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      keystore: {
        type: "JKS",
        passwordRemembered: true,
        entries: [
          { alias: "<img src=x onerror=alert('alias')>", kind: "private-key", certificates: 2 },
          { alias: "root", kind: "trusted-certificate", certificates: 1 },
        ],
      },
    });
    const html = run.elements.get("keystore")!.innerHTML;

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("JKS keystore \u00b7 2 entries"), html);
    assert.ok(html.includes("Private key entry (key not shown) \u00b7 2 certificates"), html);
    assert.ok(html.includes('data-action="forgetPassword"'), html);
  });

  test("hides the forget action when the password was typed or empty", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      keystore: { type: "PKCS#12" },
    });
    const html = run.elements.get("keystore")!.innerHTML;
    assert.ok(html.includes("PKCS#12 keystore"), html);
    assert.ok(!html.includes("forgetPassword"), html);
  });

  test("shows the notice of a keystore without certificates", () => {
    const run = runWebview({ type: "certificates", certs: [], warningDays: 30, keystore: { type: "PKCS#12", notice: "It holds no certificates <img src=x>" } });
    const html = run.elements.get("keystore")!.innerHTML;
    assertNoRawHostileMarkup(html);
    assert.ok(html.includes('class="banner warn"'), html);
    assert.ok(html.includes("It holds no certificates"), html);
  });

  test("shows a file validity banner for files with several certificates", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      validity: { status: "expired", message: "1 of 2 certificates expired <img src=x>" },
    });
    const html = run.elements.get("fileValidity")!.innerHTML;
    assertNoRawHostileMarkup(html);
    assert.ok(html.includes('class="banner file-validity err"'), html);
    assert.ok(html.includes("1 of 2 certificates expired"), html);

    const single = runWebview({ ...(certificateTabsPayload({ count: 1 }) as Record<string, unknown>), validity: { status: "valid", message: "Certificate valid" } });
    assert.strictEqual(single.elements.get("fileValidity")?.innerHTML ?? "", "");
  });

  test("requests the ASN.1 structure and renders the reply as text", () => {
    const run = runWebview(certificateTabsPayload());
    assert.ok(run.elements.get("app")!.innerHTML.includes('data-action="asn1" data-kind="cert" data-i="0"'));
    run.elements.get("app")!.clickAction("asn1", { kind: "cert", i: "1" });
    assert.deepStrictEqual(JSON.parse(JSON.stringify(run.posted)), [{ command: "asn1", kind: "cert", index: 1 }]);

    run.receive({ command: "asn1", kind: "cert", index: 1, truncated: true, lines: [
      { depth: 0, tag: "SEQUENCE" },
      { depth: 1, tag: "UTF8String", detail: "<script>alert(1)</script>" },
    ] });
    const html = run.elements.get("asn1-cert-1")!.innerHTML;
    assertNoRawHostileMarkup(html);
    assert.ok(html.includes("SEQUENCE\n  UTF8String  &lt;script&gt;"), html);
    assert.ok(html.includes("truncated after 2 nodes"), html);

    run.elements.get("app")!.clickAction("asn1", { kind: "cert", i: "1" });
    assert.strictEqual(run.elements.get("asn1-cert-1")!.innerHTML, "");

    run.elements.get("app")!.clickAction("asn1", { kind: "cert", i: "1" });
    const reply = { command: "asn1", kind: "cert", index: 1, lines: [{ depth: 0, tag: "SEQUENCE" }] };
    const before = run.elements.get("asn1-cert-1")!.innerHTML;
    run.receive(reply, "https://attacker.example");
    assert.strictEqual(run.elements.get("asn1-cert-1")!.innerHTML, before, "messages from another origin are ignored");
    run.receive(reply);
    assert.ok(run.elements.get("asn1-cert-1")!.innerHTML.includes("SEQUENCE"));
  });

  test("omits the reorder action when the chain order is fine", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      bundleReview: { canReorder: false, findings: [{ severity: "info", code: "key-encrypted", message: "Private key is encrypted" }] },
    });
    const html = run.elements.get("bundleReview")!.innerHTML;

    assert.ok(html.includes('class="banner bundle-review info"'), html);
    assert.ok(!html.includes("reorderChain"), html);
  });

  test("lists the certificates that could not be read as text", () => {
    const run = runWebview({
      ...(certificateTabsPayload() as Record<string, unknown>),
      unreadable: ["Certificate #2: bad <img src=x onerror=alert('unreadable')>"],
    });
    const html = run.elements.get("unreadable")!.innerHTML;

    assertNoRawHostileMarkup(html);
    assert.ok(html.includes('class="banner unreadable err"'), html);
    assert.ok(html.includes("1 certificate in this file could not be read and is not shown"), html);
    assert.ok(html.includes("Certificate #2: bad &lt;img src=x onerror=alert('unreadable')&gt;"), html);
  });

  test("renders no unreadable banner when every certificate was read", () => {
    const run = runWebview(certificateTabsPayload());
    assert.strictEqual(run.elements.get("unreadable")?.innerHTML ?? "", "");
  });
});

function renderWebview(payload: unknown): string {
  const result = runWebview(payload);
  return Array.from(result.elements.values()).map(element => element.innerHTML).join("\n");
}

function runWebview(payload: unknown, initialState: Record<string, unknown> = {}): {
  elements: Map<string, FakeElement>;
  state: Record<string, unknown>;
  posted: unknown[];
  receive(message: unknown, origin?: string): void;
} {
  const posted: unknown[] = [];
  let messageListener: ((event: { data: unknown; origin: string }) => void) | undefined;
  const elements = new Map<string, FakeElement>();
  const document = new FakeDocument(elements);
  document.addRoot("__cv", JSON.stringify(payload));
  document.addRoot("app");

  const state = { ...initialState };
  const context = {
    acquireVsCodeApi: (): {
      getState(): Record<string, unknown>;
      postMessage(message: unknown): void;
      setState(nextState: Record<string, unknown>): void;
    } => ({
      getState: (): Record<string, unknown> => ({ ...state }),
      postMessage: (message: unknown): void => { posted.push(message); },
      setState: (nextState: Record<string, unknown>): void => {
        for (const key of Object.keys(state)) delete state[key];
        Object.assign(state, nextState);
      },
    }),
    document,
    window: {
      origin: WEBVIEW_ORIGIN,
      addEventListener: (type: string, listener: (event: { data: unknown; origin: string }) => void): void => {
        if (type === "message") messageListener = listener;
      },
    },
  };

  vm.runInNewContext(fs.readFileSync(WEBVIEW_SCRIPT, "utf8"), context);
  return { elements, state, posted, receive: (message, origin = WEBVIEW_ORIGIN) => messageListener?.({ data: message, origin }) };
}

function assertNoRawHostileMarkup(html: string): void {
  assert.ok(!html.includes("<script"), html);
  assert.ok(!html.includes("</script"), html);
  assert.ok(!html.includes("<img"), html);
  assert.ok(!html.includes("<svg"), html);
}

abstract class FakeNode {
  readonly childNodes: FakeNode[] = [];

  appendChild(child: FakeNode): FakeNode {
    this.childNodes.push(child);
    return child;
  }

  replaceChildren(...children: FakeNode[]): void {
    this.childNodes.splice(0, this.childNodes.length, ...children);
  }

  get innerHTML(): string {
    return this.childNodes.map(child => child.serialize()).join("");
  }

  abstract serialize(): string;
}

class FakeDocumentFragment extends FakeNode {
  serialize(): string {
    return this.innerHTML;
  }
}

class FakeText extends FakeNode {
  constructor(private readonly value: string) {
    super();
  }

  serialize(): string {
    return escapeText(this.value);
  }
}

class FakeElement extends FakeNode {
  readonly dataset: Record<string, string> = {};
  private readonly attributes = new Map<string, string>();
  private clickListener?: (event: { target: FakeClickable }) => void;

  constructor(
    private readonly ownerDocument: FakeDocument,
    private readonly tagName: string,
    private readonly payload?: string
  ) {
    super();
  }

  getAttribute(name: string): string | null {
    if (name === "data-payload" && this.payload !== undefined) return this.payload;
    return this.attributes.get(name) ?? null;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
    if (name === "id") this.ownerDocument.register(value, this);
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());
      this.dataset[key] = value;
    }
  }

  addEventListener(eventName: string, listener: (event: { target: FakeClickable }) => void): void {
    if (eventName === "click") this.clickListener = listener;
  }

  contains(): boolean {
    return true;
  }

  clickTab(index: string): void {
    this.clickListener?.({ target: new FakeClickable("tab", { i: index }) });
  }

  clickAction(action: string, dataset: Record<string, string>): void {
    this.clickListener?.({ target: new FakeClickable(`[data-action="${action}"]`, dataset) });
  }

  serialize(): string {
    const attributes = Array.from(this.attributes.entries())
      .map(([name, value]) => ` ${name}="${escapeAttribute(value)}"`)
      .join("");
    return `<${this.tagName}${attributes}>${this.innerHTML}</${this.tagName}>`;
  }
}

class FakeDocument {
  constructor(private readonly elements: Map<string, FakeElement>) {}

  addRoot(id: string, payload?: string): FakeElement {
    const element = new FakeElement(this, "div", payload);
    this.elements.set(id, element);
    return element;
  }

  register(id: string, element: FakeElement): void {
    this.elements.set(id, element);
  }

  getElementById(id: string): FakeElement {
    if (!this.elements.has(id)) this.addRoot(id);
    return this.elements.get(id)!;
  }

  createElement(tagName: string): FakeElement {
    return new FakeElement(this, tagName);
  }

  createTextNode(value: string): FakeText {
    return new FakeText(value);
  }

  createDocumentFragment(): FakeDocumentFragment {
    return new FakeDocumentFragment();
  }
}

function escapeText(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function escapeAttribute(value: string): string {
  return escapeText(value).replace(/"/g, "&quot;");
}

class FakeClickable {
  constructor(
    private readonly className: string,
    readonly dataset: Record<string, string> = {}
  ) {}

  closest(selector: string): FakeClickable | null {
    if (selector === ".tab" && this.className === "tab") return this;
    if (selector === this.className) return this;
    return null;
  }
}

function certificateTabsPayload(options: {
  count?: number;
  leafName?: string;
  issuerName?: string;
} = {}): unknown {
  const leafName = options.leafName ?? "Leaf";
  const issuerName = options.issuerName ?? "Intermediate";
  const baseCertificate = {
    version: 3,
    serial: "01",
    subject: { commonName: "example.test" },
    issuer: { commonName: issuerName },
    notBefore: "2026-01-01",
    notAfter: "2027-01-01",
    relExpiry: "Expires later",
    status: "valid",
    sans: [],
    keyUsage: [],
    extKeyUsage: [],
    sha1: "aa",
    sha256: "bb",
    pubKey: "RSA",
    pubKeyDisplay: "RSA-2048",
    sigAlg: "sha256WithRSAEncryption",
    selfSigned: false,
    isCA: false,
    basicConstraints: { ca: false },
    extensions: [],
    findings: [],
  };

  const certs = [
    { ...baseCertificate, displayName: leafName, subject: { commonName: leafName }, issuerIndex: 1 },
    {
      ...baseCertificate,
      displayName: issuerName,
      serial: "02",
      subject: { commonName: issuerName },
      issuer: { commonName: issuerName },
      selfSigned: true,
      isCA: true,
      basicConstraints: { ca: true },
      keyUsage: ["keyCertSign"],
    },
  ].slice(0, options.count ?? 2);

  return {
    type: "certificates",
    warningDays: 30,
    certs,
  };
}
