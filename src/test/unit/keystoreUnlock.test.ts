import * as assert from "assert";
import { PasswordVault, unlockKeystore } from "../../utils/keystoreUnlock";

class WrongPassword extends Error {}

class MemoryVault implements PasswordVault {
  readonly values = new Map<string, string>();
  async get(key: string): Promise<string | undefined> { return this.values.get(key); }
  async store(key: string, value: string): Promise<void> { this.values.set(key, value); }
  async delete(key: string): Promise<void> { this.values.delete(key); }
}

function opener(correct: string): (password: string) => string {
  return password => {
    if (password !== correct) throw new WrongPassword();
    return `opened with ${password}`;
  };
}

const isPasswordError = (error: unknown): boolean => error instanceof WrongPassword;

suite("unlockKeystore", () => {
  test("uses a remembered password without asking", async () => {
    const vault = new MemoryVault();
    vault.values.set("k", "secret");
    let asked = false;
    const result = await unlockKeystore({ open: opener("secret"), isPasswordError, vault, vaultKey: "k", prompt: async () => { asked = true; return "x"; } });
    assert.deepStrictEqual(result, { value: "opened with secret", password: "secret", source: "stored" });
    assert.strictEqual(asked, false);
  });

  test("forgets a remembered password that stopped working and asks again", async () => {
    const vault = new MemoryVault();
    vault.values.set("k", "old");
    const result = await unlockKeystore({ open: opener("new"), isPasswordError, vault, vaultKey: "k", prompt: async () => "new" });
    assert.strictEqual(result?.source, "prompt");
    assert.strictEqual(vault.values.has("k"), false);
  });

  test("opens stores with an empty password silently", async () => {
    const result = await unlockKeystore({ open: opener(""), isPasswordError, vault: new MemoryVault(), vaultKey: "k" });
    assert.strictEqual(result?.source, "empty");
  });

  test("never stores a typed password by itself", async () => {
    const vault = new MemoryVault();
    await unlockKeystore({ open: opener("typed"), isPasswordError, vault, vaultKey: "k", prompt: async () => "typed" });
    assert.strictEqual(vault.values.size, 0);
  });

  test("returns undefined without a prompt or when the prompt is cancelled", async () => {
    assert.strictEqual(await unlockKeystore({ open: opener("x"), isPasswordError, vault: new MemoryVault(), vaultKey: "k" }), undefined);
    assert.strictEqual(await unlockKeystore({ open: opener("x"), isPasswordError, vault: new MemoryVault(), vaultKey: "k", prompt: async () => undefined }), undefined);
  });

  test("throws the password error for a wrong typed password and other errors as they are", async () => {
    await assert.rejects(unlockKeystore({ open: opener("x"), isPasswordError, vault: new MemoryVault(), vaultKey: "k", prompt: async () => "y" }), WrongPassword);
    const broken = (): string => { throw new Error("corrupt"); };
    await assert.rejects(unlockKeystore({ open: broken, isPasswordError, vault: new MemoryVault(), vaultKey: "k" }), /corrupt/);
  });
});
