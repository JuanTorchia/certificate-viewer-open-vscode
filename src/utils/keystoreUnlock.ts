export interface PasswordVault {
  get(key: string): PromiseLike<string | undefined>;
  store(key: string, value: string): PromiseLike<void>;
  delete(key: string): PromiseLike<void>;
}

export type UnlockSource = "stored" | "empty" | "prompt";

export interface UnlockResult<T> {
  value: T;
  password: string;
  source: UnlockSource;
}

export interface UnlockOptions<T> {
  open(password: string): T;
  isPasswordError(error: unknown): boolean;
  vault: PasswordVault;
  vaultKey: string;
  /** Omitted for background reads, which only use a stored or empty password. */
  prompt?: () => PromiseLike<string | undefined>;
}

/**
 * Tries a remembered password, then the empty password, then asks. A remembered password that no
 * longer works is forgotten. Returns undefined when no password opened the store without asking,
 * or the user cancelled; a wrong typed password throws the open() error.
 */
export async function unlockKeystore<T>(options: UnlockOptions<T>): Promise<UnlockResult<T> | undefined> {
  const stored = await options.vault.get(options.vaultKey);
  if (stored !== undefined) {
    const attempt = tryOpen(options, stored);
    if (attempt.ok) return { value: attempt.value, password: stored, source: "stored" };
    await options.vault.delete(options.vaultKey);
  }

  if (stored !== "") {
    const attempt = tryOpen(options, "");
    if (attempt.ok) return { value: attempt.value, password: "", source: "empty" };
  }

  if (!options.prompt) return undefined;
  const typed = await options.prompt();
  if (typed === undefined) return undefined;
  return { value: options.open(typed), password: typed, source: "prompt" };
}

export function keystoreVaultKey(uri: string): string {
  return `certview.keystorePassword:${uri}`;
}

function tryOpen<T>(options: UnlockOptions<T>, password: string): { ok: true; value: T } | { ok: false } {
  try {
    return { ok: true, value: options.open(password) };
  } catch (error) {
    if (options.isPasswordError(error)) return { ok: false };
    throw error;
  }
}
