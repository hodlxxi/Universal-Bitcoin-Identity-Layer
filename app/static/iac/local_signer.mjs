import {schnorr} from "./vendor/noble-secp256k1-3.2.0.mjs";

const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");

export function createLocalSigner() {
  if (!globalThis.isSecureContext || typeof globalThis.crypto?.getRandomValues !== "function" ||
      typeof globalThis.crypto?.subtle?.digest !== "function") {
    throw new Error("Secure browser cryptography unavailable.");
  }
  const {secretKey, publicKey} = schnorr.keygen();
  let available = true;

  function dispose() {
    available = false;
    secretKey.fill(0);
  }

  return {
    pubkey: hex(publicKey),
    dispose,
    async signId(digest) {
      if (!available || !(digest instanceof Uint8Array) || digest.length !== 32) {
        throw new Error("Temporary signer unavailable.");
      }
      available = false;
      try {
        return hex(await schnorr.signAsync(digest, secretKey));
      } finally {
        dispose();
      }
    },
  };
}
