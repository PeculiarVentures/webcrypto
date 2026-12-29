import crypto from "node:crypto";
import { AsnConvert } from "@peculiar/asn1-schema";
import { assertBufferSource, convert, toArrayBuffer } from "@peculiar/utils";
import { pem } from "@peculiar/utils/pem";
import * as core from "webcrypto-core";
import { CryptoKey } from "../../keys";
import { Ed25519CryptoKey } from "./crypto_key";
import { Ed25519PrivateKey } from "./private_key";
import { Ed25519PublicKey } from "./public_key";

export class Ed25519Crypto {
  public static privateKeyUsages: KeyUsage[] = ["sign", "deriveBits", "deriveKey"];
  public static publicKeyUsages: KeyUsage[] = ["verify"];

  public static async generateKey(algorithm: Algorithm, extractable: boolean, keyUsages: KeyUsage[]): Promise<CryptoKeyPair> {
    const type = algorithm.name.toLowerCase() as "ed25519";
    const keys = crypto.generateKeyPairSync(type, {
      publicKeyEncoding: {
        format: "pem",
        type: "spki",
      },
      privateKeyEncoding: {
        format: "pem",
        type: "pkcs8",
      },
    });

    const keyAlg = { name: type === "ed25519" ? "Ed25519" : "X25519" };
    const privateKeyUsages = keyUsages.filter((usage) => this.privateKeyUsages.includes(usage));
    const publicKeyUsages = keyUsages.filter((usage) => this.publicKeyUsages.includes(usage));
    return {
      privateKey: new Ed25519PrivateKey(keyAlg, extractable, privateKeyUsages, keys.privateKey),
      publicKey: new Ed25519PublicKey(keyAlg, true, publicKeyUsages, keys.publicKey),
    };
  }

  public static async sign(algorithm: Algorithm, key: Ed25519PrivateKey, data: Uint8Array): Promise<ArrayBuffer> {
    const signature = crypto.sign(null, Buffer.from(data), key.data);

    return toArrayBuffer(signature);
  }

  public static async verify(algorithm: Algorithm, key: Ed25519PublicKey, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
    return crypto.verify(null, Buffer.from(data), key.data, signature);
  }

  public static async exportKey(format: KeyFormat, key: Ed25519CryptoKey): Promise<JsonWebKey | ArrayBuffer> {
    switch (format) {
      case "jwk":
        return key.toJWK();
      case "pkcs8": {
        return toArrayBuffer(pem.decodeFirst(key.data.toString()));
      }
      case "spki": {
        return toArrayBuffer(pem.decodeFirst(key.data.toString()));
      }
      case "raw": {
        const jwk = key.toJWK();
        return toArrayBuffer(convert.decode("base64url", jwk.x!));
      }
      default:
        return Promise.reject(new core.OperationError("format: Must be 'jwk', 'raw', pkcs8' or 'spki'"));
    }
  }

  public static async importKey(format: KeyFormat, keyData: JsonWebKey | ArrayBuffer, algorithm: Algorithm, extractable: boolean, keyUsages: KeyUsage[]): Promise<CryptoKey> {
    switch (format) {
      case "jwk": {
        const jwk = keyData as JsonWebKey;
        if (jwk.d) {
          // private key
          const privateData = new core.asn1.EdPrivateKey();
          privateData.value = toArrayBuffer(convert.decode("base64url", jwk.d));
          const pkcs8 = new core.asn1.PrivateKeyInfo();
          pkcs8.privateKeyAlgorithm.algorithm = algorithm.name.toLowerCase() === "ed25519" ? core.asn1.idEd25519 : core.asn1.idX25519;
          pkcs8.privateKey = AsnConvert.serialize(privateData);
          const raw = AsnConvert.serialize(pkcs8);
          return new Ed25519PrivateKey(algorithm, extractable, keyUsages, pem.encode("PRIVATE KEY", raw));
        } else if (jwk.x) {
          // public key
          const pubKey = crypto.createPublicKey({
            format: "jwk",
            key: jwk as JsonWebKey,
          });
          const publicPem = pubKey.export({
            format: "pem",
            type: "spki",
          }) as string;
          return new Ed25519PublicKey(algorithm, extractable, keyUsages, publicPem);
        } else {
          throw new core.OperationError("keyData: Cannot import JWK. 'd' or 'x' must be presented");
        }
      }
      case "pkcs8": {
        assertBufferSource(keyData);
        const privatePem = pem.encode("PRIVATE KEY", keyData);
        this.assertKeyType(() => crypto.createPrivateKey(privatePem), algorithm);
        return new Ed25519PrivateKey(algorithm, extractable, keyUsages, privatePem);
      }
      case "spki": {
        assertBufferSource(keyData);
        const publicPem = pem.encode("PUBLIC KEY", keyData);
        this.assertKeyType(() => crypto.createPublicKey(publicPem), algorithm);
        return new Ed25519PublicKey(algorithm, extractable, keyUsages, publicPem);
      }
      case "raw": {
        assertBufferSource(keyData);
        const raw = toArrayBuffer(keyData);
        const key = crypto.createPublicKey({
          format: "jwk",
          key: {
            kty: "OKP",
            crv: algorithm.name.toLowerCase() === "ed25519" ? "Ed25519" : "X25519",
            x: convert.encode("base64url", raw),
          },
        });
        const publicPem = key.export({
          format: "pem",
          type: "spki",
        }) as string;
        return new Ed25519PublicKey(algorithm, extractable, keyUsages, publicPem);
      }
      default:
        return Promise.reject(new core.OperationError("format: Must be 'jwk', 'raw', pkcs8' or 'spki'"));
    }
  }

  private static assertKeyType(readKey: () => crypto.KeyObject, algorithm: Algorithm) {
    let keyType: string | undefined;
    try {
      keyType = readKey().asymmetricKeyType;
    } catch {
      throw new core.CryptoError("Cannot read key info");
    }

    if (keyType !== algorithm.name.toLowerCase()) {
      throw new core.CryptoError(`Key info algorithm doesn't match to ${algorithm.name}`);
    }
  }
}
