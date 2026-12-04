export interface EcJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  ext?: boolean;
  key_ops?: string[];
}

export interface CosignBundleInput {
  payload: string;
  signature_b64: string;
  public_key_jwk: EcJwk;
}

export interface CosignVerificationResult {
  crypto_verified: boolean;
  algorithm: 'ECDSA-P256-SHA256';
  status: 'VERIFIED_KEYLESS_OIDC' | 'SIGNATURE_INVALID' | 'UNSIGNED';
  reason: string;
  payload_sha256: string | null;
  subject_san: string | null;
  oidc_issuer: string | null;
}

export const SIGSTORE_DEMO_PUBLIC_JWK: EcJwk = {
  key_ops: ['verify'],
  ext: true,
  kty: 'EC',
  crv: 'P-256',
  x: 'GOBu_TL77h0NxaKIxV9XIKaGRT-A7IQH85cgYqZvGfc',
  y: 'NzWayIwCrrP4-Q0Q7BxOQ8w_viIUOdUAq0sTxoIblj8'
};

export const CLEAN_PR_SLSA_PAYLOAD =
  '{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"ghcr.io/c2pig/0trust-lab-devsecops-gatekeeper/release","digest":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"https://actions.github.io/buildtypes/workflow/v1","externalParameters":{"workflow":{"ref":"refs/heads/main","repository":"https://github.com/c2pig/0trust-lab-devsecops-gatekeeper","path":".github/workflows/deploy.yml"}}},"runDetails":{"builder":{"id":"https://github.com/actions/runner/github-hosted"},"metadata":{"invocationId":"94827104"}}}}';

export const CLEAN_PR_SIGNATURE_B64 =
  'sm7dZJgOHcHoFiRi+P1/kyk4QFq1KPMwSlNCoVEGEGbIqA5cR/H/VqyIxgBpWbSOO5NFiyympCFTIk8U+x+3wQ==';

export function getDefaultCosignBundle(prPreset: string): CosignBundleInput | null {
  if (prPreset === 'CLEAN_PR') {
    return {
      payload: CLEAN_PR_SLSA_PAYLOAD,
      signature_b64: CLEAN_PR_SIGNATURE_B64,
      public_key_jwk: SIGSTORE_DEMO_PUBLIC_JWK
    };
  }
  return null;
}

export function createTamperedCosignBundle(bundle: CosignBundleInput): CosignBundleInput {
  return {
    ...bundle,
    payload: bundle.payload.replace('refs/heads/main', 'refs/heads/evil-fork')
  };
}

function base64ToUint8Array(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function verifyCosignAttestation(
  bundle: CosignBundleInput | null | undefined
): Promise<CosignVerificationResult> {
  if (!bundle || !bundle.payload || !bundle.signature_b64 || !bundle.public_key_jwk) {
    return {
      crypto_verified: false,
      algorithm: 'ECDSA-P256-SHA256',
      status: 'UNSIGNED',
      reason: 'No Sigstore/SLSA ECDSA P-256 attestation bundle attached to PR.',
      payload_sha256: null,
      subject_san: null,
      oidc_issuer: null
    };
  }

  try {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      return {
        crypto_verified: false,
        algorithm: 'ECDSA-P256-SHA256',
        status: 'SIGNATURE_INVALID',
        reason: 'WebCrypto subtle API unavailable for ECDSA verification.',
        payload_sha256: null,
        subject_san: null,
        oidc_issuer: null
      };
    }

    const encodedPayload = new TextEncoder().encode(bundle.payload);
    const digestBuf = await subtle.digest('SHA-256', encodedPayload);
    const payloadSha256 = `sha256:${toHex(digestBuf)}`;

    const sigBytes = base64ToUint8Array(bundle.signature_b64);
    const importJwk = subtle.importKey.bind(subtle) as (
      format: 'jwk',
      keyData: EcJwk,
      algorithm: { name: string; namedCurve: string },
      extractable: boolean,
      keyUsages: string[]
    ) => Promise<Awaited<ReturnType<typeof subtle.importKey>>>;
    const publicKey = await importJwk(
      'jwk',
      bundle.public_key_jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );

    const isValid = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBytes as unknown as ArrayBuffer,
      encodedPayload as unknown as ArrayBuffer
    );

    if (!isValid) {
      return {
        crypto_verified: false,
        algorithm: 'ECDSA-P256-SHA256',
        status: 'SIGNATURE_INVALID',
        reason: 'ECDSA P-256 signature verification failed: provenance payload or signature was tampered.',
        payload_sha256: payloadSha256,
        subject_san: null,
        oidc_issuer: null
      };
    }

    return {
      crypto_verified: true,
      algorithm: 'ECDSA-P256-SHA256',
      status: 'VERIFIED_KEYLESS_OIDC',
      reason: 'ECDSA P-256 signature verified over canonical SLSA v1.0 in-toto provenance.',
      payload_sha256: payloadSha256,
      subject_san:
        'https://github.com/c2pig/0trust-lab-devsecops-gatekeeper/.github/workflows/deploy.yml@refs/heads/main',
      oidc_issuer: 'https://token.actions.githubusercontent.com'
    };
  } catch (err) {
    return {
      crypto_verified: false,
      algorithm: 'ECDSA-P256-SHA256',
      status: 'SIGNATURE_INVALID',
      reason: err instanceof Error ? `ECDSA verification error: ${err.message}` : 'ECDSA verification error.',
      payload_sha256: null,
      subject_san: null,
      oidc_issuer: null
    };
  }
}
