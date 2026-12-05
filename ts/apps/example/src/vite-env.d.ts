/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Base URL of the relay's HTTPS + WebSocket binding, e.g. `http://127.0.0.1:4443`. */
  readonly VITE_SIGGY_WS_URL?: string;
  /** Base URL of the relay's WebTransport binding, e.g. `https://127.0.0.1:4433`. */
  readonly VITE_SIGGY_WT_URL?: string;
  /** Hex SHA-256 of a self-signed development certificate (`siggy-relay --dev-cert`). */
  readonly VITE_SIGGY_CERT_HASH?: string;
}

/** True in the end-to-end test's second build only (`VITE_SIGGY_TEST_HOOKS=on`, vite.config.ts): `?passkeyRoot=` stands in for a shared passkey (`profiles/passkey-pair.ts`). */
declare const __SIGGY_TEST_HOOKS__: boolean;

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
