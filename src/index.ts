export { forbiddenName, scanFiles, scanSecrets, scanUnifiedDiff, sha256Hex } from './ci/index.ts'
export type { CeloCiConfig, CeloCiFileInput, CeloCiFinding, CeloCiResult } from './ci/index.ts'
export type { IdentifierHit } from './identifiers/index.ts'
export { createMaskSession, mask, resolveOverlaps } from './mask/index.ts'
export type {
  MaskHit,
  MaskHitKind,
  MaskOptions,
  MaskReplacement,
  MaskResult,
  MaskSession,
} from './mask/index.ts'
export { scanSecrets as scan } from './ci/index.ts'
export type { CredentialHit, MatchingView, RepoVendorSecret, Stretch } from './secrets/index.ts'
