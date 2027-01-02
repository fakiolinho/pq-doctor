export type SignatureVerdict = "ready" | "partial" | "not_ready" | "unknown" | "interop_gap" | "not_measured";
export type SignatureVerdicts = { [key in SignatureVerdict]: number };
export type StopPoint = "before_client_hello" | "before_server_hello" | "after_certificate" | "after_certificate_verify" | "completed" | "unknown";
export type VersionState = "ready" | "after_config" | "not_ready" | "depends_on_base" | "unknown" | "not_measured_below_floor";
export interface IndexVariant { variant?: string; base_os: string; tls_library?: string; tls_library_version: string; state: "ready" | "after_config" | "partial" | "not_ready" | "unknown"; case_key?: string | null; evidence_url?: string | null; }
export interface SignatureChainResult { signature_verdict: SignatureVerdict; signature_detail: string; stop_point?: StopPoint; certificate_key?: string; certificate_signature?: string; }
export type CheckResult = "pass" | "fail" | "not_tested" | "not_applicable" | "could_not_test" | "interop_gap";
export interface IndexCheck { result: CheckResult; evidence: string[]; peers: Array<{ stack: string; result: string }>; repeats: number; controls_passed: boolean | null; }
export type ProfileLevel = "pass" | "fail" | "incomplete" | "not_evaluated";
export interface ProfileLevels { "1": ProfileLevel; "2": ProfileLevel; }
export interface IndexCase { key: string; version: string; role: string; config: string; variant: string; verdict: string; key_exchange: string; signature: string; signature_verdict: SignatureVerdict; signature_detail: string; signature_algorithms: string[]; mldsa_signature_algorithms: string[]; signature_algorithms_cert: string[] | null; mldsa_signature_algorithms_cert: string[] | null; signature_mldsa_chain?: SignatureChainResult | null; signature_mixed_chain?: SignatureChainResult | null; certificate_key: string; certificate_signature: string; tls_library: string; tls_library_version: string; evidence_level: string; profile_version: string; checks: Record<string, IndexCheck>; levels: ProfileLevels; higher_parameter_sets: CheckResult | null; base_image_digest: string; cnsa2_verdict: string; fips_verdict: string; test_certificate: boolean; url: string; receipt_url: string; }
export interface IndexVersion { version: string; lts: boolean; state: VersionState; headline: string; key_exchange: string; signature_verdict: SignatureVerdict; variants: IndexVariant[]; url: string; last_tested: string | null; }
export interface IndexFloor { line: string | null; cause: string | null; evidence_keys: string[]; backport_check: string; status?: "established" | "not_established"; base_images?: Record<string, unknown>; }
export interface IndexProduct { id: string; name: string; category: string; line_depth: number; deciding_component: string; url: string; usage: Record<string, unknown>; floor: IndexFloor; versions: IndexVersion[]; cases: IndexCase[]; }
export interface IndexData { schema: "postquantumindex.verdicts"; schema_version: string; profile_version: string; generated_at: string; pq_doctor_version: string; signature_verdicts: SignatureVerdicts; signature_case_verdicts: SignatureVerdicts; products: IndexProduct[]; }
declare const index: IndexData & { find(id: string): IndexProduct | null; get(id: string, version: string | number): IndexVersion | null; };
export = index;
