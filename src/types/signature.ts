export type VerificationOverallStatus = 'VALID' | 'PARTIAL' | 'INVALID' | 'ERROR';

export type LogLevel = 'INFO' | 'SUCCESS' | 'WARNING' | 'ERROR';

export interface LogEntry {
  id: string;
  timestamp: string;
  level: LogLevel;
  operation: string;
  message: string;
  fileName?: string;
  isDownload?: boolean;
  destinationLabel?: string;
  directoryPath?: string;
  directoryHandle?: FileSystemDirectoryHandle;
  savedFileName?: string;
}

export interface ExportConfirmation {
  id: string;
  fileName: string;
  destinationLabel: string;
  directoryPath?: string;
  directoryHandle?: FileSystemDirectoryHandle;
  timestamp: string;
}

export interface CertificateSubjectInfo {
  commonName: string;
  givenName?: string;
  surname?: string;
  serialNumber?: string;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  email?: string;
  fullDn: string;
}

export interface SignatureDetail {
  index: number;
  layer: number;
  type: 'CMS_CADES' | 'TIMESTAMP_TOKEN';
  signer: CertificateSubjectInfo;
  issuer: CertificateSubjectInfo;
  certificateSerialHex: string;
  validFrom: string;
  validTo: string;
  signingTime?: string;
  digestAlgorithm: string;
  signatureAlgorithm: string;
  digestMatchesContent: boolean;
  cryptographicSignatureValid: boolean;
  certificateValidAtReferenceTime: boolean;
  certificateCurrentlyValid: boolean;
  selfSigned: boolean;
  chainVerifiedInBundle: boolean;
  overallValid: boolean;
  timestampGenTime?: string;
  tsaName?: string;
  notes: string[];
}

export interface ExtractedPayload {
  fileName: string;
  bytes: Uint8Array;
  sha256Hex: string;
  sizeBytes: number;
  mimeHint?: string;
}

export interface ProcessedFileResult {
  id: string;
  originalFileName: string;
  relativePath: string; // includes subfolders if loaded from ZIP or folder, e.g. "contratti/2026/doc.pdf.p7m"
  format: 'P7M' | 'TSD' | 'P7M+TSD';
  originalSizeBytes: number;
  status: VerificationOverallStatus;
  statusLabel: string;
  extractedPayload?: ExtractedPayload;
  layersCount: number;
  signatures: SignatureDetail[];
  warnings: string[];
  errorMessage?: string;
  processedAt: string;
}

export interface TempAllocationChoice {
  mode: 'device_directory' | 'isolated_workspace';
  folderName: string;
  directoryHandle?: FileSystemDirectoryHandle;
}
