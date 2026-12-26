export type RiskLevel = 'safe' | 'low' | 'medium' | 'suspicious' | 'high' | 'critical';

export type GraphNodeType =
  | 'submitted_domain'
  | 'root_domain'
  | 'subdomain'
  | 'ipv4'
  | 'ipv6'
  | 'dns_record'
  | 'hosting_provider'
  | 'isp'
  | 'asn';

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  label: string;
  meta?: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  relationType: string;
}

export interface RelationshipGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface IndicatorItem {
  id: string;
  name: string;
  detected: boolean;
  status: 'triggered' | 'clear' | 'unavailable' | 'not checked';
  explanation: string;
  riskContribution: number;
  maxContribution: number;
  evidence?: string[];
  confidence: string;
  dataAvailability?: string;
}

export interface ExplainableResult {
  riskScore: number;
  riskLevel: RiskLevel;
  riskBandLabel?: string;
  triggeredCount: number;
  totalIndicators: number;
  heuristicDisclaimer: string;
  indicators: IndicatorItem[];
}

export interface ThreatIntelProvider {
  provider: string;
  target: string | null;
  available: boolean;
  status: string;
  reputation: string;
  summary: string;
}

export interface IpIntelItem {
  ip: string;
  version: string;
  asn?: string | null;
  asnOrg?: string | null;
  isp?: string | null;
  hostingProvider?: string | null;
  country?: string | null;
  countryCode?: string | null;
  region?: string | null;
  city?: string | null;
  dataAvailable: boolean;
  domains?: string[];
  maxRiskScore?: number;
  lastSeen?: string;
}

export interface DomainTimelineObservation {
  id: string;
  scanId: string;
  domain: string;
  aRecords: string[];
  aaaaRecords: string[];
  ips: string[];
  asn?: string | null;
  hostingProvider?: string | null;
  domainReputation: string;
  ipReputation: string;
  threatIntelSummary: string;
  riskScore: number;
  isDemo?: boolean;
  observedAt: string;
  observationKind: 'latest_recorded' | 'historical';
  changesFromPrevious: { field: string; previous: string; current: string }[];
  hasChanges: boolean;
}

export interface DomainTimeline {
  domain: string;
  totalObservations: number;
  hasHistoricalData: boolean;
  observations: DomainTimelineObservation[];
  changesSummary: { field: string; previous: string; current: string; observedAt: string; scanId: string }[];
}

export interface SimilarExample {
  id: number;
  url: string;
  label: number;
  riskLevel: string;
  pattern: string;
  isSynthetic: boolean;
  notes: string;
  matchedFeatures: string[];
}

export interface ScanRecord {
  id: string;
  url: string;
  normalizedUrl: string;
  submittedDomain: string;
  rootDomain: string;
  subdomains: string[];
  protocol: string;
  riskScore: number;
  riskLevel: RiskLevel;
  networkSkipped?: boolean;
  networkSkippedReason?: string | null;
  dns: {
    aRecords: string[];
    aaaaRecords: string[];
    mxRecords: string[];
    nsRecords: string[];
    txtRecords: string[];
    cnameRecords: string[];
    lookupStatus: string;
  };
  ipIntel: IpIntelItem[];
  indicators: ExplainableResult;
  threatIntel: {
    providers: ThreatIntelProvider[];
    configuredCount: number;
    availableCount: number;
    domainReputation: string;
    ipReputation: string;
    summary: string;
  };
  relationshipGraph: RelationshipGraph;
  redirectInfo: {
    checked: boolean;
    redirected: boolean;
    destination: string | null;
    note: string;
  };
  timeline?: DomainTimeline;
  similarExamples?: SimilarExample[];
  createdAt: string;
}

export interface User {
  id: string;
  email: string;
  name: string;
  provider?: string | null;
  avatarUrl?: string | null;
  createdAt?: string;
}
