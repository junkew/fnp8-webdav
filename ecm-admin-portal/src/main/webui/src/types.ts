export type CapabilityScope = 'NONE' | 'FOLDER_ONLY' | 'DOCUMENT_ONLY' | 'BOTH';
export type ViewDensity = 'compact' | 'groups' | 'expert';
export type TargetFilter = 'all' | 'folder' | 'document';

export interface CapabilityDef {
  id: string;
  label: string;
  description: string;
  appliesToFolder: boolean;
  appliesToDocument: boolean;
  fileNetAccessMask: number;
}

export interface CapabilityGroupDef {
  id: string;
  label: string;
  icon: string;
  capabilities: CapabilityDef[];
}

export interface RoleDefinition {
  roleId: string;
  label: string;
  shortCode: string;
  symbol: string;
  color: string;
  description: string;
  platformRole: boolean;
  boundGroups: string[];
  contentDownloadRateLimitPerMin: number;
  hasFolderAccess?: boolean;
  hasDocumentContentAccess?: boolean;
  fileNetFolderMask?: number;
  fileNetDocumentMask?: number;
  capabilities: Record<string, CapabilityScope>;
}

export interface RoleBadge {
  roleId: string;
  shortCode: string;
  label: string;
  symbol: string;
  color: string;
}

export interface AclSummary {
  inheritFromParent: boolean;
  hasLocalRules: boolean;
  assignmentCount: number;
  roleBadges: RoleBadge[];
}

export interface TreeNode {
  path: string;
  name: string;
  id: string;
  collection: boolean;
  policyRestricted: boolean;
  policySummary: string;
  aclSummary: AclSummary;
  documentCount: number;
  children: TreeNode[];
}

export interface AclAssignment {
  grantee: string;
  granteeType: 'GROUP' | 'USER';
  roleId: string;
  extraAllow: string[];
  explicitDeny: string[];
  inherited?: boolean;
  inheritedFrom?: string;
  expiresAt?: string;
}

export interface NodeAclResponse {
  path: string;
  stateBackend: string;
  inheritFromParent: boolean;
  localAssignments: AclAssignment[];
  effectiveAssignments: AclAssignment[];
  updatedAt: string;
  updatedBy: string;
  nativeSyncSupported: boolean;
}

export interface EffectivePermissions {
  path: string;
  userId: string;
  aclConfiguredOnHierarchy: boolean;
  matchedRoleIds: string[];
  folderCapabilities: string[];
  documentCapabilities: string[];
  deniedCapabilities: string[];
  trace: string[];
  contentDownloadLimitPerMin?: number;
  contentDownloadProfile?: string;
}

export interface DevPersona {
  userId: string;
  displayName: string;
  roles: string[];
  groups: string[];
}

export interface GatewayInfo {
  service: string;
  apiVersion: string;
  ecmBackend: string;
  ecmReadOnly: boolean;
  supportsVersioning: boolean;
  stateBackend: string;
  rbacEnforced: boolean;
  oidcConfigured?: boolean;
  principal: {
    userId: string;
    displayName: string;
    authType: string;
    roles: string[];
    groups: string[];
    hasBearerToken: boolean;
    contentDownloadLimitPerMin?: number;
    contentDownloadProfile?: string;
  };
  devPersonas?: DevPersona[];
}

export interface UserFavorite {
  userId: string;
  nodeId: string;
  nodePath: string;
  label: string;
  collection: boolean;
  createdAt: string;
}

export interface UserSubscription {
  userId: string;
  nodeId: string;
  nodePath: string;
  eventTypes: string[];
  createdAt: string;
}

export interface SearchHit {
  id: string;
  path: string;
  parentPath: string;
  name: string;
  collection: boolean;
  contentType: string;
  contentLength: number;
  versionLabel: string;
  lastModifiedAt: string;
  matchedIn: string;
  customProperties: Record<string, string>;
}

export interface SearchResult {
  query: string;
  basePath: string;
  engine: string;
  durationMs: number;
  scannedNodes: number;
  totalHits: number;
  truncated: boolean;
  hits: SearchHit[];
}
