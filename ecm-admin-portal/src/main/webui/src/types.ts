export type CapabilityScope = 'NONE' | 'FOLDER_ONLY' | 'DOCUMENT_ONLY' | 'BOTH';
export type ViewDensity = 'compact' | 'groups' | 'expert';
export type TargetFilter = 'all' | 'folder' | 'document';

export interface DecodedFileNetBit {
  bit: number;
  hex: string;
  code: string;
  label: string;
  description: string;
  category: string;
}

export interface DecodedFileNetMask {
  rawMask: number;
  hex: string;
  hexFull: string;
  forFolder: boolean;
  matchedLevelLabel: string;
  matchedLevelCode: string;
  grantedCount: number;
  summaryBars: {
    view: 'full' | 'partial' | 'none' | 'na';
    content: 'full' | 'partial' | 'none' | 'na';
    edit: 'full' | 'partial' | 'none' | 'na';
    structure: 'full' | 'partial' | 'none' | 'na';
    admin: 'full' | 'partial' | 'none' | 'na';
  };
  grantedRights: DecodedFileNetBit[];
  missingKeyRights: DecodedFileNetBit[];
}

export interface CapabilityDef {
  id: string;
  label: string;
  description: string;
  layer?: 'FILENET_NATIVE' | 'GATEWAY_POLICY';
  layerLabel?: string;
  fileNetNative?: boolean;
  fileNetRightsSummary?: string;
  appliesToFolder: boolean;
  appliesToDocument: boolean;
  fileNetAccessMask: number;
  decodedMask?: DecodedFileNetMask;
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
  decodedFolderMask?: DecodedFileNetMask;
  decodedDocumentMask?: DecodedFileNetMask;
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
  inheritableDepth?: number | null;
  inheritableDepthLabel?: string;
}

export interface NativePermissionEntry {
  granteeName: string;
  granteeType: string;
  accessType: string;
  accessMask: number;
  decodedMask?: DecodedFileNetMask;
  permissionSource: string;
  sourceCategory: 'DIRECT' | 'INHERITED' | 'DEFAULT' | 'TEMPLATE' | 'MARKING' | string;
  sourceLabel: string;
  inheritableDepth: number;
  depthLabel: string;
}

export interface NativeAclSnapshot {
  backend: string;
  path: string;
  objectType: string;
  permissions: NativePermissionEntry[];
}

export interface NativeAclDrift {
  status: 'IN_SYNC' | 'DRIFT_DETECTED' | 'NATIVE_ONLY' | 'GATEWAY_ONLY' | string;
  directNativeCount: number;
  inheritedNativeCount: number;
  defaultNativeCount: number;
  missingInNative: string[];
  extraInNative: string[];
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
  nativeAcl?: NativeAclSnapshot;
  nativeAclError?: string;
  drift?: NativeAclDrift;
}

export interface EffectivePermissions {
  path: string;
  userId: string;
  aclConfiguredOnHierarchy: boolean;
  matchedRoleIds: string[];
  resolvedDirectoryGroups?: string[];
  effectiveGroups?: string[];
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

export interface DirectoryGroupRole {
  roleId: string;
  label: string;
  shortCode: string;
  symbol: string;
  color: string;
  contentDownloadRateLimitPerMin: number;
}

export interface DirectoryGroupAclPath {
  path: string;
  inSubtree?: boolean;
  roleId: string;
  roleLabel: string;
  roleSymbol: string;
  roleColor: string;
  explicitDeny: string[];
}

export interface DirectoryGroup {
  shortName: string;
  displayName: string;
  distinguishedName?: string | null;
  realm?: string | null;
  inDirectory: boolean;
  usedInSubtree?: boolean;
  status: 'ACTIVE' | 'UNMAPPED' | 'CONFIG_ONLY';
  sources: string[];
  rawNames: string[];
  boundRoles: DirectoryGroupRole[];
  aclPaths: DirectoryGroupAclPath[];
  effectiveDownloadLimitPerMin: number;
}

export interface DirectoryGroupsResponse {
  backend: string;
  stateBackend: string;
  directoryConnected: boolean;
  directoryRealm?: string | null;
  rootPath?: string;
  offset?: number;
  limit?: number;
  totalBeforePagination?: number;
  hasMore?: boolean;
  totalGroups: number;
  activeGroups: number;
  unmappedGroups: number;
  configOnlyGroups: number;
  subtreeUsedGroups?: number;
  groups: DirectoryGroup[];
}

export interface DirectoryUser {
  shortName: string;
  displayName: string;
  distinguishedName?: string | null;
  email?: string | null;
  realm?: string | null;
  inDirectory: boolean;
  sources: string[];
  aclPaths: Array<{ path: string; roleId: string; roleLabel: string }>;
}

export interface DirectoryUsersResponse {
  backend: string;
  stateBackend: string;
  directoryConnected: boolean;
  directoryRealm?: string | null;
  totalUsers: number;
  users: DirectoryUser[];
}

export interface DepartmentScope {
  scopeId: string;
  label: string;
  rootPath: string;
  groupPrefixes: string[];
  delegatedAdminGroups: string[];
  description: string;
  updatedAt?: string;
}

export interface DepartmentScopesResponse {
  stateBackend: string;
  totalScopes: number;
  scopes: DepartmentScope[];
}

export interface CopyAclResponse {
  ok: boolean;
  dryRun: boolean;
  sourcePath: string;
  targetPath: string;
  previousAssignmentCount: number;
  newAssignmentCount: number;
  acl: NodeAclResponse;
}

export interface ReplaceGroupResponse {
  ok: boolean;
  dryRun: boolean;
  rootPath: string;
  fromGroup: string;
  toGroup: string;
  affectedNodes: number;
  replacedEntries: number;
  nodes: Array<{ path: string; replacedCount: number }>;
}

export interface AclAuditResponse {
  rootPath: string;
  generatedAt: string;
  totalNodesWithCustomAcl: number;
  brokenInheritanceCount: number;
  totalLocalAssignments: number;
  nodes: Array<{
    path: string;
    inheritFromParent: boolean;
    localAssignments: AclAssignment[];
    updatedAt: string;
    updatedBy: string;
  }>;
}
