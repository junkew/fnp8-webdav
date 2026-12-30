import type {
  AclAssignment,
  AclAuditEntry,
  AclAuditResponse,
  AdminContext,
  CapabilityGroupDef,
  CopyAclResponse,
  DecodedFileNetBit,
  DepartmentScope,
  DepartmentScopesResponse,
  DirectoryGroupsResponse,
  DirectoryUsersResponse,
  EffectivePermissions,
  FolderPolicyResponse,
  GatewayInfo,
  LinkDocumentsResponse,
  NativeAclSnapshot,
  NodeAclResponse,
  ReplaceGroupResponse,
  RoleDefinition,
  SearchResult,
  SubtreeScanResponse,
  TreeNode,
  UserFavorite,
  UserSubscription,
  WebDavTokenResponse
} from './types';

class GatewayApiClient {
  private devUser = '';
  private bearerToken = '';

  setDevUser(user: string) {
    this.devUser = user;
  }

  setBearerToken(token: string) {
    this.bearerToken = token.trim();
  }

  private headers(extra?: Record<string, string>): HeadersInit {
    const h: Record<string, string> = {
      Accept: 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      ...extra
    };
    if (this.bearerToken) {
      h['Authorization'] = `Bearer ${this.bearerToken}`;
    } else if (this.devUser) {
      h['X-Wopi-Dev-User'] = this.devUser;
    }
    return h;
  }

  private async request<T>(url: string, init?: RequestInit): Promise<T> {
    const res = await fetch(url, {
      ...init,
      headers: this.headers(init?.headers as Record<string, string> | undefined)
    });
    const text = await res.text();
    let data: Record<string, unknown> = {};
    if (text) {
      try {
        data = JSON.parse(text) as Record<string, unknown>;
      } catch {
        if (!res.ok) {
          throw new Error(text.slice(0, 300) || `HTTP ${res.status}`);
        }
        throw new Error(`Onverwacht niet-JSON antwoord van server (HTTP ${res.status})`);
      }
    }
    if (!res.ok) {
      const errMsg = typeof data.error === 'string' && data.error.trim()
        ? data.error
        : `HTTP ${res.status}`;
      throw new Error(errMsg);
    }
    return data as T;
  }

  getInfo(): Promise<GatewayInfo> {
    return this.request('/api/v1/info');
  }

  getAdminContext(): Promise<AdminContext> {
    return this.request('/api/v1/admin/context');
  }

  getWebDavToken(): Promise<WebDavTokenResponse> {
    return this.request('/api/v1/auth/webdav-token');
  }

  revokeWebDavTokens(): Promise<{ ok: boolean; userId: string; revoked: number }> {
    return this.request('/api/v1/auth/webdav-token', { method: 'DELETE' });
  }

  getCapabilities(): Promise<{
    totalCapabilities: number;
    fileNetNativeCount?: number;
    gatewayPolicyCount?: number;
    fileNetBits?: DecodedFileNetBit[];
    groups: CapabilityGroupDef[];
  }> {
    return this.request('/api/v1/capabilities');
  }

  getDirectoryGroups(opts?: {
    q?: string;
    rootPath?: string;
    prefixes?: string[];
    status?: string;
    onlySubtreeUsed?: boolean;
    offset?: number;
    limit?: number;
  }): Promise<DirectoryGroupsResponse> {
    const qs = new URLSearchParams();
    if (opts?.q?.trim()) qs.set('q', opts.q.trim());
    if (opts?.rootPath && opts.rootPath !== '/') qs.set('rootPath', opts.rootPath);
    if (opts?.prefixes && opts.prefixes.length > 0) qs.set('prefix', opts.prefixes.join(','));
    if (opts?.status && opts.status !== 'ALL') qs.set('status', opts.status);
    if (opts?.onlySubtreeUsed) qs.set('onlySubtreeUsed', 'true');
    if (typeof opts?.offset === 'number' && opts.offset > 0) qs.set('offset', String(opts.offset));
    qs.set('limit', String(opts?.limit ?? 50));
    return this.request(`/api/v1/directory/groups?${qs.toString()}`);
  }

  getDirectoryUsers(q = '', limit = 25): Promise<DirectoryUsersResponse> {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (q.trim()) qs.set('q', q.trim());
    return this.request(`/api/v1/directory/users?${qs.toString()}`);
  }

  resolveDirectoryUserGroups(user: string): Promise<{
    user: string;
    directoryConnected: boolean;
    totalGroups: number;
    groups: string[];
  }> {
    return this.request(`/api/v1/directory/users/groups?user=${encodeURIComponent(user)}`);
  }

  getScopes(): Promise<DepartmentScopesResponse> {
    return this.request('/api/v1/scopes');
  }

  saveScope(scope: DepartmentScope): Promise<{ ok: boolean; scope: DepartmentScope }> {
    return this.request(`/api/v1/scopes/${encodeURIComponent(scope.scopeId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(scope)
    });
  }

  deleteScope(scopeId: string): Promise<{ ok: boolean; scopeId: string }> {
    return this.request(`/api/v1/scopes/${encodeURIComponent(scopeId)}`, { method: 'DELETE' });
  }

  copyAcl(body: {
    sourcePath: string;
    targetPath: string;
    copyInheritance: boolean;
    merge: boolean;
    dryRun: boolean;
    syncNative: boolean;
  }): Promise<CopyAclResponse> {
    return this.request('/api/v1/acl/copy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
  }

  replaceGroupInSubtree(body: {
    rootPath: string;
    fromGroup: string;
    toGroup: string;
    dryRun: boolean;
    syncNative: boolean;
  }): Promise<ReplaceGroupResponse> {
    return this.request('/api/v1/acl/replace-group', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
  }

  getAclAudit(rootPath: string): Promise<AclAuditResponse> {
    return this.request(`/api/v1/acl/audit?rootPath=${encodeURIComponent(rootPath)}&format=json`);
  }

  getAclAuditCsvUrl(rootPath: string): string {
    return `/api/v1/acl/audit?rootPath=${encodeURIComponent(rootPath)}&format=csv`;
  }

  getRoles(): Promise<{ stateBackend: string; roles: RoleDefinition[] }> {
    return this.request('/api/v1/roles');
  }

  saveRole(role: RoleDefinition): Promise<{ ok: boolean; role: RoleDefinition }> {
    return this.request(`/api/v1/roles/${encodeURIComponent(role.roleId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(role)
    });
  }

  deleteRole(roleId: string): Promise<{ ok: boolean }> {
    return this.request(`/api/v1/roles/${encodeURIComponent(roleId)}`, { method: 'DELETE' });
  }

  resetRoles(): Promise<{ ok: boolean; roles: RoleDefinition[] }> {
    return this.request('/api/v1/roles/reset', { method: 'POST' });
  }

  getTree(path = '/', maxDepth = 5): Promise<TreeNode> {
    return this.request(`/api/v1/nodes/tree?path=${encodeURIComponent(path)}&maxDepth=${maxDepth}`);
  }

  search(q: string, path = '/', type = 'all', limit = 50): Promise<SearchResult> {
    return this.request(
      `/api/v1/search?q=${encodeURIComponent(q)}&path=${encodeURIComponent(path)}&type=${encodeURIComponent(type)}&limit=${limit}`
    );
  }

  createFolder(parentPath: string, name: string): Promise<{ ok: boolean }> {
    return this.request('/api/v1/nodes/folder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentPath, name })
    });
  }

  getAcl(path: string, includeNative = true): Promise<NodeAclResponse> {
    return this.request(
      `/api/v1/acl?path=${encodeURIComponent(path)}${includeNative ? '&includeNative=true' : ''}`
    );
  }

  saveAcl(
    path: string,
    inheritFromParent: boolean,
    localAssignments: AclAssignment[],
    syncNative = false
  ): Promise<{ ok: boolean; nativeSync?: unknown }> {
    return this.request(`/api/v1/acl?path=${encodeURIComponent(path)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, inheritFromParent, localAssignments, syncNative })
    });
  }

  saveDirectNativeAcl(payload: {
    path: string;
    inheritParentPermissions: boolean;
    directPermissions: Array<{
      granteeName: string;
      granteeType?: string;
      accessType: 'ALLOW' | 'DENY' | string;
      accessMask: number;
      inheritableDepth: number;
    }>;
    reason?: string;
  }): Promise<{ ok: boolean; path: string; action: string; nativeAcl: NativeAclSnapshot }> {
    return this.request(`/api/v1/acl/native?path=${encodeURIComponent(payload.path)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  linkDocumentsToSecurityFolder(payload: {
    path: string;
    recursive: boolean;
    dryRun: boolean;
    reason?: string;
  }): Promise<LinkDocumentsResponse> {
    return this.request('/api/v1/acl/link-documents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  scanSubtreeNativeAcls(rootPath: string, maxFolders = 500): Promise<SubtreeScanResponse> {
    return this.request('/api/v1/acl/scan-subtree', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rootPath, maxFolders })
    });
  }

  getAclAuditLog(opts?: {
    pathPrefix?: string;
    actor?: string;
    limit?: number;
  }): Promise<{ total: number; entries: AclAuditEntry[] }> {
    const qs = new URLSearchParams();
    if (opts?.pathPrefix?.trim()) qs.set('pathPrefix', opts.pathPrefix.trim());
    if (opts?.actor?.trim()) qs.set('actor', opts.actor.trim());
    qs.set('limit', String(opts?.limit ?? 100));
    return this.request(`/api/v1/acl/audit-log?${qs.toString()}`);
  }

  getFolderPolicy(path: string): Promise<FolderPolicyResponse> {
    return this.request(`/api/v1/nodes/policy?path=${encodeURIComponent(path)}`);
  }

  saveFolderPolicy(payload: {
    path: string;
    allowFiles: boolean;
    allowSubfolders: boolean;
    allowedExtensionsCsv: string;
    blockDownload: boolean;
    maxFileSizeMb: number;
    reason: string;
    auditReason?: string;
  }): Promise<{ ok: boolean; path: string; policy: FolderPolicyResponse }> {
    return this.request(`/api/v1/nodes/policy?path=${encodeURIComponent(payload.path)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  simulateAcl(payload: {
    path: string;
    userId: string;
    roles: string[];
    groups: string[];
    resolveDirectoryGroups?: boolean;
  }): Promise<EffectivePermissions> {
    return this.request('/api/v1/acl/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
  }

  getFavorites(): Promise<{ favorites: UserFavorite[]; stateBackend: string }> {
    return this.request('/api/v1/favorites');
  }

  addFavorite(path: string, label?: string): Promise<{ ok: boolean }> {
    return this.request('/api/v1/favorites', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, label })
    });
  }

  removeFavorite(path: string): Promise<{ ok: boolean }> {
    return this.request(`/api/v1/favorites?path=${encodeURIComponent(path)}`, { method: 'DELETE' });
  }

  getSubscriptions(): Promise<{ subscriptions: UserSubscription[]; stateBackend: string }> {
    return this.request('/api/v1/subscriptions');
  }

  addSubscription(path: string, eventTypes?: string[]): Promise<{ ok: boolean }> {
    return this.request('/api/v1/subscriptions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, eventTypes })
    });
  }

  removeSubscription(path: string): Promise<{ ok: boolean }> {
    return this.request(`/api/v1/subscriptions?path=${encodeURIComponent(path)}`, { method: 'DELETE' });
  }
}

export const api = new GatewayApiClient();
