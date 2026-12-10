/**
 * Files: what a person sees and may do, assembled from the standard blocks. The tree keeps folders, ids, etags
 * and sizes; the object store keeps bytes; uploads joins chunks; leases holds locks; grants decides sharing;
 * devices signs apps in; retention plans what the trash and old versions give up. What is particular to Files is
 * here: each person's view of their own files plus what is shared with them, the permission letters clients read,
 * quota, the trash, and versions.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import {
  DEFAULT_AGREEMENT_TEXT,
  DEFAULT_AGREEMENT_TITLE,
  appendAuditEntry,
  estimateGcpCost,
  evaluateSoc2Controls,
  hashAgreementText,
  sortedAuditEntries,
  verifyAuditChain,
  type AgreementAcceptance,
  type AuditEntry,
  type AuditVerifyResult,
  type CompartmentRule,
  type ComplianceControl,
  type CompliancePolicy,
  type GcpCostEstimate,
} from '../blocks/audit/index.ts';
import { Devices, NotSignedIn } from '../blocks/devices/index.ts';
import { ALL, CREATE, DELETE, FILE_MAX, Grants, READ, SHARE, UPDATE, checkPassword, reaches, type Grant } from '../blocks/grants/index.ts';
import { Leases, memoryLeases } from '../blocks/leases/index.ts';
import type { ObjectStore } from '../blocks/objects/index.ts';
import { PasswordHasher } from '../blocks/password-hash/index.ts';
import { evaluatePreconditions } from '../blocks/http-cache/index.ts';
import { evaluate, type Policy as PasswordPolicy } from '../blocks/password-policy/index.ts';
import { sweep as plan, type Item, type Policy } from '../blocks/retention/index.ts';
import { Sessions } from '../blocks/sessions/index.ts';
import { Exists, MissingParent, NotFound, Tree, steps, type Node } from '../blocks/tree/index.ts';
import { checkName as safeName } from '../blocks/uploadsafe/index.ts';
import { NEXTCLOUD_RULES, Uploads } from '../blocks/uploads/index.ts';
import type { ActivityEvent, Person, State, Trashed, Version, WebhookConfig } from './state.ts';

export class Denied extends Error {
  readonly status: number;
  constructor(why: string, status = 403) {
    super(why);
    this.status = status;
  }
}

export class Insufficient extends Error {
  constructor(needed: number, free: number) {
    super(`needs ${needed} bytes, ${free} free`);
  }
}

export class PreconditionFailed extends Error {
  constructor(why: string) {
    super(why);
  }
}

/** A copy or move onto something that exists, with Overwrite: F. */
export class OverwriteOff extends PreconditionFailed {
  constructor(to: string) {
    super(`${to} exists and overwrite is off`);
  }
}

/** Where a path a person sees lands: whose tree, the path within it, and what the person may do there. */
export interface Where {
  readonly owner: string;
  readonly path: string;
  readonly perms: number;
  /** Set when the path runs through something shared with them. */
  readonly via?: { readonly grant: Grant; readonly at: string };
}

export interface Options {
  readonly now?: () => number;
  readonly trashDays?: number;
  /** How many old copies a file keeps, and for how long. */
  readonly versions?: { readonly max: number; readonly days: number };
  readonly defaultQuota?: number | null;
  /** The largest chunk a client may send; Cloud Run's HTTP/1 limit is 32 MiB, so it runs with 30. */
  readonly maxChunk?: number;
  /** How people's login passwords are hashed; by default scrypt at N=2^14, r=8, p=1. */
  readonly passwords?: PasswordHasher;
  /** Whether folder-as-ZIP downloads are allowed (default true). */
  readonly zipDownloads?: boolean;
  /** Maximum total uncompressed bytes allowed in a single folder ZIP download (default 256 MiB). */
  readonly maxZipBytes?: number;
  /** Require a password on all newly created or updated public link shares. */
  readonly enforceLinkPassword?: boolean;
  /** Maximum expiry days allowed on public link shares (null = unlimited). */
  readonly maxLinkExpiryDays?: number | null;
  /** Optional default Flow webhook URL and HMAC secret. */
  readonly webhookUrl?: string;
  readonly webhookSecret?: string;
  /** Optional public demo credentials shown on /login when FILES_DEMO=1. */
  readonly demoLogin?: { readonly user: string; readonly password: string };
  /** Enable write-only hash-chained append-only audit ledger (default true; toggleable by admin). */
  readonly auditEnabled?: boolean;
  /** Require users to accept the User Agreement before workspace access (default false; toggleable by admin). */
  readonly agreementRequired?: boolean;
  readonly agreementTitle?: string;
  readonly agreementText?: string;
}

/**
 * Login passwords are scrypt at N=2^14, r=8, p=1 unless configured otherwise: the cost they were kept at before the
 * password-hash block, so signing in takes what it took. Raising it later needs no flag day: each stored hash is
 * replaced with one at the new cost the next time its person signs in.
 */
export const LOGIN_PASSWORDS = { algorithm: 'scrypt', scrypt: { ln: 14, r: 8, p: 1 } } as const;

/**
 * What a login password must be, by the password-policy block: at least 10 characters (Files' rule before the block),
 * at most 256, and plain text. Strength scoring and the breach check are off: Files has no breach service to ask, and
 * passwords it accepted before stay acceptable.
 */
export const LOGIN_PASSWORD_POLICY: PasswordPolicy = { minLength: 10, maxLength: 256, minScore: 0, blockContext: false, blockBreached: false, historySize: 0 };

/** A password kept by the grants block's link-password hash, the form people's passwords had before. */
const EARLIER = /^scrypt\$/;

const DAY = 86_400_000;
const FAVORITE = '{http://owncloud.org/ns}favorite';

export class Files {
  readonly state: State;
  readonly objects: ObjectStore;
  readonly tree: Tree;
  readonly uploads: Uploads;
  readonly leases: Leases;
  readonly grants: Grants;
  readonly devices: Devices;
  readonly passwords: PasswordHasher;
  /** Browser sessions of the web interface: ended after 30 minutes unused or 12 hours in all, and by a new password. */
  readonly sessions: Sessions;
  readonly now: () => number;
  private readonly o: Options;
  /** Bytes each person's old versions and trash take, kept up to date by every change to either. */
  private keptTotals: Map<string, number>;
  private changeSeq = 0;
  private activitySeq = 0;
  private changeLog: { readonly seq: number; readonly at: number; readonly owner: string; readonly nodeId: number; readonly path: string; readonly kind: string; readonly etag?: string }[] = [];
  private deliveries: { readonly id: string; readonly webhookId: string; readonly event: string; readonly status: number; readonly at: number; readonly error?: string }[] = [];
  private fileDrops = new Set<number>();

  isFileDrop(grantId: number): boolean {
    return this.fileDrops.has(grantId);
  }

  setFileDrop(grantId: number, on: boolean): void {
    if (on) this.fileDrops.add(grantId);
    else this.fileDrops.delete(grantId);
  }

  private async readBlob(blob: string): Promise<Buffer> {
    const raw = await this.objects.get(blob);
    if (raw instanceof Uint8Array) return Buffer.from(raw);
    const chunks: Uint8Array[] = [];
    for await (const c of raw) chunks.push(c);
    return Buffer.concat(chunks);
  }

  constructor(state: State, objects: ObjectStore, o: Options = {}) {
    this.state = state;
    this.objects = objects;
    this.o = o;
    this.now = o.now ?? Date.now;
    this.tree = new Tree(state.nodes, { now: () => Math.floor(this.now() / 1000) });
    this.uploads = new Uploads(objects, state.sessions, { now: this.now, free: (u) => this.room(u), rules: { ...NEXTCLOUD_RULES, maxBytes: o.maxChunk ?? NEXTCLOUD_RULES.maxBytes } });
    this.leases = new Leases(memoryLeases(), { now: this.now });
    const grants = new Grants(state.grants, { now: this.now, passwordPolicy: LOGIN_PASSWORD_POLICY });
    const revoke = grants.revoke.bind(grants);
    const leave = grants.leave.bind(grants);
    const update = grants.update.bind(grants);
    grants.revoke = async (id, by) => { await revoke(id, by); await this.pruneDeadLinks(); };
    grants.leave = async (id, person, groups) => { await leave(id, person, groups); await this.pruneDeadLinks(); };
    grants.update = async (id, by, giverHas, change) => { const out = await update(id, by, giverHas, change); await this.pruneDeadLinks(); return out; };
    this.grants = grants;
    this.devices = new Devices(state.devices, { now: this.now });
    this.passwords = o.passwords ?? new PasswordHasher(LOGIN_PASSWORDS);
    this.sessions = new Sessions({ now: this.now });
    this.keptTotals = this.recountKept();
  }

  get maxChunk(): number {
    return this.o.maxChunk ?? NEXTCLOUD_RULES.maxBytes;
  }

  get enforceLinkPassword(): boolean {
    return this.o.enforceLinkPassword ?? false;
  }

  get maxLinkExpiryDays(): number | null {
    return this.o.maxLinkExpiryDays ?? null;
  }

  get demoLogin(): { readonly user: string; readonly password: string } | undefined {
    return this.o.demoLogin;
  }

  get instance(): string {
    return this.state.doc.instance;
  }

  // ---------------------------------------------------------------- people

  person(id: string): Person | undefined {
    const p = this.state.doc.people[id];
    return p && !p.disabled ? p : undefined;
  }

  people(): Person[] {
    return Object.values(this.state.doc.people).sort((a, b) => a.id.localeCompare(b.id));
  }

  async addPerson(id: string, password: string, o: { display?: string; quota?: number | null; admin?: boolean; groups?: string[]; email?: string } = {}): Promise<Person> {
    if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(id)) throw new Denied('a login name is 1 to 64 letters, digits, dots, dashes, underscores or @', 400);
    if (this.state.doc.people[id]) throw new Exists(id);
    this.checkPassword(password);
    const p: Person = { id, display: o.display ?? id, passwordHash: await this.passwords.hash(password), quota: o.quota === undefined ? (this.o.defaultQuota ?? null) : o.quota, admin: !!o.admin, groups: o.groups ?? [], ...(o.email ? { email: o.email } : {}), created: this.now() };
    this.state.doc.people[id] = p;
    this.state.mark('people', id);
    await this.tree.root(id);
    return p;
  }

  /** Changes a person's details. Disabling goes through setEnabled, which also ends their sessions and app passwords. */
  updatePerson(id: string, change: Partial<Pick<Person, 'display' | 'quota' | 'admin' | 'groups' | 'groupAdmins' | 'email' | 'disabled'>>): Person {
    const p = this.state.doc.people[id];
    if (!p) throw new NotFound(id);
    const { disabled, ...rest } = change;
    const next: Person = { ...p, ...rest };
    this.state.doc.people[id] = next;
    this.state.mark('people', id);
    if (disabled === undefined || !!p.disabled === disabled) return next;
    // The account record changes now; the app passwords end as soon as setEnabled has revoked them. Callers that
    // can wait call setEnabled itself.
    void this.setEnabled(id, !disabled).catch(() => undefined);
    return this.state.doc.people[id]!;
  }

  /**
   * Renames a user's login name cleanly without breaking file IDs, shares, versions, or device tokens.
   */
  renameLogin(oldId: string, newId: string): Person {
    if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(newId)) throw new Denied('a login name is 1 to 64 letters, digits, dots, dashes, underscores or @', 400);
    const p = this.state.doc.people[oldId];
    if (!p) throw new NotFound(oldId);
    if (oldId === newId) return p;
    if (this.state.doc.people[newId]) throw new Exists(newId);
    const renamed: Person = { ...p, id: newId, ...(p.display === oldId ? { display: newId } : {}) };
    delete this.state.doc.people[oldId];
    this.state.doc.people[newId] = renamed;
    this.state.mark('people', oldId);
    this.state.mark('people', newId);
    for (const [k, n] of Object.entries(this.state.doc.nodes)) {
      if (n.owner === oldId) {
        this.state.doc.nodes[k] = { ...n, owner: newId };
        this.state.mark('nodes', k);
      }
    }
    for (const [k, g] of Object.entries(this.state.doc.grants)) {
      if (g.by === oldId || g.to === oldId) {
        this.state.doc.grants[k] = { ...g, ...(g.by === oldId ? { by: newId } : {}), ...(g.to === oldId ? { to: newId } : {}) };
        this.state.mark('grants', k);
      }
    }
    for (const [k, d] of Object.entries(this.state.doc.devices)) {
      if (d.user === oldId) {
        this.state.doc.devices[k] = { ...d, user: newId };
        this.state.mark('devices', k);
      }
    }
    for (const [k, t] of Object.entries(this.state.doc.trash)) {
      if (t.owner === oldId) {
        delete this.state.doc.trash[k];
        const nk = `${newId}\u0000${t.id}`;
        this.state.doc.trash[nk] = { ...t, owner: newId, nodes: t.nodes.map((n) => ({ ...n, owner: newId })) };
        this.state.mark('trash', k);
        this.state.mark('trash', nk);
      }
    }
    this.state.reindex();
    this.keptTotals = this.recountKept();
    this.sessions.endAll(oldId);
    return renamed;
  }

  deviceScope(deviceId: number): { readonly readOnly?: boolean; readonly prefix?: string } | undefined {
    return (this.state.doc.deviceScopes ?? {})[String(deviceId)];
  }

  setDeviceScope(deviceId: number, scope: { readonly readOnly?: boolean; readonly prefix?: string }): void {
    const map = (this.state.doc.deviceScopes ??= {});
    map[String(deviceId)] = scope;
    this.state.mark('deviceScopes', String(deviceId));
  }

  /**
   * Binary delta-sync patch: splices `patch` bytes into an existing file starting at `offset`,
   * preserving unchanged bytes and keeping the previous copy as a version.
   */
  async patchFile(user: string, path: string, offset: number, patch: Uint8Array, o: { ifMatch?: string | null; tokens?: readonly string[] } = {}): Promise<{ node: Node }> {
    if (!Number.isInteger(offset) || offset < 0) throw new Denied('offset must be a non-negative integer', 400);
    const { w, node } = await this.resolve(user, path);
    if (!node) throw new NotFound(path);
    if (node.kind !== 'file') throw new Exists(path);
    this.need(w, UPDATE, 'change this file');
    await this.checkLock(w, user, o.tokens ?? []);
    let cur: Uint8Array = new Uint8Array(0);
    if (node.size > 0 && node.blob) {
      const raw = await this.objects.get(node.blob);
      if (raw instanceof Uint8Array) cur = new Uint8Array(raw);
      else {
        const parts: Uint8Array[] = [];
        for await (const c of raw) parts.push(c);
        const len = parts.reduce((n, b) => n + b.length, 0);
        cur = new Uint8Array(len);
        let p = 0;
        for (const b of parts) { cur.set(b, p); p += b.length; }
      }
    }
    const nextLen = Math.max(cur.length, offset + patch.length);
    const next = new Uint8Array(nextLen);
    next.set(cur, 0);
    next.set(patch, offset);
    const blob = await this.objects.put((async function* () { yield next; })());
    const { node: updated } = await this.commitFile(user, path, blob, { ...(o.ifMatch !== undefined ? { ifMatch: o.ifMatch } : {}), ...(o.tokens ? { tokens: o.tokens } : {}) });
    return { node: updated };
  }

  /**
   * Sets a new password. Every web session ends (they signed in with the old one); app passwords stay, as in
   * Nextcloud, since each is its own key to one device and can be revoked or wiped on its own.
   */
  async setPassword(id: string, password: string): Promise<void> {
    const p = this.state.doc.people[id];
    if (!p) throw new NotFound(id);
    this.checkPassword(password);
    const hash = await this.passwords.hash(password);
    const now = this.state.doc.people[id]!;
    this.state.doc.people[id] = { ...now, passwordHash: hash };
    this.state.mark('people', id);
    this.sessions.endAll(id);
  }

  /**
   * Disables or enables an account. Disabling ends every web session and every app password, so enabling again
   * brings none of them back; a device marked for wipe keeps its record, so it can still be told to wipe.
   */
  async setEnabled(id: string, enabled: boolean): Promise<Person> {
    const p = this.state.doc.people[id];
    if (!p) throw new NotFound(id);
    if (enabled) {
      const { disabled: _, ...rest } = p;
      this.state.doc.people[id] = rest;
    } else {
      this.state.doc.people[id] = { ...p, disabled: true };
      this.sessions.endAll(id);
      for (const d of await this.devices.list(id)) if (!d.wipe) await this.devices.revoke(id, d.id);
    }
    this.state.mark('people', id);
    return this.state.doc.people[id]!;
  }

  /** Marks one of a person's devices to wipe itself: its app password stops working, and it is told so when it asks. */
  async wipeDevice(user: string, device: number): Promise<boolean> {
    const d = (await this.devices.list(user)).find((x) => x.id === device);
    if (!d) return false;
    await this.devices.markWipe(user, device);
    return true;
  }

  /** Marks every device of a person for wipe, as an admin does when a person leaves or loses their devices. */
  async wipeAll(user: string): Promise<number> {
    const ds = await this.devices.list(user);
    for (const d of ds) await this.devices.markWipe(user, d.id);
    return ds.length;
  }

  /**
   * Removes a person and everything they own: their files and every old version of them, their trash, their
   * unfinished uploads, their grants and their devices.
   */
  async removePerson(id: string): Promise<void> {
    const p = this.state.doc.people[id];
    if (!p) throw new NotFound(id);
    const root = await this.tree.root(id);
    const all = [root, ...(await this.tree.descendants(root))];
    await this.state.nodes.commit([], all.map((n) => n.id));
    await this.dropVersionsOf(all, id);
    for (const n of all) if (n.blob) await this.deleteBlobIfUnused(n.blob);
    for (const g of await this.grants.live((g) => g.by === id || g.to === id)) await this.state.grants.delete(g.id);
    for (const d of await this.devices.list(id)) await this.devices.revoke(id, d.id);
    for (const t of Object.values(this.state.doc.trash).filter((t) => t.owner === id)) await this.purgeTrash(t);
    for (const u of await this.uploads.of(id)) await this.uploads.abort(id, u.id);
    delete this.state.doc.people[id];
    this.state.mark('people', id);
    this.sessions.endAll(id);
    this.keptTotals.delete(id);
  }

  // ---------------------------------------------------------------- favourites

  /**
   * Whether a person marked a node as a favourite. Favourites are each person's own, as in Nextcloud, so marking
   * something shared with you never changes what its owner or anyone else sees. A favourite an owner set before
   * favourites were per person (kept on the node) still counts for the owner.
   */
  isFavorite(user: string, node: Node): boolean {
    if (this.state.doc.people[user]?.favorites?.includes(node.id)) return true;
    return node.owner === user && node.props?.[FAVORITE] === '1';
  }

  /** Marks or unmarks a favourite for one person; it needs only that they can see the node. */
  async setFavorite(user: string, node: Node, on: boolean): Promise<void> {
    const p = this.state.doc.people[user];
    if (!p) throw new NotFound(user);
    const rest = (p.favorites ?? []).filter((id) => id !== node.id);
    this.state.doc.people[user] = { ...p, favorites: on ? [...rest, node.id] : rest };
    this.state.mark('people', user);
    // The owner's favourite from the time it was kept on the node moves to their own list.
    if (node.owner === user && node.props?.[FAVORITE] !== undefined) await this.tree.setProps(node.owner, await this.tree.pathOf(node), {}, [FAVORITE]);
  }

  /**
   * A login name and either the person's password or one of their app passwords. The login password goes through the
   * password-hash block every time: a login that does not exist, or a disabled one, is checked against nothing at the
   * same cost, so how long a refusal takes does not tell which accounts exist. A hash in the earlier form is checked
   * as it was made and replaced on that sign-in; a hash below the configured cost is replaced the same way.
   */
  async signIn(user: string, password: string): Promise<{ person: Person; device?: number }> {
    const p = this.person(user);
    if (p) {
      const d = await this.devices.verify(user, password).catch(() => undefined);
      if (d) return { person: p, device: d.id };
    }
    let rehash: string | undefined;
    if (p && EARLIER.test(p.passwordHash)) {
      if (!(await checkPassword(password, p.passwordHash))) throw new NotSignedIn();
      rehash = await this.passwords.hash(password);
    } else {
      const v = await this.passwords.verify(password, p?.passwordHash);
      if (!v.ok || !p) throw new NotSignedIn();
      rehash = v.rehash;
    }
    if (rehash) {
      this.state.doc.people[user] = { ...this.state.doc.people[user]!, passwordHash: rehash };
      this.state.mark('people', user);
    }
    return { person: this.state.doc.people[user]! };
  }

  // ---------------------------------------------------------------- space

  /** Bytes a person's files, old versions and trash take: all of it counts against their quota. */
  async used(user: string): Promise<number> {
    return (await this.tree.root(user)).size + (this.keptTotals.get(user) ?? 0);
  }

  /**
   * What each person's old versions and trash take, counted from scratch: whose a version is follows its file,
   * wherever the file is now, in a tree or in a trash. The running totals start from this and must always equal it.
   */
  private recountKept(): Map<string, number> {
    const out = new Map<string, number>();
    const add = (u: string | undefined, n: number) => {
      if (u !== undefined) out.set(u, (out.get(u) ?? 0) + n);
    };
    const trashed = new Map<number, string>();
    for (const t of Object.values(this.state.doc.trash)) {
      add(t.owner, t.nodes[0]!.size);
      for (const n of t.nodes) trashed.set(n.id, t.owner);
    }
    for (const [file, vs] of Object.entries(this.state.doc.versions)) {
      const owner = this.state.doc.nodes[file]?.owner ?? trashed.get(Number(file));
      for (const v of vs) add(owner, v.size);
    }
    return out;
  }

  /** The running total of a person's old versions and trash beside a recount, for checks and tests. */
  usageCheck(user: string): { running: number; recount: number } {
    return { running: this.keptTotals.get(user) ?? 0, recount: this.recountKept().get(user) ?? 0 };
  }

  private adjustKept(user: string | undefined, delta: number): void {
    if (user === undefined || !delta) return;
    this.keptTotals.set(user, (this.keptTotals.get(user) ?? 0) + delta);
  }

  /** Whose a file's versions are: the owner of the file, in a tree or in a trash. */
  private versionOwner(file: string): string | undefined {
    const n = this.state.doc.nodes[file];
    if (n) return n.owner;
    const id = Number(file);
    return Object.values(this.state.doc.trash).find((t) => t.nodes.some((x) => x.id === id))?.owner;
  }

  /** Gives up every version of these nodes, as when they are removed for good or replaced. */
  private async dropVersionsOf(nodes: readonly Node[], owner: string | undefined): Promise<void> {
    for (const n of nodes) {
      const list = this.state.doc.versions[String(n.id)];
      if (!list) continue;
      delete this.state.doc.versions[String(n.id)];
      this.state.mark('versions', String(n.id));
      this.adjustKept(owner, -list.reduce((a, v) => a + v.size, 0));
      for (const v of list) await this.deleteBlobIfUnused(v.blob);
    }
  }

  /** Bytes the versions of these nodes take. */
  private versionBytes(nodes: readonly Node[]): number {
    return nodes.reduce((a, n) => a + (this.state.doc.versions[String(n.id)] ?? []).reduce((b, v) => b + v.size, 0), 0);
  }

  /** The old versions and trashed items a person keeps, oldest first, with what each takes. */
  private async kept(user: string): Promise<{ bytes: number; items: { at: number; size: number; drop: () => Promise<void> }[] }> {
    const items: { at: number; size: number; drop: () => Promise<void> }[] = [];
    const trash = this.trashOf(user);
    const trashedIds = new Set(trash.flatMap((t) => t.nodes.map((n) => n.id)));
    for (const [file, vs] of Object.entries(this.state.doc.versions)) {
      const id = Number(file);
      const owner = (await this.tree.get(id))?.owner ?? (trashedIds.has(id) ? user : undefined);
      if (owner !== user) continue;
      for (const v of vs) items.push({ at: v.closedAt, size: v.size, drop: () => this.dropVersion(file, v) });
    }
    for (const t of trash) items.push({ at: t.deletedAt, size: t.nodes[0]!.size, drop: () => this.purgeTrash(t) });
    items.sort((a, b) => a.at - b.at);
    return { bytes: items.reduce((a, x) => a + x.size, 0), items };
  }

  private async dropVersion(file: string, v: Version): Promise<void> {
    const list = this.state.doc.versions[file] ?? [];
    if (!list.includes(v)) return;
    this.state.doc.versions[file] = list.filter((x) => x !== v);
    this.state.mark('versions', file);
    this.adjustKept(this.versionOwner(file), -v.size);
    await this.deleteBlobIfUnused(v.blob);
  }

  /** Bytes left; undefined when the person has no limit. */
  async free(user: string): Promise<number | undefined> {
    const q = this.person(user)?.quota;
    if (q === null || q === undefined) return undefined;
    return Math.max(0, q - (await this.used(user)));
  }

  /** Bytes that could be made free by giving up old versions and the trash; undefined when there is no limit. */
  async room(user: string): Promise<number | undefined> {
    const q = this.person(user)?.quota;
    if (q === null || q === undefined) return undefined;
    return Math.max(0, q - (await this.tree.root(user)).size);
  }

  /** Gives up the oldest versions and trash, oldest first, until `need` bytes are free; returns what is free then. */
  async makeRoom(user: string, need: number): Promise<number | undefined> {
    let free = await this.free(user);
    if (free === undefined || free >= need) return free;
    for (const x of (await this.kept(user)).items) {
      await x.drop();
      free += x.size;
      if (free >= need) break;
    }
    return free;
  }

  // ---------------------------------------------------------------- what a person sees

  /** Grants that reach this person, each mounted at their root under the shared item's name. */
  async mounts(user: string): Promise<{ name: string; grant: Grant; node: Node }[]> {
    const p = this.person(user);
    if (!p) return [];
    const own = await this.tree.root(user);
    const taken = new Set((await this.tree.list(own)).map((n) => n.name));
    const out: { name: string; grant: Grant; node: Node }[] = [];
    const seen = new Set<number>();
    for (const g of await this.grants.live((g) => g.by !== user && reaches(g, user, p.groups))) {
      if (seen.has(g.resource)) continue;
      const node = await this.tree.get(g.resource);
      if (!node || !this.person(node.owner) || node.owner === user) continue;
      // A reshare whose giver has lost everything there gives nothing, and is not shown.
      if (!(await this.permsOn(user, node))) continue;
      seen.add(g.resource);
      let name = node.name;
      for (let i = 2; taken.has(name); i++) name = node.kind === 'file' && node.name.includes('.') ? node.name.replace(/(\.[^.]*)$/, ` (${i})$1`) : `${node.name} (${i})`;
      taken.add(name);
      out.push({ name, grant: g, node });
    }
    return out;
  }

  async where(user: string, path: string): Promise<Where> {
    const s = steps(path);
    if (!s.length || (await this.tree.resolve(user, s[0]!))) return { owner: user, path: `/${s.join('/')}`, perms: ALL };
    const m = (await this.mounts(user)).find((x) => x.name === s[0]);
    if (!m) return { owner: user, path: `/${s.join('/')}`, perms: ALL };
    const base = await this.tree.pathOf(m.node);
    const rest = s.slice(1);
    const owner = m.node.owner;
    const inner = rest.length ? await this.tree.resolve(owner, `${base}/${rest.join('/')}`) : m.node;
    const bits = await this.permsOn(user, inner ?? m.node);
    return { owner, path: rest.length ? `${base}/${rest.join('/')}` : base, perms: inner?.kind === 'file' ? bits & ~CREATE : bits, via: { grant: m.grant, at: `/${s[0]}` } };
  }

  async resolve(user: string, path: string): Promise<{ w: Where; node: Node | undefined }> {
    const w = await this.where(user, path);
    return { w, node: await this.tree.resolve(w.owner, w.path) };
  }

  /** A person's root etag also changes when anything shared with them changes, without writing to their tree. */
  async rootEtag(user: string): Promise<string> {
    const own = await this.tree.root(user);
    const ms = await this.mounts(user);
    if (!ms.length) return own.etag;
    return createHash('sha1')
      .update([own.etag, ...ms.map((m) => `${m.name}:${m.node.etag}`)].join('|'))
      .digest('hex')
      .slice(0, 16);
  }

  /** The children a person sees in a folder: their own, plus mounts at their root. */
  async children(user: string, path: string): Promise<{ name: string; node: Node; w: Where }[]> {
    const { w, node } = await this.resolve(user, path);
    if (!node || node.kind !== 'folder') return [];
    const base = path.replace(/\/+$/, '');
    const own = (await this.tree.list(node)).map((n) => ({ name: n.name, node: n, w: { ...w, path: `${w.path === '/' ? '' : w.path}/${n.name}`, perms: n.kind === 'file' ? w.perms & ~CREATE : w.perms } }));
    if (steps(path).length || w.owner !== user) return own;
    const ms = await this.mounts(user);
    const mounted = await Promise.all(
      ms.map(async (m) => {
        const bits = await this.permsOn(user, m.node);
        return { name: m.name, node: m.node, w: { owner: m.node.owner, path: await this.tree.pathOf(m.node), perms: m.node.kind === 'file' ? bits & ~CREATE : bits, via: { grant: m.grant, at: `${base}/${m.name}` } } };
      }),
    );
    return [...own, ...mounted].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  /** The permission letters Nextcloud clients read: S shared, R reshare, M mounted, G read, D delete, NV rename and move, W write, CK create. */
  letters(node: Node, w: Where, mountRoot: boolean): string {
    const p = w.perms;
    const shared = !!w.via;
    let s = '';
    if (shared) s += 'S';
    if (p & SHARE) s += 'R';
    if (shared && mountRoot) s += 'M';
    if (p & READ) s += 'G';
    if (p & DELETE || (shared && mountRoot)) s += 'D';
    if (p & UPDATE || (shared && mountRoot)) s += 'NV';
    if (node.kind === 'file' && p & UPDATE) s += 'W';
    if (node.kind === 'folder' && p & CREATE) s += 'CK';
    return s;
  }

  /** Which kinds of share point at a node, as Nextcloud numbers them: 0 person, 1 group, 3 link. */
  async shareTypes(node: Node): Promise<number[]> {
    const gs = await this.grants.live((g) => g.resource === node.id);
    return [...new Set(gs.map((g) => (g.kind === 'person' ? 0 : g.kind === 'group' ? 1 : 3)))].sort();
  }

  // ---------------------------------------------------------------- changes

  /** The last step of a path a write would create, checked against the upload-safety policy before anything is kept. */
  private safe(path: string): void {
    const last = steps(path).pop();
    if (last) safeName(last);
  }

  private need(w: Where, bit: number, what: string) {
    if (!(w.perms & bit)) throw new Denied(`you may not ${what} here`);
  }

  /** Replacing what is at a target overwrites a file (update) or throws a folder away (delete). */
  private needToReplace(w: Where, node: Node) {
    this.need(w, node.kind === 'file' ? UPDATE : DELETE, 'replace what is there');
  }

  private async parentWhere(user: string, path: string): Promise<Where> {
    const s = steps(path);
    if (!s.length) throw new Denied('the root cannot be written');
    return this.where(user, `/${s.slice(0, -1).join('/')}`);
  }

  async checkLock(w: Where, user: string, tokens: readonly string[], deep = false): Promise<void> {
    await this.leases.mayChange(`/${w.owner}${w.path}`, { owner: user, tokens }, deep);
  }

  /**
   * Writes a file from bytes already stored under `blob`. A file that existed keeps its id and gains a version;
   * `ifMatch` and `ifNoneMatch` make the write conditional on the etag the client last saw.
   */
  async commitFile(user: string, path: string, blob: { key: string; size: number; checksums: readonly string[] }, o: { mtime?: number; checksum?: string[]; ifMatch?: string | null; ifNoneMatch?: string | null; tokens?: readonly string[]; mime?: string } = {}): Promise<{ node: Node; created: boolean }> {
    const { w, node: before } = await this.resolve(user, path);
    try {
      this.safe(path);
      if (before?.kind === 'folder') throw new Exists(path);
      if (o.ifMatch != null || o.ifNoneMatch != null) {
        const cond = evaluatePreconditions('PUT', {
          ...(o.ifMatch != null ? { 'if-match': o.ifMatch } : {}),
          ...(o.ifNoneMatch != null ? { 'if-none-match': o.ifNoneMatch } : {}),
        }, { exists: !!before, ...(before ? { etag: `"${before.etag}"` } : {}) });
        if (cond.status === 412) throw new PreconditionFailed(cond.decidedBy === 'if-none-match' ? 'the file exists' : 'the file changed since you last read it');
      }
      if (before) this.need(w, UPDATE, 'change this file');
      else this.need(await this.parentWhere(user, path), CREATE, 'add files');
      await this.checkLock(w, user, o.tokens ?? []);
      // The copy replaced is kept as a version, so the new bytes need room of their own; older versions and the
      // trash give way first, and when even that is not enough the replaced copy is not kept.
      const free = await this.makeRoom(w.owner, blob.size);
      let keep = true;
      if (free !== undefined && blob.size > free) {
        if (blob.size - (before?.size ?? 0) > free) throw new Insufficient(blob.size - (before?.size ?? 0), free);
        keep = false;
      }
      const sums = o.checksum?.length ? o.checksum : blob.checksums.filter((c) => c.startsWith('SHA256:') || c.startsWith('SHA1:') || c.startsWith('MD5:') || c.startsWith('ADLER32:'));
      const sha256 = sums.find((c) => c.startsWith('SHA256:'));
      const dedupKey = sha256 ? this.findBlobByChecksum(blob.size, sha256, blob.key) : undefined;
      const finalKey = dedupKey ?? blob.key;
      const { node } = await this.tree.put(w.owner, w.path, { size: blob.size, blob: finalKey, ...(o.mtime ? { mtime: o.mtime } : {}), ...(o.mime ? { mime: o.mime } : {}), checksums: sums });
      if (dedupKey) await this.objects.delete(blob.key);
      this.recordUploaded(node.id, Math.floor(this.now() / 1000));
      this.recordChange(w.owner, node.id, w.path, before ? 'update' : 'create', node.etag);
      if (before?.blob) {
        if (keep) await this.keepVersion(before, user);
        else await this.deleteBlobIfUnused(before.blob);
      }
      return { node, created: !before };
    } catch (e) {
      await this.objects.delete(blob.key);
      throw e;
    }
  }

  /** Refuses a file write before any bytes arrive, when the name, the permissions or a lock would refuse it after. */
  async mayWrite(user: string, path: string, tokens: readonly string[] = []): Promise<void> {
    this.safe(path);
    const { w, node } = await this.resolve(user, path);
    if (node?.kind === 'folder') throw new Exists(path);
    if (node) this.need(w, UPDATE, 'change this file');
    else this.need(await this.parentWhere(user, path), CREATE, 'add files');
    await this.checkLock(w, user, tokens);
  }

  async mkdir(user: string, path: string, tokens: readonly string[] = []): Promise<Node> {
    this.safe(path);
    const w = await this.where(user, path);
    this.need(await this.parentWhere(user, path), CREATE, 'add folders');
    await this.checkLock(w, user, tokens);
    const node = await this.tree.mkdir(w.owner, w.path);
    this.recordChange(w.owner, node.id, w.path, 'mkdir', node.etag);
    return node;
  }

  /** Deletes to the trash: the item and everything under it can come back until the trash is swept. */
  async remove(user: string, path: string, tokens: readonly string[] = []): Promise<void> {
    const s = steps(path);
    const { w, node } = await this.resolve(user, path);
    if (!node) throw new NotFound(path);
    // Deleting a shared item at your own root leaves it: every grant that brings it to you, for you alone, as
    // Nextcloud's delete-from-self does; the owner and the rest of a group keep it.
    if (w.via && s.length === 1) {
      const groups = this.person(user)?.groups ?? [];
      for (const g of await this.grants.live((g) => g.resource === node.id && g.by !== user && reaches(g, user, groups))) await this.grants.leave(g.id, user, groups);
      return;
    }
    this.need(w, DELETE, 'delete this');
    await this.checkLock(w, user, tokens, true);
    const gone = await this.tree.remove(w.owner, w.path);
    const t: Trashed = { id: `${node.name}.d${Math.floor(this.now() / 1000)}`, owner: w.owner, name: node.name, original: w.path, deletedAt: this.now(), nodes: gone };
    let id = t.id;
    for (let i = 1; this.state.doc.trash[`${w.owner}\u0000${id}`]; i++) id = `${t.id}.${i}`;
    this.state.doc.trash[`${w.owner}\u0000${id}`] = { ...t, id };
    this.state.mark('trash', `${w.owner}\u0000${id}`);
    this.adjustKept(w.owner, node.size);
  }

  async move(user: string, from: string, to: string, overwrite: boolean, tokens: readonly string[] = []): Promise<{ node: Node; created: boolean }> {
    this.safe(to);
    const a = await this.resolve(user, from);
    if (!a.node) throw new NotFound(from);
    const b = await this.resolve(user, to);
    // Renaming a shared item at your root renames only where it sits for you; it is not supported yet, so say so.
    if (a.w.via && steps(from).length === 1) throw new Denied('a share mounted at your root cannot be moved yet', 403);
    this.need(a.w, a.node.kind === 'file' ? UPDATE : DELETE, 'move this');
    // Renaming in place needs only update; taking it out of its folder takes it away from there, which is a delete.
    const parentOf = (p: string) => p.split('/').slice(0, -1).join('/');
    if (a.w.owner !== b.w.owner || parentOf(a.w.path) !== parentOf(b.w.path)) this.need(await this.parentWhere(user, from), DELETE, 'take things out of here');
    this.need(await this.parentWhere(user, to), CREATE, 'add things there');
    await this.checkLock(a.w, user, tokens, true);
    await this.checkLock(b.w, user, tokens, true);
    if (b.node && !overwrite) throw new OverwriteOff(to);
    if (b.node) this.needToReplace(b.w, b.node);
    if (a.w.owner === b.w.owner) {
      const r = await this.tree.move(a.w.owner, a.w.path, b.w.path, overwrite);
      await this.leases.rename(`/${a.w.owner}${a.w.path}`, `/${b.w.owner}${b.w.path}`);
      await this.discardReplaced(r.replaced, b.w.owner);
      return { node: r.node, created: !b.node };
    }
    // Between two people's trees, as into or out of a folder shared with you: as in Nextcloud, the file keeps its
    // id and its old versions, which from now on count against the new owner's quota.
    const subtree = [a.node, ...(await this.tree.descendants(a.node))];
    const need = a.node.size + this.versionBytes(subtree) - (b.node?.size ?? 0);
    const free = await this.makeRoom(b.w.owner, need);
    if (free !== undefined && need > free) throw new Insufficient(need, free);
    const r = await this.tree.moveAcross(a.w.owner, a.w.path, b.w.owner, b.w.path, overwrite);
    const moved = this.versionBytes(r.moved);
    this.adjustKept(a.w.owner, -moved);
    this.adjustKept(b.w.owner, moved);
    await this.leases.rename(`/${a.w.owner}${a.w.path}`, `/${b.w.owner}${b.w.path}`);
    await this.discardReplaced(r.replaced, b.w.owner);
    return { node: r.node, created: !b.node };
  }

  /** What a move or copy replaced is gone for good: its bytes and its old versions with it. */
  private async discardReplaced(replaced: readonly Node[], owner: string): Promise<void> {
    for (const n of replaced) {
      if (n.blob) await this.deleteBlobIfUnused(n.blob);
      this.clearNodeMeta(n.id);
    }
    await this.dropVersionsOf(replaced, owner);
  }

  async copy(user: string, from: string, to: string, overwrite: boolean, tokens: readonly string[] = []): Promise<{ node: Node; created: boolean }> {
    this.safe(to);
    const a = await this.resolve(user, from);
    if (!a.node) throw new NotFound(from);
    this.need(a.w, READ, 'read this');
    const b = await this.resolve(user, to);
    this.need(await this.parentWhere(user, to), CREATE, 'add things there');
    await this.checkLock(b.w, user, tokens, true);
    if (b.node && !overwrite) throw new OverwriteOff(to);
    if (b.node) this.needToReplace(b.w, b.node);
    const free = await this.makeRoom(b.w.owner, a.node.size - (b.node?.size ?? 0));
    if (free !== undefined && a.node.size - (b.node?.size ?? 0) > free) throw new Insufficient(a.node.size, free);
    const dup = async (blob: string) => blob;
    if (a.w.owner === b.w.owner) {
      const r = await this.tree.copy(a.w.owner, a.w.path, b.w.path, overwrite, dup);
      await this.discardReplaced(r.replaced, b.w.owner);
      return { node: r.node, created: !b.node };
    }
    const tree = this.tree;
    const into = async (src: Node, path: string): Promise<Node> => {
      if (src.kind === 'file') return (await tree.put(b.w.owner, path, { size: src.size, blob: await dup(src.blob!), mtime: src.mtime, ...(src.checksums ? { checksums: src.checksums } : {}) })).node;
      const made = (await tree.resolve(b.w.owner, path)) ?? (await tree.mkdir(b.w.owner, path));
      for (const k of await tree.list(src)) await into(k, `${path}/${k.name}`);
      return made;
    };
    if (b.node && overwrite) await this.discardReplaced(await this.tree.remove(b.w.owner, b.w.path), b.w.owner);
    return { node: await into(a.node, b.w.path), created: !b.node };
  }

  // ---------------------------------------------------------------- versions

  private async keepVersion(old: Node, author: string): Promise<void> {
    const list = [...(this.state.doc.versions[String(old.id)] ?? [])];
    list.push({ id: String(old.mtime), blob: old.blob!, size: old.size, mtime: old.mtime, etag: old.etag, closedAt: this.now(), author });
    const max = this.o.versions?.max ?? 50;
    const dropped = list.splice(0, Math.max(0, list.length - max));
    this.state.doc.versions[String(old.id)] = list;
    this.state.mark('versions', String(old.id));
    this.adjustKept(old.owner, old.size - dropped.reduce((a, v) => a + v.size, 0));
    for (const v of dropped) await this.deleteBlobIfUnused(v.blob);
  }

  versionsOf(fileId: number): Version[] {
    return [...(this.state.doc.versions[String(fileId)] ?? [])].reverse();
  }

  /** An old copy of a file someone can see, with what they may do to the file, or NotFound. */
  private async versionFor(user: string, fileId: number, versionId: string): Promise<{ node: Node; v: Version; perms: number }> {
    const node = await this.tree.get(fileId);
    if (!node || node.kind !== 'file') throw new NotFound(String(fileId));
    const perms = await this.permsOn(user, node);
    const v = perms ? (this.state.doc.versions[String(fileId)] ?? []).find((x) => x.id === versionId) : undefined;
    if (!v) throw new NotFound(versionId);
    return { node, v, perms };
  }

  /** Gives up one old copy for good, as Nextcloud allows whoever may delete the file. */
  async deleteVersion(user: string, fileId: number, versionId: string): Promise<void> {
    const { v, perms } = await this.versionFor(user, fileId, versionId);
    if (!(perms & DELETE)) throw new Denied('you may not delete versions of this file');
    await this.dropVersion(String(fileId), v);
  }

  /** Names an old copy (an empty label clears it), as Nextcloud allows whoever may change the file. */
  async labelVersion(user: string, fileId: number, versionId: string, label: string): Promise<Version> {
    const { v, perms } = await this.versionFor(user, fileId, versionId);
    if (!(perms & UPDATE)) throw new Denied('you may not label versions of this file');
    const { label: _old, ...rest } = v;
    const next: Version = label.trim() ? { ...rest, label: label.trim() } : rest;
    this.state.doc.versions[String(fileId)] = (this.state.doc.versions[String(fileId)] ?? []).map((x) => (x === v ? next : x));
    this.state.mark('versions', String(fileId));
    return next;
  }

  /** Makes an old copy current again; the copy it replaces becomes a version, so nothing is lost. */
  async restoreVersion(user: string, fileId: number, versionId: string): Promise<Node> {
    const node = await this.tree.get(fileId);
    if (!node || node.kind !== 'file') throw new NotFound(String(fileId));
    const list = this.state.doc.versions[String(fileId)] ?? [];
    const v = list.find((x) => x.id === versionId);
    if (!v) throw new NotFound(versionId);
    const path = await this.tree.pathOf(node);
    if (!((await this.permsOn(user, node)) & UPDATE)) throw new Denied('you may not change this file');
    const copy = await this.objects.compose([v.blob]);
    const { node: next } = await this.tree.put(node.owner, path, { size: v.size, blob: copy.key, mtime: v.mtime });
    await this.keepVersion(node, user);
    return next;
  }

  // ---------------------------------------------------------------- trash

  trashOf(owner: string): Trashed[] {
    return Object.values(this.state.doc.trash)
      .filter((t) => t.owner === owner)
      .sort((a, b) => b.deletedAt - a.deletedAt);
  }

  /** Puts a trashed item back where it was, or beside it with a suffix when that place is taken. */
  async restoreTrash(owner: string, id: string, to?: string): Promise<Node> {
    const t = this.state.doc.trash[`${owner}\u0000${id}`];
    if (!t) throw new NotFound(id);
    let want = to ?? t.original;
    const parentOf = (x: string) => x.split('/').slice(0, -1).join('/') || '/';
    if (!(await this.tree.resolve(owner, parentOf(want)))) want = `/${t.name}`;
    const dir = parentOf(want);
    const name = want.split('/').pop()!;
    const dot = t.nodes[0]!.kind === 'file' ? name.lastIndexOf('.') : -1;
    const stem = dot > 0 ? name.slice(0, dot) : name;
    const ext = dot > 0 ? name.slice(dot) : '';
    let target = want;
    for (let i = 2; await this.tree.resolve(owner, target); i++) target = `${dir === '/' ? '' : dir}/${stem} (${i})${ext}`;
    // The trash already counts against the quota, so putting an item back needs no more room.
    const n = await this.tree.restore(owner, target, t.nodes);
    delete this.state.doc.trash[`${owner}\u0000${id}`];
    this.state.mark('trash', `${owner}\u0000${id}`);
    this.adjustKept(owner, -t.nodes[0]!.size);
    return n;
  }

  async purgeTrash(t: Trashed): Promise<void> {
    if (this.state.doc.trash[`${t.owner}\u0000${t.id}`] !== t) return;
    delete this.state.doc.trash[`${t.owner}\u0000${t.id}`];
    this.state.mark('trash', `${t.owner}\u0000${t.id}`);
    this.adjustKept(t.owner, -t.nodes[0]!.size);
    await this.dropVersionsOf(t.nodes, t.owner);
    for (const n of t.nodes) if (n.blob) await this.deleteBlobIfUnused(n.blob);
  }

  async emptyTrash(owner: string): Promise<number> {
    const all = this.trashOf(owner);
    for (const t of all) await this.purgeTrash(t);
    return all.length;
  }

  /**
   * The nightly sweep, planned by the retention block: trash older than its days is purged, versions older than
   * theirs are dropped, idle uploads and expired grants go. Returns what it did, for the run record.
   */
  async sweep(): Promise<{ trash: number; versions: number; uploads: number; grants: number }> {
    const now = this.now();
    const items: Item[] = [
      ...Object.values(this.state.doc.trash).map((t) => ({ kind: 'trash', id: `${t.owner}\u0000${t.id}`, createdAt: t.deletedAt, trashedAt: t.deletedAt })),
      ...Object.entries(this.state.doc.versions).flatMap(([file, vs]) => vs.map((v) => ({ kind: 'version', id: `${file}\u0000${v.id}`, createdAt: v.mtime * 1000, closedAt: v.closedAt }))),
    ];
    const policies: Record<string, Policy> = { trash: { keepDays: null, then: 'purge', trashDays: this.o.trashDays ?? 30 }, version: { keepDays: this.o.versions?.days ?? 365, then: 'purge', trashDays: 0 } };
    const { steps: todo } = plan(items, policies, now);
    let trash = 0;
    let versions = 0;
    for (const s of todo) {
      if (s.kind === 'trash') {
        const t = this.state.doc.trash[s.id];
        if (t) {
          await this.purgeTrash(t);
          trash++;
        }
      } else {
        const [file, id] = s.id.split('\u0000');
        const list = this.state.doc.versions[file!] ?? [];
        const v = list.find((x) => x.id === id);
        if (v) {
          await this.dropVersion(file!, v);
          versions++;
        }
      }
    }
    const uploads = await this.uploads.sweep();
    const grants = await this.grants.sweep(async (id) => !!(await this.tree.get(id)));
    return { trash, versions, uploads, grants };
  }

  // ---------------------------------------------------------------- sharing

  /** Shares a path a person can see; what they may give is what they have there. */
  async share(user: string, path: string, i: { kind: 'person' | 'group' | 'link'; to?: string; permissions?: number; password?: string; expires?: number; note?: string; label?: string }): Promise<Grant> {
    const { w, node } = await this.resolve(user, path);
    if (!node) throw new NotFound(path);
    if (node.parent === null) throw new Denied('your whole folder cannot be shared', 400);
    if (i.kind === 'person' && i.to && !this.person(i.to)) throw new NotFound(i.to);
    return this.grants.create({ resource: node.id, resourceKind: node.kind, by: user, giverHas: w.perms, kind: i.kind, ...(i.to ? { to: i.to } : {}), ...(i.permissions !== undefined ? { permissions: i.permissions } : {}), ...(i.password ? { password: i.password } : {}), ...(i.expires !== undefined ? { expires: i.expires } : {}), ...(i.note ? { note: i.note } : {}), ...(i.label ? { label: i.label } : {}) });
  }

  get zipEnabled(): boolean {
    return this.o.zipDownloads ?? true;
  }

  get maxZipBytes(): number {
    return this.o.maxZipBytes ?? 256 * 1024 * 1024;
  }

  uploadedAt(nodeId: number): number {
    return (this.state.doc.uploaded ?? {})[String(nodeId)] ?? 0;
  }

  recordUploaded(nodeId: number, ts: number): void {
    const map = (this.state.doc.uploaded ??= {});
    map[String(nodeId)] = ts;
    this.state.mark('uploaded', String(nodeId));
  }

  private clearNodeMeta(nodeId: number): void {
    const k = String(nodeId);
    if (this.state.doc.tags && k in this.state.doc.tags) {
      delete this.state.doc.tags[k];
      this.state.mark('tags', k);
    }
    if (this.state.doc.uploaded && k in this.state.doc.uploaded) {
      delete this.state.doc.uploaded[k];
      this.state.mark('uploaded', k);
    }
  }

  tagsOf(nodeId: number): string[] {
    return [...((this.state.doc.tags ?? {})[String(nodeId)] ?? [])];
  }

  async setTags(user: string, path: string, rawTags: readonly string[]): Promise<string[]> {
    const { w, node } = await this.resolve(user, path);
    if (!node) throw new NotFound(path);
    this.need(w, UPDATE, 'tag this');
    const clean = [...new Set(rawTags.map((t) => t.trim().normalize('NFC')).filter(Boolean))].sort();
    const map = (this.state.doc.tags ??= {});
    if (clean.length) map[String(node.id)] = clean;
    else delete map[String(node.id)];
    this.state.mark('tags', String(node.id));
    this.recordChange(w.owner, node.id, w.path, 'tags', node.etag);
    return clean;
  }

  async searchByTag(user: string, tag: string): Promise<{ path: string; node: Node; tags: string[] }[]> {
    const want = tag.trim().normalize('NFC').toLowerCase();
    if (!want) return [];
    const out: { path: string; node: Node; tags: string[] }[] = [];
    const walk = async (dir: string): Promise<void> => {
      for (const k of await this.children(user, dir)) {
        const p = `${dir === '/' ? '' : dir}/${k.name}`;
        const ts = this.tagsOf(k.node.id);
        if (ts.some((t) => t.toLowerCase() === want)) out.push({ path: p, node: k.node, tags: ts });
        if (k.node.kind === 'folder') await walk(p);
      }
    };
    await walk('/');
    return out;
  }

  recordChange(owner: string, nodeId: number, path: string, kind: string, etag?: string): number {
    const seq = ++this.changeSeq;
    this.changeLog.push({ seq, at: this.now(), owner, nodeId, path, kind, ...(etag ? { etag } : {}) });
    if (this.changeLog.length > 5000) this.changeLog.splice(0, this.changeLog.length - 5000);
    const eventType = kind === 'create' ? 'file.created' : kind === 'update' ? 'file.updated' : kind === 'tags' ? 'tag.added' : `file.${kind}`;
    this.recordActivity(owner, owner, eventType, path);
    void this.emitWebhook(eventType, { owner, nodeId, path, kind, ...(etag ? { etag } : {}) });
    return seq;
  }

  recordActivity(owner: string, actor: string, type: string, path: string, detail?: string): ActivityEvent {
    const ev: ActivityEvent = { id: ++this.activitySeq, at: this.now(), owner, actor, type, path, ...(detail ? { detail } : {}) };
    const acts = (this.state.doc.activities ??= {});
    const list = (acts[owner] ??= []);
    list.unshift(ev);
    if (list.length > 500) list.length = 500;
    this.recordAudit(actor, owner, type, path, detail);
    return ev;
  }

  compliancePolicy(): CompliancePolicy {
    const saved = this.state.doc.compliance?.['policy'];
    if (saved) return saved;
    return {
      auditEnabled: this.o.auditEnabled ?? true,
      agreementRequired: this.o.agreementRequired ?? false,
      agreementVersion: '1.0',
      agreementTitle: this.o.agreementTitle ?? DEFAULT_AGREEMENT_TITLE,
      agreementText: this.o.agreementText ?? DEFAULT_AGREEMENT_TEXT,
      updatedAt: 0,
      updatedBy: 'system',
    };
  }

  setCompliancePolicy(
    actor: string,
    patch: Partial<Pick<CompliancePolicy, 'auditEnabled' | 'agreementRequired' | 'agreementVersion' | 'agreementTitle' | 'agreementText'>>,
  ): CompliancePolicy {
    const prev = this.compliancePolicy();
    const next: CompliancePolicy = {
      ...prev,
      ...patch,
      updatedAt: this.now(),
      updatedBy: actor,
    };
    (this.state.doc.compliance ??= {})['policy'] = next;
    this.state.mark('compliance', 'policy');
    // Always record policy changes if audit was on or is being turned on
    if (prev.auditEnabled || next.auditEnabled) {
      const entries = (this.state.doc.auditEntries ??= {});
      const e = appendAuditEntry(entries, {
        at: this.now(),
        actor,
        owner: actor,
        action: 'policy.update',
        target: 'compliance/policy',
        detail: `audit=${next.auditEnabled} agreement=${next.agreementRequired} v=${next.agreementVersion}`,
      });
      this.state.mark('auditEntries', String(e.seq));
    }
    return next;
  }

  recordAudit(actor: string, owner: string, action: string, target: string, detail?: string): AuditEntry | null {
    if (!this.compliancePolicy().auditEnabled) return null;
    const entries = (this.state.doc.auditEntries ??= {});
    const e = appendAuditEntry(entries, {
      at: this.now(),
      actor,
      owner,
      action,
      target,
      ...(detail !== undefined ? { detail } : {}),
    });
    this.state.mark('auditEntries', String(e.seq));
    return e;
  }

  auditEntries(limit = 200, filter?: { readonly actor?: string; readonly action?: string; readonly target?: string }): readonly AuditEntry[] {
    let list = [...sortedAuditEntries(this.state.doc.auditEntries)].reverse();
    if (filter?.actor) {
      const a = filter.actor.toLowerCase();
      list = list.filter((e) => e.actor.toLowerCase().includes(a) || e.owner.toLowerCase().includes(a));
    }
    if (filter?.action) list = list.filter((e) => e.action === filter.action);
    if (filter?.target) {
      const t = filter.target.toLowerCase();
      list = list.filter((e) => e.target.toLowerCase().includes(t));
    }
    return list.slice(0, Math.max(1, Math.min(1000, limit)));
  }

  verifyAudit(): AuditVerifyResult {
    return verifyAuditChain(this.state.doc.auditEntries);
  }

  hasAcceptedAgreement(user: string): boolean {
    const policy = this.compliancePolicy();
    if (!policy.agreementRequired) return true;
    const rec = this.state.doc.agreements?.[user];
    if (!rec) return false;
    return rec.version === policy.agreementVersion && rec.textHash === hashAgreementText(policy.agreementText);
  }

  acceptAgreement(user: string): AgreementAcceptance {
    const policy = this.compliancePolicy();
    const textHash = hashAgreementText(policy.agreementText);
    const rec: AgreementAcceptance = { user, version: policy.agreementVersion, textHash, acceptedAt: this.now() };
    (this.state.doc.agreements ??= {})[user] = rec;
    this.state.mark('agreements', user);
    this.recordAudit(user, user, 'agreement.accept', `agreement:${policy.agreementVersion}`, `sha256=${textHash.slice(0, 12)}`);
    return rec;
  }

  agreementRecords(): readonly AgreementAcceptance[] {
    return Object.values(this.state.doc.agreements ?? {}).sort((a, b) => b.acceptedAt - a.acceptedAt);
  }

  setCompartmentRule(
    actor: string,
    rawPath: string,
    opts: { readonly compartment: string; readonly noAccess: boolean; readonly notifyOnAccess: boolean },
  ): CompartmentRule {
    const norm = `/${rawPath.normalize('NFC').split('/').filter(Boolean).join('/')}`;
    const rule: CompartmentRule = {
      path: norm,
      compartment: opts.compartment.trim() || 'Restricted',
      noAccess: opts.noAccess,
      notifyOnAccess: opts.notifyOnAccess,
      updatedAt: this.now(),
      updatedBy: actor,
    };
    (this.state.doc.compartments ??= {})[norm] = rule;
    this.state.mark('compartments', norm);
    this.recordAudit(
      actor,
      actor,
      'policy.compartment',
      norm,
      `compartment=${rule.compartment} noAccess=${rule.noAccess} notify=${rule.notifyOnAccess}`,
    );
    return rule;
  }

  removeCompartmentRule(actor: string, rawPath: string): void {
    const norm = `/${rawPath.normalize('NFC').split('/').filter(Boolean).join('/')}`;
    if (!this.state.doc.compartments?.[norm]) return;
    delete this.state.doc.compartments[norm];
    this.state.mark('compartments', norm);
    this.recordAudit(actor, actor, 'policy.compartment.clear', norm);
  }

  compartmentRules(): readonly CompartmentRule[] {
    return Object.values(this.state.doc.compartments ?? {}).sort((a, b) => a.path.localeCompare(b.path));
  }

  compartmentFor(rawPath: string): CompartmentRule | null {
    const map = this.state.doc.compartments;
    if (!map) return null;
    const parts = rawPath.normalize('NFC').split('/').filter(Boolean);
    for (let i = parts.length; i >= 0; i--) {
      const candidate = i === 0 ? '/' : `/${parts.slice(0, i).join('/')}`;
      if (map[candidate]) return map[candidate]!;
    }
    return null;
  }

  async ownerPathOf(node: Node): Promise<string> {
    const parts: string[] = [];
    let cur: Node | undefined = node;
    while (cur && cur.parent !== null) {
      parts.unshift(cur.name);
      cur = await this.tree.get(cur.parent);
    }
    return `/${parts.join('/')}`;
  }

  enforceReadAccess(actor: string, owner: string, rawPath: string): void {
    const rule = this.compartmentFor(rawPath);
    if (!rule) return;
    if (rule.notifyOnAccess) {
      this.recordAudit(actor, owner, 'compartment.access', rawPath, `compartment=${rule.compartment}`);
      void this.emitWebhook('compartment.access', { actor, owner, path: rawPath, compartment: rule.compartment, noAccess: rule.noAccess });
    }
    const isAdmin = actor !== 'public-link' && !!this.person(actor)?.admin;
    if (rule.noAccess && !isAdmin) {
      this.recordAudit(actor, owner, 'access.denied', rawPath, `noAccess compartment=${rule.compartment}`);
      throw new Denied('Access blocked: this path is marked No Access by administrator policy.', 403);
    }
  }

  soc2Report(): {
    readonly policy: CompliancePolicy;
    readonly verify: AuditVerifyResult;
    readonly controls: readonly ComplianceControl[];
    readonly usage: { readonly totalUsers: number; readonly acceptedUsers: number; readonly totalNodes: number; readonly logicalBytes: number; readonly physicalBytes: number };
    readonly gcpCost: GcpCostEstimate;
    readonly recentAudit: readonly AuditEntry[];
  } {
    const policy = this.compliancePolicy();
    const verify = this.verifyAudit();
    const people = this.people();
    const acceptedUsers = people.filter((p) => {
      const rec = this.state.doc.agreements?.[p.id];
      return rec && rec.version === policy.agreementVersion && rec.textHash === hashAgreementText(policy.agreementText);
    }).length;
    const controls = evaluateSoc2Controls({
      auditEnabled: policy.auditEnabled,
      verify,
      agreementRequired: policy.agreementRequired,
      agreementAcceptedCount: acceptedUsers,
      totalUsers: people.length,
      enforceLinkPassword: this.enforceLinkPassword,
      maxLinkExpiryDays: this.maxLinkExpiryDays,
    });
    let logicalBytes = 0;
    const blobs = new Set<string>();
    let totalNodes = 0;
    for (const n of Object.values(this.state.doc.nodes)) {
      totalNodes++;
      if (n.kind === 'file') {
        logicalBytes += n.size;
        if (n.blob) blobs.add(n.blob);
      }
    }
    const blobSizes = new Map<string, number>();
    for (const n of Object.values(this.state.doc.nodes)) {
      if (n.kind === 'file' && n.blob && !blobSizes.has(n.blob)) blobSizes.set(n.blob, n.size);
    }
    let physicalBytes = 0;
    for (const s of blobSizes.values()) physicalBytes += s;
    return {
      policy,
      verify,
      controls,
      usage: { totalUsers: people.length, acceptedUsers, totalNodes, logicalBytes, physicalBytes },
      gcpCost: estimateGcpCost(logicalBytes, physicalBytes, verify.count),
      recentAudit: this.auditEntries(100),
    };
  }

  activitiesOf(user: string, limit = 50, typeFilter?: string): readonly ActivityEvent[] {
    const list = this.state.doc.activities?.[user] ?? [];
    const filtered = typeFilter ? list.filter((e) => e.type === typeFilter) : list;
    return filtered.slice(0, Math.max(1, Math.min(200, limit)));
  }

  isHideDownload(grantId: number): boolean {
    return !!this.state.doc.hideDownloads?.[String(grantId)];
  }

  setHideDownload(grantId: number, on: boolean): void {
    const map = (this.state.doc.hideDownloads ??= {});
    if (on) map[String(grantId)] = true;
    else delete map[String(grantId)];
  }

  async search(user: string, term: string, o: { limit?: number; tag?: string; content?: boolean } = {}): Promise<{ node: Node; path: string; tags: readonly string[]; snippet?: string }[]> {
    const q = term.trim().toLowerCase();
    const limit = Math.max(1, Math.min(200, o.limit ?? 50));
    const hits: { node: Node; path: string; tags: readonly string[]; snippet?: string }[] = [];
    const seen = new Set<number>();
    const scanNode = async (n: Node, fullPath: string) => {
      if (hits.length >= limit || seen.has(n.id)) return;
      seen.add(n.id);
      const tags = this.tagsOf(n.id);
      if (o.tag && !tags.includes(o.tag)) return;
      let matched = !q || n.name.toLowerCase().includes(q) || fullPath.toLowerCase().includes(q) || (n.mime ?? '').toLowerCase().includes(q) || tags.some((t) => t.toLowerCase().includes(q));
      let snippet: string | undefined;
      const blockedNoAccess = !!this.compartmentFor(fullPath)?.noAccess && !this.person(user)?.admin;
      if (!matched && !blockedNoAccess && q && o.content !== false && n.kind === 'file' && n.blob && n.size > 0 && n.size <= 262_144) {
        const mime = n.mime ?? '';
        if (mime.startsWith('text/') || mime === 'application/json' || /\.(md|txt|json|csv|xml|log|ts|js|yaml|yml)$/i.test(n.name)) {
          try {
            const raw = (await this.readBlob(n.blob)).toString('utf8');
            const idx = raw.toLowerCase().indexOf(q);
            if (idx >= 0) {
              matched = true;
              const start = Math.max(0, idx - 30);
              const end = Math.min(raw.length, idx + q.length + 50);
              snippet = raw.slice(start, end).replace(/\s+/g, ' ').trim();
            }
          } catch { /* ignore unreadable blob */ }
        }
      }
      if (matched && fullPath !== '/') hits.push({ node: n, path: fullPath, tags, ...(snippet ? { snippet } : {}) });
    };
    const walk = async (node: Node, prefix: string) => {
      if (hits.length >= limit) return;
      for (const kid of await this.tree.list(node)) {
        const p = prefix === '/' ? `/${kid.name}` : `${prefix}/${kid.name}`;
        await scanNode(kid, p);
        if (kid.kind === 'folder') await walk(kid, p);
      }
    };
    const root = await this.tree.resolve(user, '/');
    if (root) await walk(root, '/');
    for (const m of await this.mounts(user)) {
      await scanNode(m.node, `/${m.name}`);
      if (m.node.kind === 'folder') await walk(m.node, `/${m.name}`);
    }
    return hits;
  }

  storageStats(user?: string): { logicalBytes: number; physicalBytes: number; savedBytes: number; dedupRatio: number; uniqueBlobs: number; totalFiles: number } {
    const blobs = new Map<string, number>();
    let logicalBytes = 0;
    let totalFiles = 0;
    for (const n of Object.values(this.state.doc.nodes)) {
      if (n.kind !== 'file' || !n.blob) continue;
      if (user && n.owner !== user) continue;
      totalFiles++;
      logicalBytes += n.size;
      if (!blobs.has(n.blob)) blobs.set(n.blob, n.size);
    }
    let physicalBytes = 0;
    for (const s of blobs.values()) physicalBytes += s;
    const savedBytes = Math.max(0, logicalBytes - physicalBytes);
    const dedupRatio = physicalBytes > 0 ? Number((logicalBytes / physicalBytes).toFixed(2)) : 1;
    return { logicalBytes, physicalBytes, savedBytes, dedupRatio, uniqueBlobs: blobs.size, totalFiles };
  }

  private findBlobByChecksum(size: number, sha256: string, excludeKey: string): string | undefined {
    for (const n of Object.values(this.state.doc.nodes)) {
      if (n.kind === 'file' && n.blob && n.blob !== excludeKey && n.size === size && n.checksums?.includes(sha256)) {
        return n.blob;
      }
    }
    return undefined;
  }

  private async deleteBlobIfUnused(blob: string, ignoreNodeId?: number): Promise<void> {
    for (const n of Object.values(this.state.doc.nodes)) if (n.id !== ignoreNodeId && n.blob === blob) return;
    for (const list of Object.values(this.state.doc.versions)) for (const v of list) if (v.blob === blob) return;
    for (const t of Object.values(this.state.doc.trash)) for (const n of t.nodes) if (n.blob === blob) return;
    await this.objects.delete(blob);
  }

  listWebhooks(): readonly WebhookConfig[] {
    return Object.values(this.state.doc.webhooks ?? {});
  }

  addWebhook(url: string, events: readonly string[], secret?: string): WebhookConfig {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Denied('webhook URL must be http or https', 400);
    const id = randomBytes(8).toString('hex');
    const hook: WebhookConfig = { id, url: u.toString(), events: events.length ? [...events] : ['*'], ...(secret ? { secret } : {}), createdAt: this.now() };
    (this.state.doc.webhooks ??= {})[id] = hook;
    return hook;
  }

  removeWebhook(id: string): boolean {
    const hooks = this.state.doc.webhooks;
    if (!hooks?.[id]) return false;
    delete hooks[id];
    return true;
  }

  webhookDeliveries(limit = 50) {
    return this.deliveries.slice(0, limit);
  }

  async emitWebhook(event: string, payload: Record<string, unknown>): Promise<void> {
    const hooks: WebhookConfig[] = [...this.listWebhooks()];
    if (this.o.webhookUrl) {
      hooks.push({ id: 'env', url: this.o.webhookUrl, events: ['*'], ...(this.o.webhookSecret ? { secret: this.o.webhookSecret } : {}), createdAt: 0 });
    }
    for (const h of hooks) {
      if (!h.events.includes('*') && !h.events.includes(event)) continue;
      const body = JSON.stringify({ event, timestamp: this.now(), payload });
      const sig = h.secret ? createHmac('sha256', h.secret).update(body).digest('hex') : '';
      try {
        const res = await fetch(h.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...(sig ? { 'x-zthr-signature': `sha256=${sig}` } : {}) },
          body,
          signal: AbortSignal.timeout(3000),
        });
        this.deliveries.unshift({ id: randomBytes(6).toString('hex'), webhookId: h.id, event, status: res.status, at: this.now() });
      } catch (e) {
        this.deliveries.unshift({ id: randomBytes(6).toString('hex'), webhookId: h.id, event, status: 0, at: this.now(), error: e instanceof Error ? e.message : String(e) });
      }
      if (this.deliveries.length > 200) this.deliveries.length = 200;
    }
  }

  changesSince(owner: string, since = 0): { seq: number; changes: readonly { seq: number; at: number; nodeId: number; path: string; kind: string; etag?: string }[] } {
    return {
      seq: this.changeSeq,
      changes: this.changeLog.filter((c) => c.seq > since && c.owner === owner).map(({ owner: _o, ...rest }) => rest),
    };
  }

  /** Refuses a login password the policy does not accept, saying why in the block's words. */
  private checkPassword(password: string): void {
    const v = evaluate(password, { policy: LOGIN_PASSWORD_POLICY });
    if (!v.ok) throw new Denied(v.problems.join(' '), 400);
  }

  /**
   * Whether a public link still works: what it points to and its owner are there, and whoever made it may still read
   * it. A link a person made of something shared with them stops when that share is taken back or left, as a reshare
   * to a person or group does through permsOn. (Nextcloud instead hands such links to the owner.)
   */
  /** Permanently ends any public link whose maker or owner can no longer sustain it, so re-granting never revives it. */
  async pruneDeadLinks(): Promise<void> {
    for (const g of await this.grants.live((x) => x.kind === 'link')) {
      const node = await this.tree.get(g.resource);
      if (!node || !this.person(node.owner) || ((await this.permsOn(g.by, node)) & READ) === 0) {
        await this.state.grants.delete(g.id);
      }
    }
  }

  async linkLive(g: Grant, node: Node): Promise<boolean> {
    const ok = !!this.person(node.owner) && ((await this.permsOn(g.by, node)) & READ) !== 0;
    if (!ok && g.kind === 'link') await this.state.grants.delete(g.id);
    return ok;
  }

  /**
   * What a person may do on a node, wherever it sits: everything on their own; otherwise what the grants block
   * works out from the grants that reach them on it or above it, each limited to what its giver may still do there.
   * So a reshare to a person or group loses what its giver loses: lowering or revoking a share lowers or ends every
   * such share made from it. Public links made from it are held to the same rule when they are opened (linkLive).
   */
  async permsOn(user: string, node: Node): Promise<number> {
    if (node.owner === user) return ALL;
    const p = this.person(user);
    if (!p) return 0;
    const chain = [node, ...(await this.tree.ancestors(node))].map((n) => ({ id: n.id, kind: n.kind }));
    return this.grants.effective(user, p.groups, chain, { owner: node.owner, groupsOf: (id) => this.person(id)?.groups });
  }

  /** Grants on paths a person owns, or made by them. */
  async sharesBy(user: string): Promise<Grant[]> {
    return this.grants.live((g) => g.by === user);
  }

  async sharesWith(user: string): Promise<Grant[]> {
    return (await this.mounts(user)).map((m) => m.grant);
  }
}
