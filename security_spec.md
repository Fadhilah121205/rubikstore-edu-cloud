# Security Specification — RubikVault Firestore Rules

## 1. Data Invariants
1. Every document in `buckets`, `folders`, `files`, and `userPrefs` must belong to a verified authenticated user (`request.auth.uid`) with `email_verified == true`.
2. A `Folder` cannot be created unless its `bucketId` references an existing `Bucket` document owned by `request.auth.uid`.
3. A `FileItem` cannot be created unless its `bucketId` references an existing `Bucket` owned by `request.auth.uid`, and if `folderId` is non-null, it references an existing `Folder` owned by `request.auth.uid` inside the same bucket.
4. All document IDs (`bucketId`, `folderId`, `fileId`, `userId`) must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
5. Client-supplied timestamps are rejected; `createdAt`, `uploadedAt`, and `updatedAt` must equal `request.time`.
6. No unauthenticated reads, no cross-user `get` or `list` queries, and no shadow fields (`keys().hasOnly(...)`).
7. File extensions are strictly restricted to `['pdf', 'docx', 'xlsx', 'jpg']` and file sizes bounded to `0 <= size <= 104857600`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated bucket creation**: `auth: null`, `POST /buckets/b1` -> Denied by `isVerifiedUser()`.
2. **Unverified email write**: `auth: { uid: 'u1', token: { email_verified: false } }`, `POST /buckets/b1` -> Denied by `email_verified == true`.
3. **Identity spoofing on bucket**: `auth: { uid: 'u1' }`, payload `{ ownerId: 'u2', ... }` -> Denied by `data.ownerId == request.auth.uid`.
4. **Shadow field injection**: `POST /buckets/b1` with extra `{ isAdmin: true }` -> Denied by `keys().hasOnly(...)`.
5. **Resource poisoning (oversized ID)**: `POST /buckets/${'a'.repeat(300)}` -> Denied by `isValidId(bucketId)`.
6. **Resource poisoning (oversized name)**: `POST /buckets/b1` with `name: 'a'.repeat(200)` -> Denied by `name.size() <= 42`.
7. **Orphaned folder creation**: `POST /folders/f1` with non-existent `bucketId: 'nonexistent'` -> Denied by `exists(/databases/$(database)/documents/buckets/$(data.bucketId))`.
8. **Cross-tenant folder attachment**: User `u1` creates folder with `bucketId` owned by `u2` -> Denied by `get(...).data.ownerId == request.auth.uid`.
9. **Unsupported file extension**: `POST /files/file1` with `ext: 'exe'` -> Denied by `data.ext in ['pdf', 'docx', 'xlsx', 'jpg']`.
10. **Client-forged timestamp**: `POST /files/file1` with `uploadedAt: <past timestamp>` -> Denied by `data.uploadedAt == request.time`.
11. **Blanket list query scraping**: `LIST /files` without `where('ownerId', '==', uid)` -> Denied by `resource.data.ownerId == request.auth.uid`.
12. **Immutable field mutation**: `PATCH /userPrefs/u1` changing `ownerId` -> Denied by `incoming().ownerId == existing().ownerId`.
